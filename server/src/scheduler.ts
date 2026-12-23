import type { FastifyBaseLogger } from 'fastify';
import type { Access } from './access.ts';
import type { Audit } from './audit.ts';
import { SYSTEM } from './audit.ts';
import type { Db } from './db.ts';
import type { Gateway } from './gateway.ts';
import type { Health } from './health.ts';
import type { RecordingStore } from './recorder.ts';
import type { Rotator } from './rotation.ts';
import type { SettingsStore } from './settings.ts';

interface Deps {
  db: Db;
  audit: Audit;
  access: Access;
  gateway: Gateway;
  rotator: Rotator;
  health: Health;
  store: RecordingStore;
  settings: SettingsStore;
  log: FastifyBaseLogger;
}

/** Runs `job` every `ms`, never twice at once, and keeps going when it fails. */
function every(ms: number, name: string, log: FastifyBaseLogger, job: () => Promise<unknown>): NodeJS.Timeout {
  let busy = false;
  return setInterval(async () => {
    if (busy) return;
    busy = true;
    try {
      await job();
    } catch (error) {
      log.error({ err: error, job: name }, 'scheduled job failed');
    } finally {
      busy = false;
    }
  }, ms);
}

export function startScheduler(d: Deps): () => void {
  const timers = [
    every(5_000, 'access', d.log, async () => {
      await d.access.expireDue();
      await d.gateway.sweep();
      d.health.lastSchedulerTick = Date.now();
    }),
    every(15_000, 'logins', d.log, async () => {
      const typing = d.gateway.activeLogins(Date.now() - 60_000);
      if (typing.length) await d.db.pool.query("UPDATE auth_sessions SET last_seen_at = now() WHERE encode(token_hash, 'hex') = ANY($1)", [typing]);
      await d.db.pool.query(
        "DELETE FROM auth_sessions WHERE last_seen_at < now() - make_interval(mins => $1) OR created_at < now() - interval '12 hours'",
        [d.settings.current.consoleIdleMinutes],
      );
    }),
    every(15_000, 'rotation', d.log, () => d.rotator.runDue()),
    every(15_000, 'health', d.log, async () => {
      if (Date.now() - d.health.lastRunAt >= d.settings.current.healthIntervalMinutes * 60_000) await d.health.runAll();
    }),
    every(3_600_000, 'cleanup', d.log, () => cleanup(d)),
  ];
  void cleanup(d).catch((error) => d.log.error({ err: error }, 'cleanup failed'));
  return () => timers.forEach(clearInterval);
}

async function cleanup({ db, audit, store, settings }: Deps): Promise<void> {
  await db.pool.query("DELETE FROM health_checks WHERE at < now() - interval '30 days'");
  const days = settings.current.recordingRetentionDays;
  if (!days) return;
  const old = await db.rows<{ id: string }>(
    "SELECT id FROM sessions WHERE ended_at < now() - make_interval(days => $1) AND recording_state IN ('complete', 'partial')",
    [days],
  );
  for (const { id } of old) {
    await store.remove(id);
    await db.pool.query("UPDATE sessions SET recording_state = 'purged', recording_key = NULL WHERE id = $1", [id]);
  }
  if (old.length) await audit.log(SYSTEM, 'recordings.purged', '', { count: old.length, olderThanDays: days });
}

/** Sessions that were open when the process stopped are over: the connection went with it. */
export async function closeOrphans(db: Db, audit: Audit, store: RecordingStore): Promise<void> {
  await db.pool.query("UPDATE session_files SET status = 'failed', error = 'Keyridian restarted' WHERE status = 'started'");
  const open = await db.rows<{ id: string }>('SELECT id FROM sessions WHERE ended_at IS NULL');
  for (const { id } of open) {
    const bytes = await store.size(id).catch(() => 0);
    await db.pool.query("UPDATE sessions SET ended_at = now(), end_reason = 'Keyridian restarted', recording_state = 'partial', recording_bytes = $2 WHERE id = $1", [id, bytes]);
    await audit.log(SYSTEM, 'session.ended', '', { session: id, reason: 'Keyridian restarted' });
  }
}
