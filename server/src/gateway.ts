import { StringDecoder } from 'node:string_decoder';
import type { FastifyBaseLogger } from 'fastify';
import type { WebSocket } from 'ws';
import type { Client, ClientChannel } from 'ssh2';
import type { Actor, Audit } from './audit.ts';
import type { Vault } from './crypto.ts';
import type { Db } from './db.ts';
import { conflict, HttpError, messageOf, notFound } from './errors.ts';
import type { Recorder, RecordingStore } from './recorder.ts';
import { secretContext } from './rotation.ts';
import type { SettingsStore } from './settings.ts';
import { connect, shell } from './ssh.ts';

const BACKLOG_CHARS = 200_000;
const HIGH_WATER = 1024 * 1024;

export const recordingKeyContext = (sessionId: string) => `recording-key:${sessionId}`;

interface Live {
  id: string;
  requestId: string;
  userId: string;
  credentialId: string;
  /** Console login that opened this session. Signing out ends it. */
  loginHash: string;
  label: string;
  actor: Actor;
  expiresAt: Date;
  lastInput: number;
  locked: boolean;
  cols: number;
  rows: number;
  backlog: string;
  ssh: Client;
  channel: ClientChannel;
  recorder: Recorder;
  owner: WebSocket;
  /** Each watcher with the console login it belongs to. */
  watchers: Map<WebSocket, string>;
  ending: Promise<void> | null;
}

const send = (socket: WebSocket, message: object) => {
  if (socket.readyState === socket.OPEN) socket.send(JSON.stringify(message));
};

export const clampSize = (cols: unknown, rows: unknown) => ({
  cols: Math.min(500, Math.max(20, Math.trunc(Number(cols)) || 80)),
  rows: Math.min(200, Math.max(5, Math.trunc(Number(rows)) || 24)),
});

/** Sits between the browser and the server: signs in with the vault secret, records everything shown, and can cut the session at any time. */
export class Gateway {
  #live = new Map<string, Live>();
  #opening = new Set<string>();
  #db: Db;
  #vault: Vault;
  #audit: Audit;
  #store: RecordingStore;
  #settings: SettingsStore;
  #log: FastifyBaseLogger;

  constructor(deps: { db: Db; vault: Vault; audit: Audit; store: RecordingStore; settings: SettingsStore; log: FastifyBaseLogger }) {
    this.#db = deps.db;
    this.#vault = deps.vault;
    this.#audit = deps.audit;
    this.#store = deps.store;
    this.#settings = deps.settings;
    this.#log = deps.log;
  }

  state(id: string): { locked: boolean; expiresAt: Date } | null {
    const live = this.#live.get(id);
    return live && !live.ending ? { locked: live.locked, expiresAt: live.expiresAt } : null;
  }

  async #grant(requestId: string, userId: string) {
    const grant = await this.#db.one(
      `SELECT r.id, r.expires_at, r.credential_id, c.username, c.kind, c.secret, a.name AS asset_name, a.address, a.port, a.protocol, a.host_key
       FROM requests r JOIN credentials c ON c.id = r.credential_id JOIN assets a ON a.id = c.asset_id
       WHERE r.id = $1 AND r.requester_id = $2 AND r.mode = 'session' AND r.status = 'approved' AND r.expires_at > now()`,
      [requestId, userId],
    );
    if (!grant) throw new HttpError(403, 'forbidden', 'This access is not approved or has already ended.');
    return grant;
  }

  async open(owner: WebSocket, requestId: string, user: Actor & { id: string; loginHash: string }, size: { cols: number; rows: number }): Promise<void> {
    const grant = await this.#grant(requestId, user.id);
    if (grant.protocol !== 'ssh') throw conflict('This version opens SSH sessions only.');
    if (this.#opening.has(requestId) || [...this.#live.values()].some((l) => l.requestId === requestId)) {
      throw conflict('A session for this request is already open.');
    }
    this.#opening.add(requestId);
    let ssh: Client | undefined;
    let recorder: Recorder | undefined;
    let id: string | undefined;
    const label = `${grant.username} on ${grant.asset_name}`;
    const actor: Actor = { id: user.id, name: user.name, ip: user.ip };
    try {
      const secret = this.#vault.decrypt(grant.secret, secretContext(grant.credential_id)).toString();
      ssh = await connect(grant, { username: grant.username, kind: grant.kind, secret });
      ssh.on('error', (error) => this.#log.warn({ err: error, session: id }, 'ssh error'));
      const channel = await shell(ssh, size);

      // Access may have been revoked while the server was answering.
      await this.#grant(requestId, user.id);
      if (owner.readyState !== owner.OPEN) throw new Error('The browser went away.');

      const session = await this.#db.one<{ id: string }>(
        'INSERT INTO sessions (request_id, credential_id, user_id, client_ip) VALUES ($1,$2,$3,$4) RETURNING id',
        [requestId, grant.credential_id, user.id, user.ip],
      );
      id = session!.id;
      recorder = await this.#store.start(id, (error) => {
        this.#log.error({ err: error, session: id }, 'recording failed');
        void this.end(id!, 'Recording failed, so the session was stopped');
      });
      const sealedKey = this.#vault.encrypt(recorder.key, recordingKeyContext(id));
      await this.#db.tx(async (client) => {
        await client.query('UPDATE sessions SET recording_key = $2 WHERE id = $1', [id, sealedKey]);
        await client.query('UPDATE requests SET used_at = coalesce(used_at, now()) WHERE id = $1', [requestId]);
        await this.#audit.logIn(client, actor, 'session.started', label, { session: id });
      });

      const live: Live = {
        id, requestId, label, actor, ssh, channel, recorder, owner, ...size,
        userId: user.id,
        credentialId: grant.credential_id,
        loginHash: user.loginHash,
        expiresAt: grant.expires_at,
        lastInput: Date.now(),
        locked: false,
        backlog: '',
        watchers: new Map(),
        ending: null,
      };
      this.#live.set(id, live);
      this.#wire(live);
    } catch (error) {
      ssh?.end();
      if (id && !this.#live.has(id)) {
        await recorder?.stop().catch(() => {});
        await this.#db.pool.query("UPDATE sessions SET ended_at = now(), end_reason = 'Could not start', recording_state = 'partial' WHERE id = $1", [id]);
      }
      await this.#audit.log(actor, 'session.failed', label, { error: messageOf(error) });
      throw error;
    } finally {
      this.#opening.delete(requestId);
    }
  }

  #wire(live: Live): void {
    const { channel, owner, recorder } = live;
    recorder.add('r', `${live.cols}x${live.rows}`);
    send(owner, { t: 'ready', id: live.id, expiresAt: live.expiresAt });

    const onOutput = (decoder: StringDecoder) => (chunk: Buffer) => {
      const text = decoder.write(chunk);
      if (!text || live.ending) return;
      recorder.add('o', text);
      live.backlog = (live.backlog + text).slice(-BACKLOG_CHARS);
      send(owner, { t: 'o', d: text });
      for (const watcher of live.watchers.keys()) {
        // A watcher that cannot keep up is dropped so that it never slows the session down.
        if (watcher.bufferedAmount > HIGH_WATER * 4) watcher.close(1013, 'Too slow');
        else send(watcher, { t: 'o', d: text });
      }
      if (owner.bufferedAmount > HIGH_WATER) {
        channel.pause();
        const timer = setInterval(() => {
          if (owner.bufferedAmount < HIGH_WATER / 2 || owner.readyState !== owner.OPEN) {
            clearInterval(timer);
            channel.resume();
          }
        }, 50);
      }
    };
    channel.on('data', onOutput(new StringDecoder('utf8')));
    channel.stderr.on('data', onOutput(new StringDecoder('utf8')));
    channel.on('error', (error: Error) => this.#log.warn({ err: error, session: live.id }, 'channel error'));
    channel.on('close', () => void this.end(live.id, 'The server closed the session'));

    owner.on('message', (raw) => {
      if (live.ending) return;
      let message: { t?: unknown; d?: unknown; c?: unknown; r?: unknown };
      try {
        message = JSON.parse(raw.toString());
      } catch {
        return;
      }
      if (message.t === 'i' && typeof message.d === 'string') {
        if (live.locked || live.expiresAt.getTime() <= Date.now()) return;
        live.lastInput = Date.now();
        channel.write(message.d);
      } else if (message.t === 'r') {
        Object.assign(live, clampSize(message.c, message.r));
        channel.setWindow(live.rows, live.cols, 0, 0);
        recorder.add('r', `${live.cols}x${live.rows}`);
        for (const watcher of live.watchers.keys()) send(watcher, { t: 'r', c: live.cols, r: live.rows });
      }
    });
    owner.on('close', () => void this.end(live.id, 'The browser was closed'));
    if (owner.readyState !== owner.OPEN) void this.end(live.id, 'The browser was closed');
  }

  watch(id: string, socket: WebSocket, loginHash: string): void {
    const live = this.#live.get(id);
    if (!live || live.ending) throw notFound('Live session');
    send(socket, { t: 'r', c: live.cols, r: live.rows });
    send(socket, { t: 'o', d: live.backlog });
    send(socket, { t: 'lock', v: live.locked });
    live.watchers.set(socket, loginHash);
    socket.on('close', () => live.watchers.delete(socket));
  }

  async setLocked(id: string, locked: boolean, actor: Actor): Promise<void> {
    const live = this.#live.get(id);
    if (!live || live.ending) throw notFound('Live session');
    live.locked = locked;
    for (const socket of [live.owner, ...live.watchers.keys()]) send(socket, { t: 'lock', v: locked });
    await this.#audit.log(actor, locked ? 'session.locked' : 'session.unlocked', live.label, { session: id, user: live.actor.name });
  }

  end(id: string, reason: string, by?: Actor): Promise<void> {
    const live = this.#live.get(id);
    if (!live) return Promise.resolve();
    return (live.ending ??= this.#finish(live, reason, by));
  }

  async #finish(live: Live, reason: string, by?: Actor): Promise<void> {
    // Cut the connection before anything that can fail or wait.
    live.channel.close();
    live.ssh.end();
    setTimeout(() => live.ssh.destroy(), 2000).unref();
    for (const socket of [live.owner, ...live.watchers.keys()]) {
      send(socket, { t: 'end', reason });
      socket.close(1000);
    }
    try {
      let recording: Awaited<ReturnType<Recorder['stop']>> | null = null;
      try {
        recording = await live.recorder.stop();
      } catch (error) {
        this.#log.error({ err: error, session: live.id }, 'recording was not closed cleanly');
      }
      await this.#db.tx(async (client) => {
        await client.query(
          `UPDATE sessions SET ended_at = now(), end_reason = $2, recording_state = $3, recording_bytes = $4, recording_sha256 = $5, duration_ms = $6 WHERE id = $1`,
          [live.id, reason, recording ? 'complete' : 'partial', recording?.bytes ?? live.recorder.bytes, recording?.sha256, recording?.durationMs ?? live.recorder.elapsed],
        );
        await this.#audit.logIn(client, by ?? live.actor, 'session.ended', live.label, {
          session: live.id, reason, user: live.actor.name, recordingSha256: recording?.sha256 ?? null,
        });
      });
    } catch (error) {
      this.#log.error({ err: error, session: live.id }, 'session end was not saved');
    } finally {
      this.#live.delete(live.id);
    }
  }

  async endWhere(match: (live: Pick<Live, 'requestId' | 'userId' | 'loginHash' | 'credentialId'>) => boolean, reason: string, by?: Actor): Promise<void> {
    await Promise.all([...this.#live.values()].filter(match).map((live) => this.end(live.id, reason, by)));
  }

  /** Logins with a live session where the person typed since `since`. Typing in a session keeps the console login alive. */
  activeLogins(since: number): string[] {
    return [...this.#live.values()].filter((l) => l.lastInput >= since).map((l) => l.loginHash);
  }

  /** Called every few seconds: ends sessions whose time is up, that sit idle, or whose login or approval is gone. */
  async sweep(): Promise<void> {
    if (!this.#live.size) return;
    const now = Date.now();
    const idleMs = this.#settings.current.sessionIdleMinutes * 60_000;
    const live = [...this.#live.values()];
    const valid = new Set(
      (
        await this.#db.rows<{ id: string }>(
          "SELECT r.id FROM requests r JOIN users u ON u.id = r.requester_id WHERE r.id = ANY($1) AND r.status = 'approved' AND u.active",
          [live.map((l) => l.requestId)],
        )
      ).map((r) => r.id),
    );
    const logins = new Set((await this.#db.rows<{ h: string }>("SELECT encode(token_hash, 'hex') AS h FROM auth_sessions")).map((r) => r.h));
    for (const l of live) {
      for (const [socket, login] of l.watchers) if (!logins.has(login)) socket.close(1008, 'Signed out');
      if (l.expiresAt.getTime() <= now) void this.end(l.id, 'Access time ran out');
      else if (!valid.has(l.requestId)) void this.end(l.id, 'Access was revoked');
      else if (!logins.has(l.loginHash)) void this.end(l.id, 'The console login ended');
      else if (now - l.lastInput > idleMs) void this.end(l.id, 'No activity');
    }
  }
}
