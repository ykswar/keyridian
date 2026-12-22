import { StringDecoder } from 'node:string_decoder';
import type { FastifyBaseLogger } from 'fastify';
import type { WebSocket } from 'ws';
import type { Client, ClientChannel } from 'ssh2';
import type { Actor, Audit } from './audit.ts';
import { CommandReader, HIDDEN, RUNS_LINE } from './commands.ts';
import type { CommandRule, CommandRules, Scope } from './commands.ts';
import type { Vault } from './crypto.ts';
import type { Db, Queryable } from './db.ts';
import { conflict, forbidden, HttpError, messageOf, notFound } from './errors.ts';
import type { Recorder, RecordingStore } from './recorder.ts';
import { secretContext } from './rotation.ts';
import type { SettingsStore } from './settings.ts';
import { connect, shell } from './ssh.ts';

const BACKLOG_CHARS = 200_000;
const HIGH_WATER = 1024 * 1024;
const MAX_WAITING_INPUT = 1024 * 1024;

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
  /** Name of the command rule that suspended the session, if one did. */
  lockedBy: string;
  scope: Scope;
  reader: CommandReader;
  /** Input is handled one message at a time, because a line is checked before it runs. */
  input: Promise<void>;
  waitingInput: number;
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
  #rules: CommandRules;

  constructor(deps: { rules: CommandRules; db: Db; vault: Vault; audit: Audit; store: RecordingStore; settings: SettingsStore; log: FastifyBaseLogger }) {
    this.#db = deps.db;
    this.#vault = deps.vault;
    this.#audit = deps.audit;
    this.#store = deps.store;
    this.#settings = deps.settings;
    this.#log = deps.log;
    this.#rules = deps.rules;
  }

  state(id: string): { locked: boolean; lockedBy: string; expiresAt: Date } | null {
    const live = this.#live.get(id);
    return live && !live.ending ? { locked: live.locked, lockedBy: live.lockedBy, expiresAt: live.expiresAt } : null;
  }

  async #grant(requestId: string, userId: string) {
    const grant = await this.#db.one(
      `SELECT r.id, r.expires_at, r.credential_id, c.username, c.kind, c.secret, a.name AS asset_name, a.address, a.port, a.protocol, a.host_key, a.type, a.enclave_id, a.archetype_id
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
        lockedBy: '',
        scope: { type: grant.type, enclaveId: grant.enclave_id, archetypeId: grant.archetype_id },
        reader: new CommandReader(size.cols, size.rows),
        input: Promise.resolve(),
        waitingInput: 0,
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

  /** Shows text to everyone who looks at the session, and records it. */
  #show(live: Live, text: string): void {
    live.recorder.add('o', text);
    live.reader.output(text);
    live.backlog = (live.backlog + text).slice(-BACKLOG_CHARS);
    send(live.owner, { t: 'o', d: text });
    for (const watcher of live.watchers.keys()) {
      // A watcher that cannot keep up is dropped so that it never slows the session down.
      if (watcher.bufferedAmount > HIGH_WATER * 4) watcher.close(1013, 'Too slow');
      else send(watcher, { t: 'o', d: text });
    }
  }

  /** Passes keys on to the server. A line only runs after it was checked against the command rules and logged. */
  async #type(live: Live, text: string): Promise<void> {
    const usable = () => !live.ending && !live.locked && live.expiresAt.getTime() > Date.now();
    for (let rest = text; rest && usable(); ) {
      const at = rest.search(RUNS_LINE);
      const keys = at < 0 ? rest : rest.slice(0, at);
      if (keys) {
        await live.reader.keys(keys);
        live.channel.write(keys);
      }
      if (at < 0) return;
      const { command, readings } = await live.reader.submit(rest[at]);
      if (!usable()) return live.reader.held();
      const rule = readings.length ? this.#rules.find(readings, live.scope) : null;
      if (rule) return this.#enforce(live, rule, command ?? HIDDEN);
      if (command) await this.#logCommand(this.#db.pool, live, command, 'run', '');
      if (!usable()) return live.reader.held();
      live.channel.write(rest[at]);
      rest = rest.slice(at + 1);
    }
  }

  async #logCommand(client: Queryable, live: Live, command: string, outcome: string, rule: string): Promise<void> {
    await client.query('INSERT INTO session_commands (session_id, at, offset_ms, command, outcome, rule) VALUES ($1, now(), $2, $3, $4, $5)', [
      // PostgreSQL cannot store a NUL.
      live.id, live.recorder.elapsed, command.replaceAll('\0', ''), outcome, rule,
    ]);
  }

  async #enforce(live: Live, rule: CommandRule, command: string): Promise<void> {
    const did = { block: 'Command blocked', suspend: 'Session suspended', terminate: 'Session ended' }[rule.action];
    if (rule.action === 'suspend') {
      live.locked = true;
      live.lockedBy = rule.name;
    }
    // Ctrl-C drops the line, so that it cannot run later.
    if (rule.action !== 'terminate') live.channel.write('\x03');
    live.reader.held();
    this.#show(live, `\r\n\x1b[1;31m[Keyridian] ${did} by the rule "${rule.name}".${rule.note ? ` ${rule.note}` : ''}\x1b[0m\r\n`);
    // Cut the session first, and log after: a slow database must not keep it open.
    const ended = rule.action === 'terminate' ? this.end(live.id, `Ended by the command rule "${rule.name}"`) : undefined;
    if (rule.action === 'suspend') this.#sayLocked(live);
    await this.#db.tx(async (client) => {
      await this.#logCommand(client, live, command, rule.action, rule.name);
      await this.#audit.logIn(client, live.actor, `command.${rule.action}`, live.label, { session: live.id, command: command.slice(0, 500), rule: rule.name });
    });
    await ended;
  }

  #sayLocked(live: Live): void {
    for (const socket of [live.owner, ...live.watchers.keys()]) send(socket, { t: 'lock', v: live.locked, by: live.lockedBy });
  }

  #wire(live: Live): void {
    const { channel, owner, recorder } = live;
    recorder.add('r', `${live.cols}x${live.rows}`);
    send(owner, { t: 'ready', id: live.id, expiresAt: live.expiresAt });

    const onOutput = (decoder: StringDecoder) => (chunk: Buffer) => {
      const text = decoder.write(chunk);
      if (!text || live.ending) return;
      this.#show(live, text);
      if (owner.bufferedAmount > HIGH_WATER || live.reader.waiting > HIGH_WATER) {
        channel.pause();
        const timer = setInterval(() => {
          if ((owner.bufferedAmount < HIGH_WATER / 2 && live.reader.waiting < HIGH_WATER / 2) || owner.readyState !== owner.OPEN) {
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
        const text = message.d;
        live.waitingInput += text.length;
        if (live.waitingInput > MAX_WAITING_INPUT) return void this.end(live.id, 'Too much input at once');
        live.input = live.input
          .then(() => this.#type(live, text))
          .catch((error) => {
            this.#log.error({ err: error, session: live.id }, 'input could not be checked');
            return this.end(live.id, 'A command could not be logged, so the session was stopped');
          })
          .finally(() => (live.waitingInput -= text.length));
      } else if (message.t === 'r') {
        Object.assign(live, clampSize(message.c, message.r));
        live.reader.resize(live.cols, live.rows);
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
    send(socket, { t: 'lock', v: live.locked, by: live.lockedBy });
    live.watchers.set(socket, loginHash);
    socket.on('close', () => live.watchers.delete(socket));
  }

  async setLocked(id: string, locked: boolean, actor: Actor): Promise<void> {
    const live = this.#live.get(id);
    if (!live || live.ending) throw notFound('Live session');
    if (!locked && live.lockedBy && live.userId === actor.id) throw forbidden('A command rule suspended your session, so someone else has to unlock it.');
    const rule = live.lockedBy;
    live.locked = locked;
    live.lockedBy = '';
    this.#sayLocked(live);
    await this.#audit.log(actor, locked ? 'session.locked' : 'session.unlocked', live.label, { session: id, user: live.actor.name, ...(rule && { suspendedBy: rule }) });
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
      live.reader.dispose();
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
