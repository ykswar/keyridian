import { randomUUID } from 'node:crypto';
import { posix } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import type { FastifyBaseLogger } from 'fastify';
import type { WebSocket } from 'ws';
import type { Client } from 'ssh2';
import { STILL_ALLOWED } from './access.ts';
import type { Actor, Audit } from './audit.ts';
import { CommandReader, HIDDEN, RUNS_LINE } from './commands.ts';
import type { CommandRule, CommandRules, Scope } from './commands.ts';
import { describe, GuardWatch, readGuard, readingsOf } from './guard.ts';
import type { GuardState, Opened } from './guard.ts';
import type { Config } from './config.ts';
import type { Vault } from './crypto.ts';
import type { Db, Queryable } from './db.ts';
import { clampScreen, filterInput, joinDesktop, openDesktop, openScreen } from './desktop.ts';
import type { Desktop, Screen } from './desktop.ts';
import { conflict, forbidden, HttpError, messageOf, notFound } from './errors.ts';
import { DriveFiles, SftpFiles } from './files.ts';
import type { Files } from './files.ts';
import type { Recorder, RecordingStore } from './recorder.ts';
import { secretContext } from './rotation.ts';
import type { SettingsStore } from './settings.ts';
import { connect, shell } from './ssh.ts';
import { describePage, openBrowser, PageLog, readingsOfPage } from './web.ts';
import type { Browser, LoginState, WebAsk } from './web.ts';

const BACKLOG_CHARS = 200_000;
const HIGH_WATER = 1024 * 1024;
const MAX_WAITING_INPUT = 1024 * 1024;
const CLOSE_FIRST_MS = 1000;
const MAX_TRANSFERS = 5;
/** How many files of the largest size fit in the drive of a desktop session. */
const DRIVE_FILES = 5;

/** What people can open a session on. */
export const SESSION_PROTOCOLS = ['ssh', 'rdp', 'web'];

export const recordingKeyContext = (sessionId: string) => `recording-key:${sessionId}`;

/** The connection to the server, whichever protocol it speaks. */
interface Link {
  write(text: string): void;
  resize(cols: number, rows: number): void;
  pause(): void;
  resume(): void;
  close(): void;
}

interface Live {
  id: string;
  link: Link;
  /** Name of the connection at guacd. Null for a terminal. */
  desktop: string | null;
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
  /** Null for a desktop, where nobody types command lines that Keyridian could read. */
  reader: CommandReader | null;
  /** What Windows Guard reports from inside a Windows desktop. Null for a terminal. */
  guard: { watch: GuardWatch; tell: (line: string) => void } | null;
  /** The browser of a session on a web application. */
  web: { browser: Browser; log: PageLog; stopped: PageLog; signingIn: boolean } | null;
  /** Null when the policy does not allow files, or the session has none. */
  files: Files | null;
  /** The folder that a Windows desktop sees as a drive. */
  drive: DriveFiles | null;
  transfers: Set<AbortController>;
  /** Input is handled one message at a time, because a line is checked before it runs. On a desktop, this keeps the log in order. */
  input: Promise<void>;
  waitingInput: number;
  cols: number;
  rows: number;
  backlog: string;
  recorder: Recorder;
  owner: WebSocket;
  /** Each watcher with the console login it belongs to. */
  watchers: Map<WebSocket, string>;
  ending: Promise<void> | null;
}

/** What someone needs to move files in their own live session. */
export interface FileDesk {
  session: string;
  label: string;
  actor: Actor;
  elapsed: number;
  files: Files;
  /** Announces a transfer. The signal says that it has to stop. */
  transfer(): { signal: AbortSignal; touch: () => void; done: () => void };
}

const send = (socket: WebSocket, message: object) => {
  if (socket.readyState === socket.OPEN) socket.send(JSON.stringify(message));
};

export const clampSize = (cols: unknown, rows: unknown, width?: unknown, height?: unknown) => ({
  ...clampScreen(width, height),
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
  #guacd: Config['guacd'];
  #browser: Config['browser'];
  #exchange: Config['exchange'];

  constructor(deps: { rules: CommandRules; guacd: Config['guacd']; browser: Config['browser']; exchange: Config['exchange']; db: Db; vault: Vault; audit: Audit; store: RecordingStore; settings: SettingsStore; log: FastifyBaseLogger }) {
    this.#db = deps.db;
    this.#vault = deps.vault;
    this.#audit = deps.audit;
    this.#store = deps.store;
    this.#settings = deps.settings;
    this.#log = deps.log;
    this.#rules = deps.rules;
    this.#guacd = deps.guacd;
    this.#browser = deps.browser;
    this.#exchange = deps.exchange;
  }

  state(id: string): { locked: boolean; lockedBy: string; expiresAt: Date; guard: GuardState | null } | null {
    const live = this.#live.get(id);
    return live && !live.ending ? { locked: live.locked, lockedBy: live.lockedBy, expiresAt: live.expiresAt, guard: live.guard?.watch.state() ?? null } : null;
  }

  async #grant(requestId: string, userId: string) {
    const grant = await this.#db.one(
      `SELECT r.id, r.expires_at, r.credential_id, c.username, c.kind, c.secret, a.name AS asset_name, a.address, a.port, a.protocol, a.host_key, a.type, a.enclave_id, a.archetype_id, a.id AS asset_id, a.guard_seen_at,
              a.web_url, a.web_hosts, a.web_user_field, a.web_password_field, a.web_submit_button, r.direct OR p.allow_files AS files
       FROM requests r JOIN credentials c ON c.id = r.credential_id JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id
       WHERE r.id = $1 AND r.requester_id = $2 AND r.mode = 'session' AND r.status = 'approved' AND r.expires_at > now() AND ${STILL_ALLOWED}`,
      [requestId, userId],
    );
    if (!grant) throw new HttpError(403, 'forbidden', 'This access is not approved or has already ended.');
    return grant;
  }

  async open(owner: WebSocket, requestId: string, user: Actor & { id: string; loginHash: string }, size: { cols: number; rows: number } & Screen): Promise<void> {
    const grant = await this.#grant(requestId, user.id);
    if (!SESSION_PROTOCOLS.includes(grant.protocol)) throw conflict('Sessions open on SSH, RDP and web assets only.');
    const guacd = this.#guacd;
    if (grant.protocol !== 'ssh' && !guacd) throw conflict('The desktop gateway (guacd) is not set up on this Keyridian server.');
    if (grant.protocol === 'web' && !this.#browser) throw conflict('The browser service is not set up on this Keyridian server.');
    if (this.#opening.has(requestId) || [...this.#live.values()].some((l) => l.requestId === requestId)) {
      throw conflict('A session for this request is already open.');
    }
    this.#opening.add(requestId);
    let link: Link | undefined;
    // What the server sends, or that it left, before the session is ready to take it.
    const early: string[] = [];
    const earlyGuard: string[] = [];
    let gone = '';
    let onOutput = (text: string): void => void early.push(text);
    let onGuard = (line: string): void => void earlyGuard.push(line);
    let onGone = (reason: string): void => void (gone = reason);
    let recorder: Recorder | undefined;
    let drive: DriveFiles | null = null;
    let id: string | undefined;
    const label = `${grant.username} on ${grant.asset_name}`;
    const actor: Actor = { id: user.id, name: user.name, ip: user.ip };
    try {
      const secret = this.#vault.decrypt(grant.secret, secretContext(grant.credential_id)).toString();
      let desktop: Desktop | null = null;
      let browser: Browser | null = null;
      let files: Files | null = null;
      // The browser opens nothing before signIn(), so there is a session by the time it asks.
      const inBrowser = (handle: (live: Live) => void) => void (id && this.#live.has(id) && handle(this.#live.get(id)!));
      if (grant.protocol === 'rdp') {
        const folder = randomUUID();
        if (grant.files && this.#exchange) {
          files = drive = await DriveFiles.create(this.#exchange, folder).catch((error) => {
            this.#log.error({ err: error }, 'the folder for files could not be made, so this session has none');
            return null;
          });
        }
        desktop = await openDesktop(guacd!, grant, { username: grant.username, secret }, size, drive && posix.join(this.#exchange!.guacd, folder), { onData: (text) => onOutput(text), onClose: (reason) => onGone(reason), onGuard: (line) => onGuard(line) });
        link = { ...desktop, resize: () => {} };
      } else if (grant.protocol === 'web') {
        const opened = (browser = await openBrowser(this.#browser!, grant, { username: grant.username, secret }, size, {
          onAsk: (ask) => inBrowser((live) => this.#asked(live, ask)),
          onMoved: (url) => inBrowser((live) => this.#moved(live, url)),
          onLogin: (state) => inBrowser((live) => this.#signedIn(live, state)),
          onRefused: (host) => this.#refused(grant.asset_id, host),
          onClose: () => onGone('The browser was closed'),
        }));
        // Known from here on, so that a failure below closes the browser too.
        link = { write: () => {}, resize: () => {}, pause: () => {}, resume: () => {}, close: opened.close };
        const screen = (desktop = await openScreen(guacd!, opened.screen, size, { onData: (text) => onOutput(text), onClose: (reason) => onGone(reason) }));
        link = { ...screen, resize: () => {}, close: () => (screen.close(), opened.close()) };
      } else {
        const ssh = await connect(grant, { username: grant.username, kind: grant.kind, secret });
        if (grant.files) files = new SftpFiles(ssh);
        ssh.on('error', (error) => this.#log.warn({ err: error, session: id }, 'ssh error'));
        try {
          link = await this.#terminal(ssh, size, (text) => onOutput(text), (reason) => onGone(reason));
        } catch (error) {
          ssh.end();
          throw error;
        }
      }

      // Access may have been revoked while the server was answering.
      await this.#grant(requestId, user.id);
      if (owner.readyState !== owner.OPEN) throw new Error('The browser went away.');

      const session = await this.#db.one<{ id: string }>(
        'INSERT INTO sessions (request_id, credential_id, user_id, client_ip, kind) VALUES ($1,$2,$3,$4,$5) RETURNING id',
        [requestId, grant.credential_id, user.id, user.ip, desktop ? 'desktop' : 'terminal'],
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
        id, requestId, label, actor, link, recorder, owner,
        desktop: desktop?.id ?? null,
        cols: size.cols,
        rows: size.rows,
        userId: user.id,
        credentialId: grant.credential_id,
        loginHash: user.loginHash,
        expiresAt: grant.expires_at,
        lastInput: Date.now(),
        locked: false,
        lockedBy: '',
        scope: { type: grant.type, enclaveId: grant.enclave_id, archetypeId: grant.archetype_id },
        reader: desktop ? null : new CommandReader(size.cols, size.rows),
        guard: desktop && grant.type === 'windows' ? { watch: new GuardWatch(!!grant.guard_seen_at), tell: desktop.tell } : null,
        web: browser && { browser, log: new PageLog(), stopped: new PageLog(), signingIn: true },
        files,
        drive,
        transfers: new Set(),
        input: Promise.resolve(),
        waitingInput: 0,
        backlog: '',
        watchers: new Map(),
        ending: null,
      };
      this.#live.set(id, live);
      onOutput = this.#wire(live);
      onGone = (reason) => void this.end(live.id, reason);
      onGuard = (line) => this.#hear(live, grant.asset_id, line);
      for (const text of early.splice(0)) onOutput(text);
      for (const line of earlyGuard.splice(0)) onGuard(line);
      if (gone) onGone(gone);
      else browser?.signIn();
    } catch (error) {
      link?.close();
      if (!id || !this.#live.has(id)) await (drive as DriveFiles | null)?.remove().catch(() => {});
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

  async #terminal(ssh: Client, size: { cols: number; rows: number }, onOutput: (text: string) => void, onGone: (reason: string) => void): Promise<Link> {
    const channel = await shell(ssh, size);
    for (const stream of [channel, channel.stderr]) {
      const decoder = new StringDecoder('utf8');
      stream.on('data', (chunk: Buffer) => onOutput(decoder.write(chunk)));
    }
    channel.on('error', (error: Error) => this.#log.warn({ err: error }, 'channel error'));
    channel.on('close', () => onGone('The server closed the session'));
    return {
      write: (text) => channel.write(text),
      resize: (cols, rows) => channel.setWindow(rows, cols, 0, 0),
      pause: () => channel.pause(),
      resume: () => channel.resume(),
      close: () => {
        channel.close();
        ssh.end();
        setTimeout(() => ssh.destroy(), 2000).unref();
      },
    };
  }

  /** Shows text to everyone who looks at the session, and records it. */
  #show(live: Live, text: string): void {
    live.recorder.add('o', text);
    send(live.owner, { t: 'o', d: text });
    // People who watch a desktop have their own connection to it.
    if (!live.reader) return;
    live.reader.output(text);
    live.backlog = (live.backlog + text).slice(-BACKLOG_CHARS);
    for (const watcher of live.watchers.keys()) {
      // A watcher that cannot keep up is dropped so that it never slows the session down.
      if (watcher.bufferedAmount > HIGH_WATER * 4) watcher.close(1013, 'Too slow');
      else send(watcher, { t: 'o', d: text });
    }
  }

  /** Passes keys on to the server. A line only runs after it was checked against the command rules and logged. */
  async #type(live: Live, reader: CommandReader, text: string): Promise<void> {
    const usable = () => !live.ending && !live.locked && live.expiresAt.getTime() > Date.now();
    for (let rest = text; rest && usable(); ) {
      const at = rest.search(RUNS_LINE);
      const keys = at < 0 ? rest : rest.slice(0, at);
      if (keys) {
        await reader.keys(keys);
        live.link.write(keys);
      }
      if (at < 0) return;
      const { command, readings } = await reader.submit(rest[at]);
      if (!usable()) return reader.held();
      const rule = readings.length ? this.#rules.find(readings, live.scope) : null;
      if (rule) return this.#enforce(live, reader, rule, command ?? HIDDEN);
      if (command) await this.#logCommand(this.#db.pool, live, command, 'run', '');
      if (!usable()) return reader.held();
      live.link.write(rest[at]);
      rest = rest.slice(at + 1);
    }
  }

  async #logCommand(client: Queryable, live: Live, command: string, outcome: string, rule: string): Promise<void> {
    await client.query('INSERT INTO session_commands (session_id, at, offset_ms, command, outcome, rule) VALUES ($1, now(), $2, $3, $4, $5)', [
      // PostgreSQL cannot store a NUL.
      live.id, live.recorder.elapsed, command.replaceAll('\0', ''), outcome, rule,
    ]);
  }

  async #enforce(live: Live, reader: CommandReader, rule: CommandRule, command: string): Promise<void> {
    const did = { block: 'Command blocked', suspend: 'Session suspended', terminate: 'Session ended' }[rule.action];
    if (rule.action === 'suspend') {
      live.locked = true;
      live.lockedBy = rule.name;
    }
    // Ctrl-C drops the line, so that it cannot run later.
    if (rule.action !== 'terminate') live.link.write('\x03');
    reader.held();
    this.#show(live, `\r\n\x1b[1;31m[Keyridian] ${did} by the rule "${rule.name}".${rule.note ? ` ${rule.note}` : ''}\x1b[0m\r\n`);
    // Cut the session first, and log after: a slow database must not keep it open.
    const ended = rule.action === 'terminate' ? this.end(live.id, `Ended by the command rule "${rule.name}"`) : undefined;
    if (rule.action === 'suspend') this.#sayLocked(live);
    await this.#logStopped(live, rule, command);
    await ended;
  }

  #logStopped(live: Live, rule: CommandRule, command: string): Promise<void> {
    return this.#db.tx(async (client) => {
      await this.#logCommand(client, live, command, rule.action, rule.name);
      await this.#audit.logIn(client, live.actor, `command.${rule.action}`, live.label, { session: live.id, command: command.slice(0, 500), rule: rule.name });
    });
  }

  /** Takes a line from Windows Guard. */
  #hear(live: Live, assetId: string, line: string): void {
    const message = live.guard && !live.ending ? readGuard(line) : null;
    if (!message) return;
    const { watch } = live.guard!;
    watch.heard();
    let work: Promise<unknown> | undefined;
    if (message.t === 'hello') work = this.#db.pool.query('UPDATE assets SET guard_seen_at = now() WHERE id = $1', [assetId]);
    else if (message.t === 'open') work = this.#opened(live, message);
    else if (message.t === 'stuck') {
      const rule = watch.couldNotClose(message.id);
      // Whatever a rule forbids is still open, so nobody gets to use it.
      if (rule && !live.locked) work = this.#stopDesktop(live, { ...rule, action: 'suspend' }, '(could not be closed)');
    }
    work?.catch((error) => {
      this.#log.error({ err: error, session: live.id }, 'a report from Windows Guard could not be handled');
      return this.end(live.id, 'What was opened could not be logged, so the session was stopped');
    });
  }

  /** Something opened on a Windows desktop. It is there already, so a rule closes it again. */
  async #opened(live: Live, opened: Opened): Promise<void> {
    const { watch, tell } = live.guard!;
    const rule = this.#rules.find(readingsOf(opened), live.scope, opened.title);
    if (!rule) {
      const entry = watch.entry(opened);
      if (entry) await this.#inOrder(live, () => this.#logCommand(this.#db.pool, live, entry, 'run', ''));
      return;
    }
    tell(JSON.stringify({ t: 'close', id: opened.id }));
    watch.closing(opened.id, rule);
    if (watch.isNews(rule)) await this.#stopDesktop(live, rule, describe(opened));
  }

  /** A browser wants to open a page or send something. It waits for the answer. */
  #asked(live: Live, ask: WebAsk): void {
    const { browser, log, stopped } = live.web!;
    if (live.ending || live.expiresAt.getTime() <= Date.now()) return browser.answer(ask.id, false);
    const what = describePage(ask.method, ask.url);
    const rule = this.#rules.find(readingsOfPage(ask.method, ask.url), live.scope);
    if (rule) {
      browser.answer(ask.id, false);
      if (stopped.entry(`${rule.id} ${what}`)) this.#orEnd(live, this.#stopDesktop(live, rule, what));
      return;
    }
    const entry = ask.what === 'read' ? null : log.entry(what, ask.what === 'page');
    if (!entry) return browser.answer(ask.id, true);
    // Written down first, as with a command.
    this.#orEnd(live, this.#inOrder(live, () => this.#logCommand(this.#db.pool, live, entry, 'run', '')).then(() => browser.answer(ask.id, !live.ending)));
  }

  #moved(live: Live, url: string): void {
    if (live.ending) return;
    const { browser, log, stopped } = live.web!;
    const what = describePage('GET', url);
    const rule = this.#rules.find(readingsOfPage('GET', url), live.scope);
    if (rule) {
      browser.leave(url);
      if (stopped.entry(`${rule.id} ${what}`)) this.#orEnd(live, this.#stopDesktop(live, rule, what));
      return;
    }
    const entry = log.entry(what, true);
    if (entry) this.#orEnd(live, this.#inOrder(live, () => this.#logCommand(this.#db.pool, live, entry, 'run', '')));
  }

  #signedIn(live: Live, state: LoginState): void {
    if (live.ending) return;
    live.web!.signingIn = false;
    live.lastInput = Date.now();
    send(live.owner, { t: 'login', state });
    if (state !== 'ok') this.#orEnd(live, this.#audit.log(live.actor, 'session.login_failed', live.label, { session: live.id, why: state === 'no-form' ? 'No sign-in form was found' : 'The application did not accept the sign-in' }));
  }

  /** Remembers which hosts the pages of an asset asked for in vain, so that an administrator can allow them. */
  #refused(assetId: string, host: string): void {
    this.#db.pool
      .query('UPDATE assets SET web_refused = array_append(web_refused, $2) WHERE id = $1 AND $2 <> ALL(web_refused) AND cardinality(web_refused) < 50', [assetId, host])
      .catch((error) => this.#log.warn({ err: error }, 'a refused host was not saved'));
  }

  /** What cannot be written down must not go on. */
  #orEnd(live: Live, work: Promise<unknown>): void {
    work.catch((error) => {
      this.#log.error({ err: error, session: live.id }, 'what a browser did could not be handled');
      return this.end(live.id, 'What was opened could not be logged, so the session was stopped');
    });
  }

  async #stopDesktop(live: Live, rule: CommandRule, what: string): Promise<void> {
    if (rule.action !== 'block') {
      live.locked = true;
      live.lockedBy = rule.name;
      this.#sayLocked(live);
    }
    send(live.owner, { t: 'rule', action: rule.action, rule: rule.name, note: rule.note, what });
    // The guard needs a moment to close it. Otherwise it is still open at the next sign-in.
    if (rule.action === 'terminate') setTimeout(() => void this.end(live.id, `Ended by the command rule "${rule.name}"`), CLOSE_FIRST_MS).unref();
    await this.#inOrder(live, () => this.#logStopped(live, rule, what));
  }

  /** Reports come faster than the database writes, and the log has to keep their order. */
  #inOrder(live: Live, write: () => Promise<void>): Promise<void> {
    const written = live.input.then(write);
    live.input = written.catch(() => {});
    return written;
  }

  #sayLocked(live: Live): void {
    if (live.locked) for (const transfer of live.transfers) transfer.abort();
    for (const socket of [live.owner, ...live.watchers.keys()]) send(socket, { t: 'lock', v: live.locked, by: live.lockedBy });
  }

  /** Connects the browser, and returns what to do with output from the server. */
  #wire(live: Live): (text: string) => void {
    const { link, owner, recorder, reader } = live;
    if (reader) recorder.add('r', `${live.cols}x${live.rows}`);
    send(owner, { t: 'ready', id: live.id, expiresAt: live.expiresAt, files: live.drive ? 'drive' : live.files ? 'server' : null });

    const behind = () => Math.max(owner.bufferedAmount, reader?.waiting ?? 0);
    let paused = false;
    const onOutput = (text: string) => {
      if (!text || live.ending) return;
      this.#show(live, text);
      if (behind() > HIGH_WATER && !paused) {
        paused = true;
        link.pause();
        const timer = setInterval(() => {
          if (behind() < HIGH_WATER / 2 || owner.readyState !== owner.OPEN) {
            clearInterval(timer);
            paused = false;
            link.resume();
          }
        }, 50);
      }
    };

    owner.on('message', (raw) => {
      if (live.ending) return;
      let message: { t?: unknown; d?: unknown; c?: unknown; r?: unknown };
      try {
        message = JSON.parse(raw.toString());
      } catch {
        return;
      }
      if (message.t === 'i' && typeof message.d === 'string' && !reader) {
        const input = filterInput(message.d, live.locked || !!live.web?.signingIn || live.expiresAt.getTime() <= Date.now());
        if (!input) return void this.end(live.id, 'The browser sent something Keyridian does not understand');
        if (input.active) live.lastInput = Date.now();
        if (input.keep) link.write(input.keep);
        // The server does not send the pointer back, so the recording gets it from here.
        if (input.mouse) recorder.add('o', input.mouse);
      } else if (message.t === 'i' && typeof message.d === 'string' && reader) {
        if (live.locked || live.expiresAt.getTime() <= Date.now()) return;
        live.lastInput = Date.now();
        const text = message.d;
        live.waitingInput += text.length;
        if (live.waitingInput > MAX_WAITING_INPUT) return void this.end(live.id, 'Too much input at once');
        live.input = live.input
          .then(() => this.#type(live, reader, text))
          .catch((error) => {
            this.#log.error({ err: error, session: live.id }, 'input could not be checked');
            return this.end(live.id, 'A command could not be logged, so the session was stopped');
          })
          .finally(() => (live.waitingInput -= text.length));
      } else if (message.t === 'r' && reader) {
        Object.assign(live, clampSize(message.c, message.r));
        reader.resize(live.cols, live.rows);
        link.resize(live.cols, live.rows);
        recorder.add('r', `${live.cols}x${live.rows}`);
        for (const watcher of live.watchers.keys()) send(watcher, { t: 'r', c: live.cols, r: live.rows });
      }
    });
    owner.on('close', () => void this.end(live.id, 'The browser was closed'));
    if (owner.readyState !== owner.OPEN) void this.end(live.id, 'The browser was closed');
    return onOutput;
  }

  async watch(id: string, socket: WebSocket, loginHash: string): Promise<void> {
    const live = this.#live.get(id);
    if (!live || live.ending) throw notFound('Live session');
    if (live.desktop) return this.#watchDesktop(live, live.desktop, socket, loginHash);
    send(socket, { t: 'r', c: live.cols, r: live.rows });
    send(socket, { t: 'o', d: live.backlog });
    send(socket, { t: 'lock', v: live.locked, by: live.lockedBy });
    live.watchers.set(socket, loginHash);
    socket.on('close', () => live.watchers.delete(socket));
  }

  async #watchDesktop(live: Live, name: string, socket: WebSocket, loginHash: string): Promise<void> {
    const view = await joinDesktop(this.#guacd!, name, {
      onData: (text) => void (socket.bufferedAmount > HIGH_WATER * 4 ? socket.close(1013, 'Too slow') : send(socket, { t: 'o', d: text })),
      onClose: () => socket.close(1000),
    });
    socket.on('close', () => {
      view.close();
      live.watchers.delete(socket);
    });
    if (live.ending || socket.readyState !== socket.OPEN) {
      view.close();
      return socket.close(1000);
    }
    live.watchers.set(socket, loginHash);
    send(socket, { t: 'lock', v: live.locked, by: live.lockedBy });
    socket.on('message', (raw) => {
      try {
        const message = JSON.parse(raw.toString());
        // Always as if locked: only the signs of life get through, so watching stays watching.
        const input = typeof message.d === 'string' ? filterInput(message.d, true) : null;
        if (input?.keep) view.write(input.keep);
      } catch {
        socket.close(1008);
      }
    });
  }

  /** Lets someone at the files of their own session, as long as they may type in it. */
  files(id: string, userId: string): FileDesk {
    const live = this.#live.get(id);
    if (!live || live.ending || live.userId !== userId || live.expiresAt.getTime() <= Date.now()) throw notFound('Live session');
    if (!live.files) throw forbidden('This session has no file transfer. The policy of the account decides that.');
    if (live.locked) throw conflict('This session is locked, so files stay where they are.');
    const touch = () => void (live.lastInput = Date.now());
    return {
      session: live.id, label: live.label, actor: live.actor, elapsed: live.recorder.elapsed, files: live.files,
      transfer: () => {
        // Time may have passed since the check above.
        if (live.ending || live.locked) throw conflict('This session is locked or over.');
        if (live.transfers.size >= MAX_TRANSFERS) throw conflict(`At most ${MAX_TRANSFERS} files can move at the same time.`);
        const stop = new AbortController();
        live.transfers.add(stop);
        touch();
        return { signal: stop.signal, touch, done: () => void live.transfers.delete(stop) };
      },
    };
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
    live.link.close();
    for (const transfer of live.transfers) transfer.abort();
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
      live.reader?.dispose();
      this.#live.delete(live.id);
      // guacd may still be writing for a moment. What it leaves goes at the next start.
      setTimeout(() => void live.drive?.remove().catch((error) => this.#log.error({ err: error, session: live.id }, 'files of a session were not removed')), CLOSE_FIRST_MS);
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
    const driveLimit = this.#settings.current.maxFileMb * DRIVE_FILES * 1024 * 1024;
    const live = [...this.#live.values()];
    const valid = new Set(
      (
        await this.#db.rows<{ id: string }>(
          `SELECT r.id FROM requests r JOIN users u ON u.id = r.requester_id WHERE r.id = ANY($1) AND r.status = 'approved' AND u.active AND ${STILL_ALLOWED}`,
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
      else if (l.guard?.watch.lost(now)) void this.end(l.id, 'Windows Guard does not answer from this server');
      else if (now - l.lastInput > idleMs) void this.end(l.id, 'No activity');
      else if (l.drive && (await l.drive.size(driveLimit)) > driveLimit) void this.end(l.id, 'Too many files were put in the drive of this session');
    }
  }
}
