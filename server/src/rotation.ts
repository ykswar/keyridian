import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import type { FastifyBaseLogger } from 'fastify';
import pg from 'pg';
import type { Actor, Audit } from './audit.ts';
import type { Vault } from './crypto.ts';
import { generatePassword } from './crypto.ts';
import type { Db } from './db.ts';
import { conflict, messageOf, notFound } from './errors.ts';
import { AuthError, connect, exec, HostKeyError } from './ssh.ts';
import type { Login, SshTarget } from './ssh.ts';
import { accepted, localName, MAX_WINDOWS_PASSWORD, runWindows, WRONG_PASSWORD } from './windows.ts';
import type { WindowsJob } from './windows.ts';

export const secretContext = (credentialId: string) => `credential:${credentialId}`;

/** SQL that is true for accounts this version can rotate. Expects aliases c and a. */
export const ROTATABLE = String.raw`(c.kind = 'password' AND (
  (a.protocol = 'ssh' AND a.type IN ('linux', 'database')) OR a.protocol = 'postgres'
  OR (a.type = 'windows' AND (a.protocol = 'ssh' OR a.rotation_port IS NOT NULL) AND regexp_replace(c.username, '^\.\\', '') !~ '[\\@]')))`;

export const LINUX_USER = /^[a-z_][a-z0-9_.-]{0,31}$/i;

interface Row {
  id: string;
  asset_id: string;
  username: string;
  kind: 'password' | 'ssh_key';
  secret: Buffer;
  pending_secret: Buffer | null;
  asset_name: string;
  address: string;
  port: number;
  protocol: 'ssh' | 'postgres' | 'rdp' | 'web';
  host_key: string | null;
  type: string;
  rotation_port: number | null;
  rotation_key: string | null;
  tls_mode: 'off' | 'require' | 'verify';
  password_length: number;
  rotation_days: number | null;
  rotatable: boolean;
}

type Probe = { state: 'ok' } | { state: 'refused' | 'error'; message: string };

/** The same verifier psql's \password sends, so the server and its logs never see the new password. */
export function scramVerifier(password: string, salt = randomBytes(16), iterations = 4096): string {
  const salted = pbkdf2Sync(password, salt, iterations, 32, 'sha256');
  const hmac = (label: string) => createHmac('sha256', salted).update(label).digest();
  const storedKey = createHash('sha256').update(hmac('Client Key')).digest('base64');
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${storedKey}:${hmac('Server Key').toString('base64')}`;
}

export class Rotator {
  #db: Db;
  #vault: Vault;
  #audit: Audit;
  #log: FastifyBaseLogger;
  #running = new Set<string>();

  constructor(db: Db, vault: Vault, audit: Audit, log: FastifyBaseLogger) {
    this.#db = db;
    this.#vault = vault;
    this.#audit = audit;
    this.#log = log;
  }

  async #load(id: string): Promise<Row> {
    const row = await this.#db.one<Row>(
      `SELECT c.id, c.asset_id, c.username, c.kind, c.secret, c.pending_secret, a.name AS asset_name, a.address, a.port, a.protocol,
              a.host_key, a.type, a.rotation_port, a.rotation_key, a.tls_mode, p.password_length, p.rotation_days, ${ROTATABLE} AS rotatable
       FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id WHERE c.id = $1`,
      [id],
    );
    if (!row) throw notFound('Account');
    return row;
  }

  #open(row: { id: string }, box: Buffer): string {
    return this.#vault.decrypt(box, secretContext(row.id)).toString();
  }

  #pgClient(row: Row, password: string): pg.Client {
    return new pg.Client({
      host: row.address,
      port: row.port,
      user: row.username,
      password,
      database: 'postgres',
      connectionTimeoutMillis: 12000,
      query_timeout: 20000,
      ssl: row.tls_mode === 'off' ? false : { rejectUnauthorized: row.tls_mode === 'verify' },
    });
  }

  async #probe(row: Row, secret: string): Promise<Probe> {
    try {
      if (row.protocol === 'postgres') {
        const client = this.#pgClient(row, secret);
        client.on('error', () => {});
        try {
          await client.connect();
        } finally {
          await client.end().catch(() => {});
        }
      } else if (row.type === 'windows') {
        return await this.#probeWindows(row, secret);
      } else if (row.protocol === 'ssh') {
        (await connect(row, { username: row.username, kind: row.kind, secret })).end();
      } else {
        return { state: 'error', message: row.protocol === 'web' ? 'Keyridian signs in to web applications only when someone opens a session.' : 'This version cannot sign in over RDP.' };
      }
      return { state: 'ok' };
    } catch (error) {
      const refused = error instanceof AuthError || (error as { code?: string }).code === '28P01';
      return { state: refused ? 'refused' : 'error', message: messageOf(error) };
    }
  }

  #manager(row: Row): Promise<{ id: string; username: string; kind: Login['kind']; secret: Buffer } | undefined> {
    return this.#db.one('SELECT id, username, kind, secret FROM credentials WHERE asset_id = $1 AND is_manager AND id <> $2', [row.asset_id, row.id]);
  }

  /** Windows sessions run over RDP. Passwords go over the SSH port next to it. */
  #windowsTarget(row: Row): SshTarget {
    if (row.protocol === 'ssh') return row;
    if (!row.rotation_port) throw new Error('Turn on password rotation for this asset first. Keyridian cannot try a password over RDP.');
    if (!row.rotation_key) throw new HostKeyError('Confirm the SSH key for password rotation of this asset first.');
    return { address: row.address, port: row.rotation_port, host_key: row.rotation_key };
  }

  async #runAsManager(row: Row, manager: { id: string; username: string; kind: Login['kind']; secret: Buffer }, job: WindowsJob, onSend?: () => void) {
    const client = await connect(this.#windowsTarget(row), { username: localName(manager.username) ?? manager.username, kind: manager.kind, secret: this.#open(manager, manager.secret) }).catch((error) => {
      throw new Error(`The manager account could not sign in: ${messageOf(error)}`);
    });
    client.on('error', () => {});
    try {
      onSend?.();
      return await runWindows(client, job);
    } finally {
      client.end();
    }
  }

  async #probeWindows(row: Row, secret: string): Promise<Probe> {
    const user = localName(row.username);
    const manager = row.kind === 'password' && user ? await this.#manager(row) : undefined;
    if (!manager) {
      (await connect(this.#windowsTarget(row), { username: user ?? row.username, kind: row.kind, secret })).end();
      return { state: 'ok' };
    }
    const answer = await this.#runAsManager(row, manager, { do: 'check', user: user!, old: secret });
    if (accepted(answer)) return { state: 'ok' };
    return { state: answer.code === WRONG_PASSWORD ? 'refused' : 'error', message: answer.message };
  }

  async #changeWindows(row: Row, current: string, next: string, onSend: () => void): Promise<void> {
    const user = localName(row.username);
    if (!user) throw new Error('Only local Windows accounts can be rotated.');
    const manager = await this.#manager(row);
    let answer;
    if (manager) {
      answer = await this.#runAsManager(row, manager, { do: 'reset', user, new: next }, onSend);
    } else {
      const client = await connect(this.#windowsTarget(row), { username: user, kind: 'password', secret: current });
      client.on('error', () => {});
      try {
        onSend();
        answer = await runWindows(client, { do: 'change', user, old: current, new: next });
      } finally {
        client.end();
      }
    }
    if (answer.code !== 0) throw new Error(`Windows refused the change: ${answer.message}`);
  }

  /** Signs in with the stored secret to see whether it still works. */
  async test(id: string): Promise<Probe> {
    const row = await this.#load(id);
    return this.#probe(row, this.#open(row, row.secret));
  }

  /** Calls `onSend` right before the new password goes out. An error before that means nothing changed on the target. */
  async #change(row: Row, current: string, next: string, onSend: () => void): Promise<void> {
    if (row.protocol === 'postgres') {
      const client = this.#pgClient(row, current);
      client.on('error', () => {});
      try {
        await client.connect();
        onSend();
        await client.query(`ALTER ROLE ${pg.escapeIdentifier(row.username)} PASSWORD ${pg.escapeLiteral(scramVerifier(next))}`);
      } finally {
        await client.end().catch(() => {});
      }
      return;
    }

    if (row.type === 'windows') return this.#changeWindows(row, current, next, onSend);

    if (!LINUX_USER.test(row.username)) throw new Error('This username cannot be rotated safely.');
    const manager = await this.#manager(row);
    const login: Login = manager
      ? { username: manager.username, kind: manager.kind, secret: this.#open(manager, manager.secret) }
      : { username: row.username, kind: row.kind, secret: current };
    const client = await connect(row, login);
    client.on('error', () => {});
    try {
      onSend();
      const line = `${row.username}:${next}\n`;
      if (login.username === 'root') {
        await expectSuccess(exec(client, 'chpasswd', { input: line }));
      } else if (manager) {
        if ((await exec(client, 'sudo -n true', { input: '' })).code === 0) {
          await expectSuccess(exec(client, 'sudo -n chpasswd', { input: line }));
        } else if (login.kind === 'password') {
          await expectSuccess(exec(client, "sudo -k -S -p '' chpasswd", { input: `${login.secret}\n${line}` }));
        } else {
          throw new Error('The manager account signs in with a key, so it needs passwordless sudo for chpasswd.');
        }
      } else {
        await changeOwnPassword(client, current, next);
      }
    } finally {
      client.end();
    }
  }

  async #settle(row: Row, box: Buffer, actor: Actor, detail: Record<string, unknown>): Promise<void> {
    await this.#db.tx(async (client) => {
      await client.query('INSERT INTO credential_history (credential_id, secret) VALUES ($1, $2)', [row.id, row.secret]);
      await client.query(
        `UPDATE credentials SET secret = $2, pending_secret = NULL, rotation_state = 'ok', rotation_error = '', last_rotated_at = now(),
           next_rotation_at = now() + make_interval(days => $3::int) WHERE id = $1`,
        [row.id, box, row.rotation_days],
      );
      await client.query('INSERT INTO rotations (credential_id, ok, actor) VALUES ($1, true, $2)', [row.id, actor.name]);
      await this.#audit.logIn(client, actor, 'credential.rotated', `${row.username} on ${row.asset_name}`, detail);
    });
  }

  async #fail(row: Row, state: 'failed' | 'uncertain', message: string, actor: Actor): Promise<void> {
    await this.#db.tx(async (client) => {
      await client.query(
        `UPDATE credentials SET rotation_state = $2, rotation_error = $3, next_rotation_at = now() + interval '1 hour',
           pending_secret = CASE WHEN $2 = 'uncertain' THEN pending_secret END WHERE id = $1`,
        [row.id, state, message.slice(0, 500)],
      );
      await client.query('INSERT INTO rotations (credential_id, ok, error, actor) VALUES ($1, false, $2, $3)', [row.id, message.slice(0, 500), actor.name]);
      await this.#audit.logIn(client, actor, 'credential.rotation_failed', `${row.username} on ${row.asset_name}`, { state, error: message.slice(0, 500) });
    });
  }

  isRunning = (id: string) => this.#running.has(id);

  /** Changes the password on the target, signs in with the new one, and only then replaces the stored one. */
  async rotate(id: string, actor: Actor): Promise<{ ok: boolean; error?: string }> {
    if (this.#running.has(id)) throw conflict('This password is already being rotated.');
    this.#running.add(id);
    try {
      return await this.#rotate(id, actor);
    } finally {
      this.#running.delete(id);
    }
  }

  async #rotate(id: string, actor: Actor): Promise<{ ok: boolean; error?: string }> {
    const row = await this.#load(id);
    if (!row.rotatable) throw conflict('Keyridian rotates passwords on Linux and PostgreSQL, and of local accounts on Windows assets where rotation is turned on.');
    const current = this.#open(row, row.secret);

    // An earlier rotation stopped half way. Find out which password is live before changing anything.
    if (row.pending_secret) {
      const pending = await this.#probe(row, this.#open(row, row.pending_secret));
      if (pending.state === 'ok') {
        await this.#settle(row, row.pending_secret, actor, { recovered: true });
        return { ok: true };
      }
      const old = await this.#probe(row, current);
      if (old.state !== 'ok') {
        const message = old.state === 'refused' && pending.state === 'refused' ? 'Neither the old nor the new password works. Set the password by hand.' : old.message;
        await this.#fail(row, 'uncertain', message, actor);
        return { ok: false, error: message };
      }
    }

    const next = generatePassword(row.type === 'windows' ? Math.min(row.password_length, MAX_WINDOWS_PASSWORD) : row.password_length);
    const box = this.#vault.encrypt(next, secretContext(row.id));
    await this.#db.pool.query('UPDATE credentials SET pending_secret = $2 WHERE id = $1', [row.id, box]);

    let problem = '';
    let sent = false;
    try {
      await this.#change(row, current, next, () => (sent = true));
    } catch (error) {
      problem = messageOf(error);
    }
    if (!sent) {
      await this.#fail(row, 'failed', problem, actor);
      return { ok: false, error: problem };
    }
    const check = await this.#probe(row, next);
    if (check.state === 'ok') {
      await this.#settle(row, box, actor, {});
      return { ok: true };
    }
    problem ||= check.message;
    const stillOld = (await this.#probe(row, current)).state === 'ok';
    this.#log.warn({ credential: id, problem, stillOld }, 'rotation failed');
    await this.#fail(row, stillOld ? 'failed' : 'uncertain', problem, actor);
    return { ok: false, error: problem };
  }

  /** Runs everything that is due, a few at a time. */
  async runDue(): Promise<void> {
    const due = await this.#db.rows<{ id: string }>(
      `SELECT c.id FROM credentials c JOIN assets a ON a.id = c.asset_id
       WHERE c.next_rotation_at <= now() AND ${ROTATABLE} ORDER BY c.next_rotation_at LIMIT 200`,
    );
    const queue = due.map((r) => r.id).filter((id) => !this.#running.has(id));
    await Promise.all(
      Array.from({ length: 4 }, async () => {
        for (let id = queue.shift(); id; id = queue.shift()) {
          await this.rotate(id, { id: null, name: 'System', ip: '' }).catch((error) => this.#log.error({ err: error, credential: id }, 'rotation crashed'));
        }
      }),
    );
  }
}

async function expectSuccess(run: ReturnType<typeof exec>): Promise<void> {
  const { code, output } = await run;
  if (code !== 0) throw new Error(`The server refused the change: ${output.trim().split('\n').pop() || `exit code ${code}`}`);
}

async function changeOwnPassword(client: Awaited<ReturnType<typeof connect>>, current: string, next: string): Promise<void> {
  let step = 0;
  const prompts: [RegExp, string][] = [
    [/(current|old)[^\n]*password:\s*$/i, current],
    [/new[^\n]*password:\s*$/i, next],
    [/(retype|re-enter|again|repeat|confirm)[^\n]*:\s*$/i, next],
  ];
  const { code, output } = await exec(client, 'LC_ALL=C passwd', {
    pty: true,
    answer: (seen) => {
      const prompt = prompts[step];
      if (prompt?.[0].test(seen)) {
        step++;
        return `${prompt[1]}\n`;
      }
      // Asked again after the last answer means the server's password rules refused it.
      return step > 0 && /password:\s*$/i.test(seen) ? '\x03' : null;
    },
  });
  if (code !== 0) throw new Error(`passwd refused the change: ${output.trim().split('\n').pop() || `exit code ${code}`}`);
}
