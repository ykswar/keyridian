import { randomBytes } from 'node:crypto';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { connect as tcpConnect } from 'node:net';
import { join } from 'node:path';
import { SYSTEM } from './audit.ts';
import type { Audit } from './audit.ts';
import type { Config } from './config.ts';
import type { Vault } from './crypto.ts';
import type { Db } from './db.ts';
import { messageOf } from './errors.ts';
import type { RecordingStore } from './recorder.ts';
import { ROTATABLE } from './rotation.ts';
import { pingGuacd, scanRdp } from './desktop.ts';
import { fingerprint, fingerprintFor, scanHostKey } from './ssh.ts';
import { askBrowser, isEncrypted, scanWeb } from './web.ts';

export type Status = 'ok' | 'slow' | 'down' | 'off';
interface Result {
  status: Status;
  detail: string;
}

export const LINKS = {
  'requests-policies': { from: 'Requests', to: 'Policies', job: 'Checks every request against the access rules.' },
  'users-policies': { from: 'Users & Roles', to: 'Policies', job: 'Tells the access rules which role each person has.' },
  'directory-users': { from: 'Directory', to: 'Users & Roles', job: 'Would bring people in from a company directory such as LDAP.' },
  'policies-credentials': { from: 'Policies', to: 'Credentials', job: 'Sends the rotation schedule to the vault.' },
  'credentials-assets': { from: 'Credentials', to: 'Assets', job: 'Changes passwords on servers and databases.' },
  'credentials-records': { from: 'Credentials', to: 'Records', job: 'Hands the password to a session without showing it.' },
  'records-assets': { from: 'Records', to: 'Assets', job: 'Opens sessions on servers and web applications.' },
  'records-storage': { from: 'Records', to: 'Storage', job: 'Saves session recordings.' },
  'records-reporting': { from: 'Records', to: 'Reporting', job: 'Sends session events to reports and the audit log.' },
} as const;
export type LinkId = keyof typeof LINKS;

const SLOW_MS = 500;
const CANARY = 'keyridian';

const names = (rows: { name: string }[]) => rows.slice(0, 3).map((r) => r.name).join(', ') + (rows.length > 3 ? ` and ${rows.length - 3} more` : '');

function tcpPing(address: string, port: number, timeoutMs = 8000): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = tcpConnect({ host: address, port, timeout: timeoutMs });
    socket.once('connect', () => (socket.destroy(), resolve()));
    socket.once('timeout', () => (socket.destroy(), reject(new Error('No reply'))));
    socket.once('error', reject);
  });
}

export class Health {
  #db: Db;
  #vault: Vault;
  #audit: Audit;
  #store: RecordingStore;
  #guacd: Config['guacd'];
  #browser: Config['browser'];
  #run: Promise<void> | null = null;
  lastSchedulerTick = Date.now();
  lastRunAt = 0;

  constructor(db: Db, vault: Vault, audit: Audit, store: RecordingStore, services: Pick<Config, 'guacd' | 'browser'>) {
    this.#guacd = services.guacd;
    this.#browser = services.browser;
    this.#db = db;
    this.#vault = vault;
    this.#audit = audit;
    this.#store = store;
  }

  /** Refuses to start with a master key other than the one the stored secrets were written with. */
  async checkMasterKey(): Promise<void> {
    const box = this.#vault.encrypt(CANARY, 'canary').toString('base64');
    await this.#db.pool.query("INSERT INTO settings (key, value) VALUES ('internal.canary', $1) ON CONFLICT DO NOTHING", [JSON.stringify(box)]);
    await this.#openCanary().catch(() => {
      throw new Error('KEYRIDIAN_MASTER_KEY does not match this database. Use the key the vault was created with.');
    });
  }

  async #openCanary(): Promise<void> {
    const row = await this.#db.one<{ value: string }>("SELECT value FROM settings WHERE key = 'internal.canary'");
    if (this.#vault.decrypt(Buffer.from(row!.value, 'base64'), 'canary').toString() !== CANARY) throw new Error('The vault returned a wrong value.');
  }

  async checkAsset(id: string): Promise<void> {
    const asset = await this.#db.one('SELECT id, name, address, port, protocol, host_key, seen_host_key, rotation_port, rotation_key, seen_rotation_key, web_url FROM assets WHERE id = $1', [id]);
    if (!asset) return;
    if (asset.rotation_port) await this.#checkRotationKey(asset);
    const started = performance.now();
    try {
      let seen: string | null = null;
      let trusted = false;
      if (asset.protocol === 'ssh') seen = await scanHostKey(asset.address, asset.port);
      else if (asset.protocol === 'rdp') seen = (await scanRdp(asset.address, asset.port)).certificate;
      else if (asset.protocol === 'web' && isEncrypted(asset.web_url)) ({ certificate: seen, trusted } = await scanWeb(asset.address, asset.port));
      else await tcpPing(asset.address, asset.port);
      await this.#db.pool.query(
        "UPDATE assets SET reach_state = 'reachable', reach_error = '', reach_ms = $2, reach_checked_at = now(), seen_host_key = $3, web_trusted = $4 WHERE id = $1",
        [id, Math.round(performance.now() - started), seen, trusted],
      );
      if (seen && !trusted && asset.host_key && seen !== asset.host_key && seen !== asset.seen_host_key) {
        await this.#audit.log(SYSTEM, 'asset.host_key_changed', asset.name, { confirmed: fingerprintFor(asset.protocol, asset.host_key), seen: fingerprintFor(asset.protocol, seen) });
      }
    } catch (error) {
      await this.#db.pool.query("UPDATE assets SET reach_state = 'unreachable', reach_error = $2, reach_ms = NULL, reach_checked_at = now() WHERE id = $1", [
        id, messageOf(error).slice(0, 300),
      ]);
    }
  }

  async #checkRotationKey(asset: any): Promise<void> {
    let seen: string;
    try {
      seen = await scanHostKey(asset.address, asset.rotation_port);
    } catch (error) {
      await this.#db.pool.query('UPDATE assets SET rotation_link_error = $2 WHERE id = $1 AND rotation_port = $3', [asset.id, messageOf(error).slice(0, 300), asset.rotation_port]);
      return;
    }
    // The settings may have changed during the check.
    await this.#db.pool.query("UPDATE assets SET rotation_link_error = '', seen_rotation_key = $2 WHERE id = $1 AND rotation_port = $3 AND address = $4", [asset.id, seen, asset.rotation_port, asset.address]);
    if (asset.rotation_key && seen !== asset.rotation_key && seen !== asset.seen_rotation_key) {
      await this.#audit.log(SYSTEM, 'asset.host_key_changed', asset.name, { for: 'password rotation', confirmed: fingerprint(asset.rotation_key), seen: fingerprint(seen) });
    }
  }

  async #checkAssets(): Promise<void> {
    const queue = (await this.#db.rows<{ id: string }>('SELECT id FROM assets')).map((r) => r.id);
    await Promise.all(
      Array.from({ length: 16 }, async () => {
        for (let id = queue.shift(); id; id = queue.shift()) await this.checkAsset(id);
      }),
    );
  }

  #probes: Record<LinkId, () => Promise<Result>> = {
    'requests-policies': async () => {
      const bad = await this.#db.rows<{ name: string }>('SELECT name FROM policies WHERE cardinality(requester_roles) = 0');
      return bad.length ? { status: 'slow', detail: `Nobody can ask for access under: ${names(bad)}.` } : { status: 'ok', detail: 'No problem found.' };
    },
    'users-policies': async () => {
      const row = await this.#db.one<{ approvers: number; needed: number }>(
        `SELECT (SELECT count(*) FROM users u JOIN roles r ON r.id = u.role_id WHERE u.active AND 'requests.approve' = ANY(r.permissions)) AS approvers,
                (SELECT coalesce(max(approvals_required), 0) FROM policies) AS needed`,
      );
      const people = row!.approvers === 1 ? '1 active person' : `${row!.approvers} active people`;
      // Nobody can approve their own request, so one approver more than the rule asks for is the safe number.
      if (row!.approvers < row!.needed) return { status: 'down', detail: `A policy needs ${row!.needed} approvals but only ${people} can approve.` };
      if (row!.approvers === row!.needed && row!.needed) return { status: 'slow', detail: `Only ${people} can approve. A request made by one of them can get stuck.` };
      return { status: 'ok', detail: `${people} can approve requests.` };
    },
    'directory-users': async () => ({ status: 'off', detail: 'This version has no directory connection. People are added under Users & Roles.' }),
    'policies-credentials': async () => {
      const late = Date.now() - this.lastSchedulerTick;
      if (late > 120_000) return { status: 'down', detail: `The scheduler last ran ${Math.round(late / 60000)} minutes ago.` };
      const row = await this.#db.one<{ n: number }>(
        `SELECT count(*) AS n FROM credentials c JOIN assets a ON a.id = c.asset_id WHERE c.next_rotation_at < now() - interval '15 minutes' AND ${ROTATABLE}`,
      );
      return row!.n ? { status: 'slow', detail: `${row!.n} rotations are more than 15 minutes late.` } : { status: 'ok', detail: 'No rotation is late.' };
    },
    'credentials-assets': async () => {
      const bad = await this.#db.rows<{ name: string }>(
        `SELECT c.username || ' on ' || a.name AS name FROM credentials c JOIN assets a ON a.id = c.asset_id WHERE c.rotation_state IN ('failed', 'uncertain') ORDER BY 1`,
      );
      return bad.length
        ? { status: 'down', detail: `${bad.length} password ${bad.length === 1 ? 'rotation' : 'rotations'} failed: ${names(bad)}.` }
        : { status: 'ok', detail: 'No rotation has failed.' };
    },
    'credentials-records': async () => {
      await this.#openCanary();
      return { status: 'ok', detail: 'The vault opened a test secret.' };
    },
    'records-assets': async () => {
      if (await this.#db.one("SELECT 1 FROM assets WHERE protocol IN ('rdp', 'web') LIMIT 1")) {
        if (!this.#guacd) return { status: 'down', detail: 'There are RDP or web assets, but the desktop gateway (guacd) is not set up.' };
        await pingGuacd(this.#guacd).catch(() => {
          throw new Error('The desktop gateway (guacd) does not answer, so RDP and web sessions cannot open.');
        });
      }
      if (await this.#db.one("SELECT 1 FROM assets WHERE protocol = 'web' LIMIT 1")) {
        if (!this.#browser) return { status: 'down', detail: 'There are web assets, but the browser service is not set up.' };
        const problem = await askBrowser(this.#browser).catch(() => 'The browser service does not answer, so web sessions cannot open.');
        if (problem) return { status: 'down', detail: problem };
      }
      const total = (await this.#db.one<{ n: number }>('SELECT count(*) AS n FROM assets'))!.n;
      const bad = await this.#db.rows<{ name: string }>("SELECT name FROM assets WHERE reach_state = 'unreachable' ORDER BY name");
      const keys = await this.#db.rows<{ name: string }>('SELECT name FROM assets WHERE host_key IS NOT NULL AND seen_host_key <> host_key AND NOT web_trusted ORDER BY name');
      if (keys.length) return { status: 'down', detail: `The host key or certificate changed on: ${names(keys)}. Sessions to them are blocked.` };
      if (bad.length) return { status: 'down', detail: `${bad.length} of ${total} assets do not answer: ${names(bad)}.` };
      return { status: 'ok', detail: total ? `All ${total} assets answer.` : 'No assets onboarded yet.' };
    },
    'records-storage': async () => {
      const path = join(this.#store.dir, `.check-${randomBytes(6).toString('hex')}`);
      const data = randomBytes(64 * 1024);
      try {
        await writeFile(path, data, { mode: 0o600 });
        if (!(await readFile(path)).equals(data)) throw new Error('Storage returned different data.');
      } finally {
        await rm(path, { force: true });
      }
      return { status: 'ok', detail: 'Wrote, read and removed a test file.' };
    },
    'records-reporting': async () => {
      const chain = await this.#audit.verify(2000);
      return chain.ok
        ? { status: 'ok', detail: `The newest ${chain.checked} audit entries are intact.` }
        : { status: 'down', detail: `Audit entry ${chain.brokenAt} was changed or removed outside Keyridian.` };
    },
  };

  runAll(): Promise<void> {
    return (this.#run ??= this.#runAll().finally(() => (this.#run = null)));
  }

  async #runAll(): Promise<void> {
    this.lastRunAt = Date.now();
    await this.#checkAssets();
    for (const link of Object.keys(LINKS) as LinkId[]) {
      const started = performance.now();
      let result: Result;
      try {
        result = await this.#probes[link]();
      } catch (error) {
        result = { status: 'down', detail: messageOf(error) };
      }
      const ms = Math.round(performance.now() - started);
      if (result.status === 'ok' && ms > SLOW_MS) result = { status: 'slow', detail: `Took ${ms} ms. ${result.detail}` };
      await this.#db.pool.query('INSERT INTO health_checks (link, status, ms, detail) VALUES ($1,$2,$3,$4)', [link, result.status, ms, result.detail.slice(0, 500)]);
    }
  }

  async report() {
    const latest = await this.#db.rows('SELECT DISTINCT ON (link) link, at, status, ms, detail FROM health_checks ORDER BY link, at DESC');
    const hours = await this.#db.rows<{ link: string; ago: number; worst: number }>(
      `SELECT link, floor(extract(epoch FROM now() - at) / 3600)::int AS ago, max(CASE status WHEN 'down' THEN 2 WHEN 'slow' THEN 1 ELSE 0 END)::int AS worst
       FROM health_checks WHERE at > now() - interval '24 hours' AND status <> 'off' GROUP BY 1, 2`,
    );
    const problems = await this.#db.rows("SELECT link, max(at) AS at FROM health_checks WHERE status IN ('slow', 'down') GROUP BY link");
    return (Object.keys(LINKS) as LinkId[]).map((id) => {
      const now = latest.find((r) => r.link === id);
      const history: (Status | null)[] = Array(24).fill(null);
      for (const h of hours) if (h.link === id && h.ago < 24) history[23 - h.ago] = (['ok', 'slow', 'down'] as const)[h.worst];
      return {
        id, ...LINKS[id],
        status: (now?.status ?? 'off') as Status,
        ms: now?.ms ?? 0,
        detail: now?.detail ?? 'Not checked yet.',
        checkedAt: now?.at ?? null,
        lastProblemAt: problems.find((p) => p.link === id)?.at ?? null,
        history,
      };
    });
  }
}
