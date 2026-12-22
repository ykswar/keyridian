import type { Db, Queryable } from './db.ts';
import type { Vault } from './crypto.ts';
import { hmacHex } from './crypto.ts';

export interface Actor {
  id: string | null;
  name: string;
  ip: string;
}
export const SYSTEM: Actor = { id: null, name: 'System', ip: '' };

interface Entry {
  seq: number;
  at: Date;
  actor_id: string | null;
  actor_name: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  ip: string;
  prev_hash: string;
  hash: string;
}

const GENESIS = '0'.repeat(64);

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map((k) => `${JSON.stringify(k)}:${canonical(object[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/**
 * Append-only log. Each entry carries a keyed hash over itself and the entry
 * before it. The key comes from the master key, so someone who can only write to
 * the database cannot change an old entry without verify() noticing.
 */
export class Audit {
  #db: Db;
  #vault: Vault;
  #onEntry: (entry: object) => void;

  constructor(db: Db, vault: Vault, onEntry: (entry: object) => void = () => {}) {
    this.#db = db;
    this.#vault = vault;
    this.#onEntry = onEntry;
  }

  #hash(e: Omit<Entry, 'hash'>): string {
    return hmacHex(
      this.#vault.auditKey,
      canonical([e.seq, e.at.toISOString(), e.actor_id, e.actor_name, e.action, e.target, e.detail, e.ip, e.prev_hash]),
    );
  }

  log(actor: Actor, action: string, target = '', detail: Record<string, unknown> = {}): Promise<void> {
    return this.#db.tx((client) => this.logIn(client, actor, action, target, detail));
  }

  /** Writes inside the caller's transaction, so the change and its log entry commit together. Call it last: it holds the log lock until commit. */
  async logIn(client: Queryable, actor: Actor, action: string, target = '', detail: Record<string, unknown> = {}): Promise<void> {
    await client.query("SELECT pg_advisory_xact_lock(hashtext('keyridian.audit'))");
    const last = (await client.query('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1')).rows[0];
    const entry = {
      seq: (last?.seq ?? 0) + 1,
      at: new Date(),
      actor_id: actor.id,
      actor_name: actor.name,
      action,
      target,
      // Round trip through JSON so that what is hashed is what jsonb gives back.
      detail: JSON.parse(JSON.stringify(detail)),
      ip: actor.ip,
      prev_hash: last?.hash ?? GENESIS,
    };
    const hash = this.#hash(entry);
    await client.query(
      `INSERT INTO audit_log (seq, at, actor_id, actor_name, action, target, detail, ip, prev_hash, hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [entry.seq, entry.at, entry.actor_id, entry.actor_name, action, target, entry.detail, entry.ip, entry.prev_hash, hash],
    );
    this.#onEntry({ ...entry, hash });
  }

  /** Checks the chain. With `last` set, only the newest entries. */
  async verify(last?: number): Promise<{ ok: boolean; checked: number; brokenAt: number | null }> {
    const max = (await this.#db.one<{ max: number }>('SELECT coalesce(max(seq), 0) AS max FROM audit_log'))!.max;
    let from = last ? Math.max(1, max - last + 1) : 1;
    let checked = 0;
    let previous = from === 1 ? GENESIS : (await this.#db.one('SELECT hash FROM audit_log WHERE seq = $1', [from - 1]))?.hash;
    while (from <= max) {
      const batch = await this.#db.rows<Entry>('SELECT * FROM audit_log WHERE seq >= $1 AND seq <= $2 ORDER BY seq LIMIT 2000', [from, max]);
      if (!batch.length) return { ok: false, checked, brokenAt: from };
      for (const entry of batch) {
        if (entry.seq !== from || entry.prev_hash !== previous || entry.hash !== this.#hash(entry)) return { ok: false, checked, brokenAt: from };
        previous = entry.hash;
        from++;
        checked++;
      }
    }
    return { ok: true, checked, brokenAt: null };
  }
}
