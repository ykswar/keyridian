import type { Actor, Audit } from './audit.ts';
import { SYSTEM } from './audit.ts';
import type { Db, Queryable } from './db.ts';
import type { Gateway } from './gateway.ts';
import type { SettingsStore } from './settings.ts';

/** Direct access lasts only as long as the role of the person has it. Expects the request as r. */
export const STILL_ALLOWED = `(NOT r.direct OR EXISTS (SELECT 1 FROM users du JOIN roles dr ON dr.id = du.role_id WHERE du.id = r.requester_id AND 'access.direct' = ANY(dr.permissions)))`;

type Closed = 'cancelled' | 'revoked' | 'finished' | 'expired';

const REASON: Record<Closed, string> = {
  cancelled: 'The request was cancelled',
  revoked: 'Access was revoked',
  finished: 'The access was handed back',
  expired: 'Access time ran out',
};

/** Ends requests and everything that hangs on them: live sessions, and the password change after use. */
export class Access {
  #db: Db;
  #audit: Audit;
  #gateway: Gateway;
  #settings: SettingsStore;

  constructor(db: Db, audit: Audit, gateway: Gateway, settings: SettingsStore) {
    this.#db = db;
    this.#audit = audit;
    this.#gateway = gateway;
    this.#settings = settings;
  }

  async #closeIn(client: Queryable, id: string, status: Closed, actor: Actor): Promise<boolean> {
    const row = (
      await client.query(
        `UPDATE requests r SET status = $2, decided_at = coalesce(decided_at, now()) FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id
         WHERE r.id = $1 AND r.status IN ('pending', 'approved') AND c.id = r.credential_id
         RETURNING r.used_at, r.credential_id, p.rotate_after_use, c.username || ' on ' || a.name AS label`,
        [id, status],
      )
    ).rows[0];
    if (!row) return false;
    if (row.used_at && row.rotate_after_use) {
      await client.query("UPDATE credentials SET next_rotation_at = now() WHERE id = $1 AND kind = 'password'", [row.credential_id]);
    }
    await this.#audit.logIn(client, actor, `request.${status}`, row.label, { request: id });
    return true;
  }

  async close(id: string, status: Closed, actor: Actor): Promise<boolean> {
    const closed = await this.#db.tx((client) => this.#closeIn(client, id, status, actor));
    if (closed) await this.#gateway.endWhere((live) => live.requestId === id, REASON[status], actor);
    return closed;
  }

  async closeForUser(userId: string, actor: Actor): Promise<void> {
    const open = await this.#db.rows<{ id: string }>("SELECT id FROM requests WHERE requester_id = $1 AND status IN ('pending', 'approved')", [userId]);
    for (const { id } of open) await this.close(id, 'revoked', actor);
  }

  async expireDue(): Promise<void> {
    const due = await this.#db.rows<{ id: string }>(
      `SELECT id FROM requests WHERE (status = 'approved' AND expires_at <= now())
          OR (status = 'pending' AND created_at < now() - make_interval(hours => $1))`,
      [this.#settings.current.requestExpiryHours],
    );
    for (const { id } of due) await this.close(id, 'expired', SYSTEM);
    // Nobody hands direct access back, so it ends with its session. The two minutes are for a page that reloads.
    const left = await this.#db.rows<{ id: string }>(
      `SELECT r.id FROM requests r WHERE r.direct AND r.mode = 'session' AND r.status = 'approved'
         AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.request_id = r.id AND s.ended_at IS NULL)
         AND greatest(r.created_at, (SELECT max(s.ended_at) FROM sessions s WHERE s.request_id = r.id)) < now() - interval '2 minutes'`,
    );
    for (const { id } of left) await this.close(id, 'finished', SYSTEM);
  }
}
