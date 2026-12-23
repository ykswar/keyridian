import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { STILL_ALLOWED } from '../access.ts';
import { can } from '../auth.ts';
import type { Context } from '../context.ts';
import { badRequest, conflict, forbidden, notFound } from '../errors.ts';
import { SESSION_PROTOCOLS } from '../gateway.ts';
import { secretContext } from '../rotation.ts';
import { idParam, parse, required, text, uuid } from './validate.ts';

const LIST = `
  SELECT r.id, r.mode, r.reason, r.ticket, r.minutes, r.approvals_required, r.status, r.created_at, r.decided_at, r.expires_at, r.used_at, r.direct,
         r.requester_id, u.display_name AS requester, c.username AS account, a.name AS asset, a.type AS asset_type, a.protocol,
         (SELECT s.id FROM sessions s WHERE s.request_id = r.id AND s.ended_at IS NULL LIMIT 1) AS live_session,
         coalesce((SELECT json_agg(json_build_object('name', au.display_name, 'userId', au.id, 'decision', ap.decision, 'note', ap.note, 'at', ap.at) ORDER BY ap.at)
                   FROM approvals ap JOIN users au ON au.id = ap.user_id WHERE ap.request_id = r.id), '[]') AS approvals
  FROM requests r JOIN users u ON u.id = r.requester_id JOIN credentials c ON c.id = r.credential_id JOIN assets a ON a.id = c.asset_id`;

function checkMode(mode: 'session' | 'reveal', policy: string, target: { allow_reveal: boolean; protocol: string }): void {
  if (mode === 'reveal' && !target.allow_reveal) throw badRequest(`The ${policy} policy does not allow showing the password.`);
  if (mode === 'session' && !SESSION_PROTOCOLS.includes(target.protocol)) throw badRequest('Sessions open on SSH, RDP and web assets only.');
}

export async function requestRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, vault, access } = ctx;

  app.get('/api/requests', { config: { access: 'any' } }, async (req) => {
    const everyone = can(req.user, 'requests.approve') || can(req.user, 'reports.view');
    // Direct access never waits for anyone, so it only shows to its owner, while it is open.
    return db.rows(`${LIST} WHERE ($1 OR r.requester_id = $2) AND (NOT r.direct OR (r.requester_id = $2 AND r.status = 'approved')) ORDER BY (r.status = 'pending') DESC, r.created_at DESC LIMIT 300`, [everyone, req.user.id]);
  });

  app.get('/api/requests/:id', { config: { access: 'any' } }, async (req) => {
    const row = await db.one(`${LIST} WHERE r.id = $1 AND r.requester_id = $2`, [parse(idParam, req.params).id, req.user.id]);
    if (!row) throw notFound('Request');
    return row;
  });

  /** Opens an account at once. The policy still sets how long, and whether the password may be shown. */
  app.post('/api/requests/direct', { config: { access: 'access.direct' } }, async (req) => {
    const body = parse(z.object({ credentialId: uuid, mode: z.enum(['session', 'reveal']) }), req.body);
    return db.tx(async (client) => {
      const target = (
        await client.query(
          'SELECT c.username, a.name AS asset, a.protocol, p.name AS policy, p.max_minutes, p.allow_reveal FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id WHERE c.id = $1',
          [body.credentialId],
        )
      ).rows[0];
      if (!target) throw notFound('Account');
      checkMode(body.mode, target.policy, target);
      const row = (
        await client.query(
          `INSERT INTO requests (credential_id, requester_id, mode, reason, minutes, approvals_required, status, decided_at, expires_at, direct)
           VALUES ($1,$2,$3,'Direct access, without a request',$4::int,0,'approved',now(),now() + make_interval(mins => $4::int),true) RETURNING id`,
          [body.credentialId, req.user.id, body.mode, target.max_minutes],
        )
      ).rows[0];
      await audit.logIn(client, req.user, 'request.direct', `${target.username} on ${target.asset}`, { request: row.id, mode: body.mode, minutes: target.max_minutes });
      return row;
    });
  });

  /** Accounts this person's role may ask for, with the rules that will apply. */
  app.get('/api/requests/options', { config: { access: 'requests.create' } }, async (req) =>
    db.rows(
      `SELECT c.id, c.username AS account, c.kind, a.name AS asset, a.type AS asset_type, a.protocol, (a.host_key IS NOT NULL OR a.web_trusted OR a.web_url LIKE 'http:%') IS TRUE AS host_key_confirmed,
              p.name AS policy, p.approvals_required, p.max_minutes, p.ticket_required, p.allow_reveal
       FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id
       WHERE $1 = ANY(p.requester_roles) ORDER BY a.name, c.username`,
      [req.user.roleId],
    ),
  );

  app.post('/api/requests', { config: { access: 'requests.create' } }, async (req) => {
    const body = parse(
      z.object({ credentialId: uuid, mode: z.enum(['session', 'reveal']), reason: required(500), ticket: text(80).default(''), minutes: z.number().int().min(5).max(1440) }),
      req.body,
    );
    return db.tx(async (client) => {
      const target = (
        await client.query(
          `SELECT c.username, c.kind, a.name AS asset, a.protocol, p.* FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id WHERE c.id = $1`,
          [body.credentialId],
        )
      ).rows[0];
      if (!target || !target.requester_roles.includes(req.user.roleId)) throw notFound('Account');
      if (body.minutes > target.max_minutes) throw badRequest(`The ${target.name} policy allows at most ${target.max_minutes} minutes.`);
      if (target.ticket_required && !body.ticket) throw badRequest(`The ${target.name} policy needs a ticket number.`);
      checkMode(body.mode, target.name, target);
      const auto = target.approvals_required === 0;
      const row = (
        await client.query(
          `INSERT INTO requests (credential_id, requester_id, mode, reason, ticket, minutes, approvals_required, status, decided_at, expires_at)
           VALUES ($1,$2,$3,$4,$5,$6::int,$7,$8, CASE WHEN $9 THEN now() END, CASE WHEN $9 THEN now() + make_interval(mins => $6::int) END) RETURNING id, status`,
          [body.credentialId, req.user.id, body.mode, body.reason, body.ticket, body.minutes, target.approvals_required, auto ? 'approved' : 'pending', auto],
        )
      ).rows[0];
      await audit.logIn(client, req.user, auto ? 'request.auto_approved' : 'request.created', `${target.username} on ${target.asset}`, {
        request: row.id, mode: body.mode, minutes: body.minutes, reason: body.reason, ticket: body.ticket,
      });
      return row;
    });
  });

  app.post('/api/requests/:id/decision', { config: { access: 'requests.approve' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const body = parse(z.object({ decision: z.enum(['approve', 'deny']), note: text(300).default('') }), req.body);
    return db.tx(async (client) => {
      const row = (
        await client.query(
          `SELECT r.*, c.username || ' on ' || a.name AS label, u.display_name AS requester, u.active FROM requests r JOIN credentials c ON c.id = r.credential_id
           JOIN assets a ON a.id = c.asset_id JOIN users u ON u.id = r.requester_id WHERE r.id = $1 FOR UPDATE OF r`,
          [id],
        )
      ).rows[0];
      if (!row) throw notFound('Request');
      if (row.requester_id === req.user.id) throw forbidden('You cannot decide on your own request.');
      if (row.status !== 'pending') throw conflict(`This request is already ${row.status}.`);
      if (!row.active) throw conflict('The person who asked is no longer active.');
      const added = await client.query('INSERT INTO approvals (request_id, user_id, decision, note) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING', [id, req.user.id, body.decision, body.note]);
      if (!added.rowCount) throw conflict('You already decided on this request.');

      const approved = (await client.query("SELECT count(*) AS n FROM approvals WHERE request_id = $1 AND decision = 'approve'", [id])).rows[0].n as number;
      const status = body.decision === 'deny' ? 'denied' : approved >= row.approvals_required ? 'approved' : 'pending';
      if (status !== 'pending') {
        await client.query(
          "UPDATE requests SET status = $2, decided_at = now(), expires_at = CASE WHEN $2 = 'approved' THEN now() + make_interval(mins => minutes) END WHERE id = $1",
          [id, status],
        );
      }
      await audit.logIn(client, req.user, body.decision === 'deny' ? 'request.denied' : 'request.approved', row.label, {
        request: id, requester: row.requester, approvals: `${approved} of ${row.approvals_required}`, note: body.note,
      });
      return { status, approved, needed: row.approvals_required };
    });
  });

  /** The requester cancels or hands back; an approver revokes. */
  app.post('/api/requests/:id/close', { config: { access: 'any' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const row = await db.one('SELECT requester_id, status FROM requests WHERE id = $1', [id]);
    const own = row?.requester_id === req.user.id;
    if (!row || (!own && !can(req.user, 'requests.approve'))) throw notFound('Request');
    const status = own ? (row.status === 'pending' ? 'cancelled' : 'finished') : 'revoked';
    if (!(await access.close(id, status, req.user))) throw conflict('This request is already closed.');
    return { status };
  });

  app.post('/api/requests/:id/reveal', { config: { access: ['requests.create', 'access.direct'], rateLimit: { max: 20, timeWindow: '1 minute' } } }, async (req, reply) => {
    const { id } = parse(idParam, req.params);
    const secret = await db.tx(async (client) => {
      const row = (
        await client.query(
          `UPDATE requests r SET used_at = coalesce(r.used_at, now()) FROM credentials c JOIN assets a ON a.id = c.asset_id
           WHERE r.id = $1 AND r.requester_id = $2 AND r.mode = 'reveal' AND r.status = 'approved' AND r.expires_at > now() AND ${STILL_ALLOWED} AND c.id = r.credential_id
           RETURNING c.id, c.secret, c.username || ' on ' || a.name AS label`,
          [id, req.user.id],
        )
      ).rows[0];
      if (!row) throw forbidden('This access is not approved or has already ended.');
      await audit.logIn(client, req.user, 'credential.revealed', row.label, { request: id });
      return vault.decrypt(row.secret, secretContext(row.id)).toString();
    });
    reply.header('cache-control', 'no-store');
    return { secret };
  });
}
