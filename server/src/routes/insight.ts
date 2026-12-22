import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { can } from '../auth.ts';
import type { Context } from '../context.ts';
import { ROTATABLE } from '../rotation.ts';
import { parse } from './validate.ts';

/** Quotes a CSV cell, and defuses text a spreadsheet would run as a formula. */
export function csvCell(value: unknown): string {
  let s = value === null || value === undefined ? '' : value instanceof Date ? value.toISOString() : typeof value === 'object' ? JSON.stringify(value) : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replaceAll('"', '""')}"`;
}

const auditFilter = z.object({
  q: z.string().trim().max(100).default(''),
  group: z.enum(['', 'login', 'request', 'session', 'credential', 'asset', 'policy', 'user', 'role', 'settings']).default(''),
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  before: z.coerce.number().int().positive().optional(),
});

const AUDIT_WHERE = `
  WHERE ($1 = '' OR strpos(lower(concat_ws(' ', actor_name, action, target, detail::text, ip)), lower($1)) > 0)
    AND ($2 = '' OR split_part(action, '.', 1) = $2)
    AND ($3::timestamptz IS NULL OR at >= $3) AND ($4::timestamptz IS NULL OR at < $4) AND ($5::bigint IS NULL OR seq < $5)`;

export async function insightRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, health } = ctx;

  app.get('/api/dashboard', { config: { access: 'any' } }, async (req) => {
    const u = req.user;
    const [counts] = await db.rows(
      `SELECT (SELECT count(*) FROM sessions WHERE ended_at IS NULL AND ($2 OR user_id = $1)) AS live,
              (SELECT count(*) FROM requests r WHERE status = 'pending' AND CASE WHEN $3 THEN requester_id <> $1
                 AND NOT EXISTS (SELECT 1 FROM approvals p WHERE p.request_id = r.id AND p.user_id = $1) ELSE requester_id = $1 END) AS pending,
              (SELECT count(*) FROM credentials) AS accounts,
              (SELECT count(*) FROM credentials WHERE rotation_state IN ('failed', 'uncertain')) AS failed`,
      [u.id, can(u, 'records.view'), can(u, 'requests.approve')],
    );
    const rotation = can(u, 'assets.view')
      ? await db.rows(
          `SELECT a.type, count(*) FILTER (WHERE s = 'failed') AS failed, count(*) FILTER (WHERE s = 'due') AS due, count(*) FILTER (WHERE s = 'ok') AS ok, count(*) FILTER (WHERE s = 'manual') AS manual
           FROM (SELECT c.asset_id, CASE WHEN c.rotation_state IN ('failed','uncertain') THEN 'failed' WHEN NOT ${ROTATABLE} OR c.next_rotation_at IS NULL THEN 'manual'
                   WHEN c.next_rotation_at < now() + interval '24 hours' THEN 'due' ELSE 'ok' END AS s FROM credentials c JOIN assets a ON a.id = c.asset_id) x
           JOIN assets a ON a.id = x.asset_id GROUP BY a.type ORDER BY array_position(ARRAY['windows','linux','database','network'], a.type)`,
        )
      : null;
    if (!can(u, 'assets.view')) delete counts.accounts, delete counts.failed;
    return { counts, rotation, audit: can(u, 'reports.view') ? await db.rows('SELECT seq, at, actor_name, action, target, detail FROM audit_log ORDER BY seq DESC LIMIT 8') : null };
  });

  app.get('/api/health', { config: { access: 'health.view' } }, () => health.report());
  app.post('/api/health/run', { config: { access: 'health.view', rateLimit: { max: 10, timeWindow: '1 minute' } } }, async () => {
    await health.runAll();
    return health.report();
  });

  app.get('/api/audit', { config: { access: 'reports.view' } }, async (req) => {
    const f = parse(auditFilter, req.query);
    return db.rows(`SELECT seq, at, actor_name, action, target, detail, ip FROM audit_log ${AUDIT_WHERE} ORDER BY seq DESC LIMIT 100`, [f.q, f.group, f.from, f.to, f.before]);
  });

  app.get('/api/audit/verify', { config: { access: 'reports.view', rateLimit: { max: 10, timeWindow: '1 minute' } } }, () => audit.verify());

  app.get('/api/audit/export.csv', { config: { access: 'reports.view', rateLimit: { max: 10, timeWindow: '1 minute' } } }, async (req, reply) => {
    const f = parse(auditFilter, req.query);
    const columns = ['seq', 'at', 'actor_name', 'action', 'target', 'detail', 'ip', 'hash'];
    const rows = await db.rows(`SELECT ${columns.join(', ')} FROM audit_log ${AUDIT_WHERE} ORDER BY seq DESC LIMIT 100000`, [f.q, f.group, f.from, f.to, null]);
    await audit.log(req.user, 'audit.exported', '', { rows: rows.length });
    reply.header('content-type', 'text/csv; charset=utf-8').header('content-disposition', 'attachment; filename="keyridian-audit.csv"').header('cache-control', 'no-store');
    return [columns, ...rows.map((r) => columns.map((c) => r[c]))].map((line) => line.map(csvCell).join(',')).join('\r\n');
  });

  app.get('/api/reports', { config: { access: 'reports.view' } }, async (req) => {
    const { days } = parse(z.object({ days: z.coerce.number().int().min(1).max(365).default(30) }), req.query);
    const [requests, sessions, people, accounts, rotation, unused] = await Promise.all([
      db.rows("SELECT status, count(*) AS n FROM requests WHERE created_at > now() - make_interval(days => $1) GROUP BY status", [days]),
      db.one("SELECT count(*) AS n, coalesce(sum(duration_ms), 0)::bigint AS ms FROM sessions WHERE started_at > now() - make_interval(days => $1)", [days]),
      db.rows(
        `SELECT u.display_name AS name, r.name AS role, count(q.id) AS requests, count(q.id) FILTER (WHERE q.status = 'denied') AS denied,
                (SELECT count(*) FROM sessions s WHERE s.user_id = u.id AND s.started_at > now() - make_interval(days => $1)) AS sessions
         FROM users u JOIN roles r ON r.id = u.role_id JOIN requests q ON q.requester_id = u.id AND q.created_at > now() - make_interval(days => $1)
         GROUP BY u.id, r.name ORDER BY requests DESC, 1 LIMIT 20`,
        [days],
      ),
      db.rows(
        `SELECT c.username || ' on ' || a.name AS name, p.name AS policy, count(q.id) AS requests, count(DISTINCT q.requester_id) AS people
         FROM requests q JOIN credentials c ON c.id = q.credential_id JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id
         WHERE q.created_at > now() - make_interval(days => $1) GROUP BY c.id, a.name, p.name ORDER BY requests DESC, 1 LIMIT 20`,
        [days],
      ),
      db.rows(
        `SELECT p.name AS policy, p.rotation_days, count(c.id) AS accounts, count(c.id) FILTER (WHERE NOT ${ROTATABLE} OR p.rotation_days IS NULL) AS manual,
                count(c.id) FILTER (WHERE ${ROTATABLE} AND p.rotation_days IS NOT NULL AND coalesce(c.last_rotated_at, c.created_at) >= now() - make_interval(days => p.rotation_days)) AS on_time,
                count(c.id) FILTER (WHERE ${ROTATABLE} AND p.rotation_days IS NOT NULL AND coalesce(c.last_rotated_at, c.created_at) < now() - make_interval(days => p.rotation_days)) AS overdue
         FROM policies p JOIN credentials c ON c.policy_id = p.id JOIN assets a ON a.id = c.asset_id GROUP BY p.id ORDER BY p.name`,
      ),
      db.rows(
        `SELECT c.username || ' on ' || a.name AS name, max(q.created_at) AS last_request FROM credentials c JOIN assets a ON a.id = c.asset_id LEFT JOIN requests q ON q.credential_id = c.id
         WHERE NOT c.is_manager AND c.created_at < now() - make_interval(days => $1) GROUP BY c.id, a.name
         HAVING coalesce(max(q.created_at), '-infinity') < now() - make_interval(days => $1) ORDER BY 1 LIMIT 50`,
        [days],
      ),
    ]);
    return { days, requests, sessions, people, accounts, rotation, unused };
  });
}
