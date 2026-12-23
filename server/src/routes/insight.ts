import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import { can } from '../auth.ts';
import type { User } from '../auth.ts';
import type { Context } from '../context.ts';
import { ROTATABLE } from '../rotation.ts';
import { idParam, parse } from './validate.ts';

/** Quotes a CSV cell, and defuses text a spreadsheet would run as a formula. */
export function csvCell(value: unknown): string {
  let s = value === null || value === undefined ? '' : value instanceof Date ? value.toISOString() : typeof value === 'object' ? JSON.stringify(value) : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replaceAll('"', '""')}"`;
}

const auditFilter = z.object({
  q: z.string().trim().max(100).default(''),
  group: z.enum(['', 'login', 'request', 'session', 'credential', 'asset', 'command', 'rule', 'enclave', 'archetype', 'policy', 'user', 'role', 'settings']).default(''),
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  before: z.coerce.number().int().positive().optional(),
});

const AUDIT_WHERE = `
  WHERE ($1 = '' OR strpos(lower(concat_ws(' ', actor_name, action, target, detail::text, ip)), lower($1)) > 0)
    AND ($2 = '' OR split_part(action, '.', 1) = $2)
    AND ($3::timestamptz IS NULL OR at >= $3) AND ($4::timestamptz IS NULL OR at < $4) AND ($5::bigint IS NULL OR seq < $5)`;

const commandFilter = z.object({
  q: z.string().trim().max(100).default(''),
  outcome: z.enum(['', 'run', 'stopped', 'block', 'suspend', 'terminate']).default(''),
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  before: z.coerce.number().int().positive().optional(),
});

const COMMANDS = `
  SELECT x.id, x.at, u.display_name AS person, c.username AS account, a.name AS asset, e.name AS enclave, t.name AS archetype, x.command, x.outcome, x.rule, x.session_id, x.offset_ms, s.ended_at IS NOT NULL AS ended, s.kind
  FROM session_commands x JOIN sessions s ON s.id = x.session_id JOIN users u ON u.id = s.user_id JOIN credentials c ON c.id = s.credential_id
    JOIN assets a ON a.id = c.asset_id JOIN archetypes t ON t.id = a.archetype_id LEFT JOIN enclaves e ON e.id = a.enclave_id
  WHERE ($1 = '' OR strpos(lower(concat_ws(' ', u.display_name, c.username, a.name, e.name, t.name, x.command, x.rule)), lower($1)) > 0)
    AND ($2 = '' OR x.outcome = $2 OR ($2 = 'stopped' AND x.outcome <> 'run'))
    AND ($3::timestamptz IS NULL OR x.at >= $3) AND ($4::timestamptz IS NULL OR x.at < $4) AND ($5::bigint IS NULL OR x.id < $5)
  ORDER BY x.id DESC`;

/** Who may ask for which account: the same rule that the request form applies. */
const MATRIX = `
  FROM users u JOIN roles r ON r.id = u.role_id JOIN policies p ON r.id = ANY(p.requester_roles) JOIN credentials c ON c.policy_id = p.id
    JOIN assets a ON a.id = c.asset_id JOIN archetypes t ON t.id = a.archetype_id LEFT JOIN enclaves e ON e.id = a.enclave_id
  WHERE u.active AND 'requests.create' = ANY(r.permissions)`;
const OPEN_NOW = `EXISTS (SELECT 1 FROM requests q WHERE q.requester_id = u.id AND q.credential_id = c.id AND q.status = 'approved' AND q.expires_at > now())`;
const MATRIX_ROW = `u.display_name AS person, u.username, r.name AS role, coalesce(e.name, '') AS enclave, t.name AS archetype, a.name AS asset, c.username AS account, p.name AS policy,
  p.approvals_required AS approvals, ${OPEN_NOW} AS open_now, (SELECT max(s.started_at) FROM sessions s WHERE s.user_id = u.id AND s.credential_id = c.id) AS last_session`;

const sheet = (columns: string[], rows: any[]) => [columns, ...rows.map((r) => columns.map((c) => r[c]))].map((line) => line.map(csvCell).join(',')).join('\r\n');
const COMMAND_COLUMNS = ['at', 'person', 'account', 'asset', 'enclave', 'archetype', 'command', 'outcome', 'rule', 'session_id'];
const EXPORT_ROWS = 100_000;

export async function insightRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, health, gateway } = ctx;

  const download = async (user: User, reply: FastifyReply, name: 'audit' | 'commands' | 'violations' | 'matrix', columns: string[], rows: any[]) => {
    await audit.log(user, `${name}.exported`, '', { rows: rows.length });
    reply.header('content-type', 'text/csv; charset=utf-8').header('content-disposition', `attachment; filename="keyridian-${name}.csv"`).header('cache-control', 'no-store');
    return sheet(columns, rows);
  };
  const csv = { config: { access: 'reports.view' as const, rateLimit: { max: 10, timeWindow: '1 minute' } } };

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
    const rows = await db.rows(`SELECT ${columns.join(', ')} FROM audit_log ${AUDIT_WHERE} ORDER BY seq DESC LIMIT ${EXPORT_ROWS}`, [f.q, f.group, f.from, f.to, null]);
    return download(req.user, reply, 'audit', columns, rows);
  });

  app.get('/api/commands', { config: { access: 'reports.view' } }, async (req) => {
    const f = parse(commandFilter, req.query);
    return db.rows(`${COMMANDS} LIMIT 100`, [f.q, f.outcome, f.from, f.to, f.before]);
  });

  app.get('/api/commands/export.csv', csv, async (req, reply) => {
    const f = parse(commandFilter, req.query);
    const rows = await db.rows(`${COMMANDS} LIMIT ${EXPORT_ROWS}`, [f.q, f.outcome, f.from, f.to, null]);
    return download(req.user, reply, 'commands', COMMAND_COLUMNS, rows);
  });

  // Violations: only what a command rule stopped. People who watch sessions see them too, not just those who read reports.

  const violations = (query: unknown, limit: number, paged: boolean) => {
    const f = parse(commandFilter.extend({ outcome: z.enum(['', 'block', 'suspend', 'terminate']).default('') }), query);
    return db.rows(`${COMMANDS} LIMIT ${limit}`, [f.q, f.outcome || 'stopped', f.from, f.to, paged ? f.before : null]);
  };

  app.get('/api/violations', { config: { access: 'records.view' } }, async (req) => {
    const rows = await violations(req.query, 100, true);
    return rows.map((r) => ({ ...r, suspended: r.outcome === 'suspend' && gateway.state(r.session_id)?.lockedBy === r.rule }));
  });

  app.get('/api/violations/summary', { config: { access: 'records.view' } }, () =>
    db.one(
      `SELECT count(*) FILTER (WHERE x.outcome = 'block') AS block, count(*) FILTER (WHERE x.outcome = 'suspend') AS suspend,
              count(*) FILTER (WHERE x.outcome = 'terminate') AS terminate, count(DISTINCT s.user_id) AS people
       FROM session_commands x JOIN sessions s ON s.id = x.session_id WHERE x.outcome <> 'run' AND x.at > now() - interval '30 days'`,
    ),
  );

  app.get('/api/violations/export.csv', { config: { ...csv.config, access: 'records.view' } }, async (req, reply) =>
    download(req.user, reply, 'violations', COMMAND_COLUMNS, await violations(req.query, EXPORT_ROWS, false)),
  );

  // User matrix: people down the side, enclaves or archetypes across the top.

  app.get('/api/matrix', { config: { access: 'reports.view' } }, async (req) => {
    const { by } = parse(z.object({ by: z.enum(['enclave', 'archetype']).default('enclave') }), req.query);
    const group = by === 'enclave' ? 'e' : 't';
    const [groups, people, cells] = await Promise.all([
      db.rows(
        `SELECT g.id, g.name, count(DISTINCT a.id) AS assets, count(c.id) AS accounts FROM assets a JOIN credentials c ON c.asset_id = a.id
         LEFT JOIN ${by}s g ON g.id = a.${by}_id GROUP BY g.id ORDER BY g.name NULLS LAST`,
      ),
      db.rows('SELECT u.id, u.display_name AS name, r.name AS role FROM users u JOIN roles r ON r.id = u.role_id WHERE u.active ORDER BY u.display_name'),
      db.rows(`SELECT u.id AS person, ${group}.id AS "group", count(c.id) AS accounts, count(DISTINCT a.id) AS assets, count(*) FILTER (WHERE ${OPEN_NOW}) AS open_now ${MATRIX} GROUP BY u.id, ${group}.id`),
    ]);
    return { groups, people, cells };
  });

  app.get('/api/matrix/:id', { config: { access: 'reports.view' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    return db.rows(`SELECT ${MATRIX_ROW} ${MATRIX} AND u.id = $1 ORDER BY enclave, asset, account LIMIT 2000`, [id]);
  });

  app.get('/api/matrix/export.csv', csv, async (req, reply) =>
    download(req.user, reply, 'matrix', ['person', 'username', 'role', 'enclave', 'archetype', 'asset', 'account', 'policy', 'approvals', 'open_now', 'last_session'],
      await db.rows(`SELECT ${MATRIX_ROW} ${MATRIX} ORDER BY person, enclave, asset, account LIMIT ${EXPORT_ROWS}`)),
  );

  app.get('/api/reports', { config: { access: 'reports.view' } }, async (req) => {
    const { days } = parse(z.object({ days: z.coerce.number().int().min(1).max(365).default(30) }), req.query);
    const [requests, sessions, people, accounts, rotation, unused, stopped] = await Promise.all([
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
      db.rows(
        `SELECT u.display_name AS name, x.rule, x.outcome, count(*) AS n, max(x.at) AS last FROM session_commands x JOIN sessions s ON s.id = x.session_id JOIN users u ON u.id = s.user_id
         WHERE x.outcome <> 'run' AND x.at > now() - make_interval(days => $1) GROUP BY u.id, x.rule, x.outcome ORDER BY n DESC, 1 LIMIT 50`,
        [days],
      ),
    ]);
    return { days, requests, sessions, people, accounts, rotation, unused, stopped };
  });
}
