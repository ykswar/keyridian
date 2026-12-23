import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import type { User } from '../auth.ts';
import type { Context } from '../context.ts';
import { ROTATABLE } from '../rotation.ts';
import { COMMAND_COLUMNS, COMMANDS, EXPORT_ROWS, MATRIX, sheet } from './insight.ts';
import { parse, uuid } from './validate.ts';

const DAY_MS = 86_400_000;
const LATE_MS = 15 * 60_000;
const SCREEN_ROWS = 1000;

/** The period of a report. The end is not part of it. */
const period = z
  .object({ from: z.iso.datetime({ offset: true }).optional(), to: z.iso.datetime({ offset: true }).optional(), enclave: z.union([uuid, z.enum(['', 'none'])]).default('') })
  .transform(({ from, to, enclave }) => {
    const end = to ? new Date(to) : new Date();
    return { from: from ? new Date(from) : new Date(end.getTime() - 30 * DAY_MS), to: end, enclave };
  })
  .refine((p) => p.from < p.to, 'The period has to start before it ends');
type Period = z.infer<typeof period>;

/** Expects the asset as a, and the chosen enclave as $3. */
const IN_ENCLAVE = "($3 = '' OR coalesce(a.enclave_id::text, 'none') = $3)";
const values = (p: Period) => [p.from, p.to, p.enclave];

export type Rotation = 'rotated' | 'failed' | 'overdue' | 'waiting' | 'manual';

export interface AccountState {
  kind: string;
  type: string;
  protocol: string;
  username: string;
  rotation_port: number | null;
  rotatable: boolean;
  rotation_days: number | null;
  rotate_after_use: boolean;
  next_rotation_at: Date | null;
  created_at: Date;
  /** The newest try in the period, if there was one. */
  tried_at: Date | null;
  tried_ok: boolean | null;
  tried_error: string | null;
  /** The newest rotation that worked, up to the end of the period. */
  rotated_at: Date | null;
}

/** Whether the password was rotated in the period, and if not, why not. */
export function rotationState(a: AccountState, to: Date, now = new Date()): { status: Rotation; reason: string; withinPolicy: 'yes' | 'no' | 'no schedule' } {
  const age = to.getTime() - (a.rotated_at ?? a.created_at).getTime();
  const withinPolicy = !a.rotation_days ? 'no schedule' : age <= a.rotation_days * DAY_MS ? 'yes' : 'no';
  const is = (status: Rotation, reason: string) => ({ status, reason, withinPolicy }) as const;
  if (a.tried_at && a.tried_ok) return is('rotated', '');
  if (a.tried_at) return is('failed', `The last try failed: ${a.tried_error || 'no reason was given'}`);
  if (!a.rotatable) {
    if (a.kind === 'ssh_key') return is('manual', 'SSH keys are not rotated automatically');
    if (a.type === 'web') return is('manual', 'Passwords of web applications are not rotated automatically');
    if (a.type === 'windows' && a.protocol === 'rdp' && !a.rotation_port) return is('manual', 'Rotation is turned off for this asset');
    if (a.type === 'windows') return is('manual', 'Domain accounts are not rotated automatically');
    return is('manual', 'This platform is not rotated automatically');
  }
  const before = a.rotated_at ? '' : 'Never rotated. ';
  if (!a.rotation_days) return is('manual', `${before}${a.rotate_after_use ? 'The policy rotates only after use' : 'The policy has no rotation schedule'}`);
  // For a period in the past, the next date says nothing about how things stood then.
  if (to.getTime() < now.getTime() - LATE_MS) return is(withinPolicy === 'no' ? 'overdue' : 'waiting', `${before}${withinPolicy === 'no' ? 'No rotation was tried in this period' : 'It was not due in this period'}`);
  if (a.next_rotation_at && a.next_rotation_at.getTime() < now.getTime() - LATE_MS) return is('overdue', `${before}It is due, but no try was made yet. See Healthcheck`);
  return is('waiting', `${before}It is not due yet`);
}

const COMPLIANCE = `
  SELECT c.id, c.username AS account, c.username, c.kind, a.name AS asset, a.type, a.protocol, a.rotation_port, t.name AS platform, e.name AS enclave, p.name AS policy, p.rotation_days, p.rotate_after_use,
         ${ROTATABLE} AS rotatable, c.next_rotation_at, c.created_at, tried.at AS tried_at, tried.ok AS tried_ok, tried.error AS tried_error, coalesce(done.at, CASE WHEN c.last_rotated_at < $2 THEN c.last_rotated_at END) AS rotated_at,
         (SELECT count(*) FROM rotations r WHERE r.credential_id = c.id AND r.ok AND r.at >= $1 AND r.at < $2) AS rotations,
         (SELECT count(*) FROM rotations r WHERE r.credential_id = c.id AND NOT r.ok AND r.at >= $1 AND r.at < $2) AS failures
  FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN archetypes t ON t.id = a.archetype_id LEFT JOIN enclaves e ON e.id = a.enclave_id JOIN policies p ON p.id = c.policy_id
    LEFT JOIN LATERAL (SELECT r.at, r.ok, r.error FROM rotations r WHERE r.credential_id = c.id AND r.at >= $1 AND r.at < $2 ORDER BY r.at DESC, r.id DESC LIMIT 1) tried ON true
    LEFT JOIN LATERAL (SELECT r.at FROM rotations r WHERE r.credential_id = c.id AND r.ok AND r.at < $2 ORDER BY r.at DESC LIMIT 1) done ON true
  WHERE c.created_at < $2 AND ${IN_ENCLAVE} ORDER BY a.name, c.username`;

const ORDER: Rotation[] = ['failed', 'overdue', 'waiting', 'manual', 'rotated'];

/** Everyone, with what they can reach now and what they did in the period. */
const PEOPLE = `
  SELECT u.id, u.display_name AS person, u.username, r.name AS role, CASE WHEN u.active THEN 'active' ELSE 'off' END AS status, u.mfa_enabled AS two_step, u.created_at AS added, u.last_login_at AS last_sign_in,
         coalesce(m.enclaves, '{}') AS enclaves, coalesce(m.platforms, '{}') AS platforms, coalesce(m.assets, 0) AS assets, coalesce(m.accounts, 0) AS accounts,
         (SELECT count(*) FROM requests q JOIN credentials c ON c.id = q.credential_id JOIN assets a ON a.id = c.asset_id WHERE q.requester_id = u.id AND NOT q.direct AND q.created_at >= $1 AND q.created_at < $2 AND ${IN_ENCLAVE}) AS requests,
         (SELECT count(*) FROM sessions s JOIN credentials c ON c.id = s.credential_id JOIN assets a ON a.id = c.asset_id WHERE s.user_id = u.id AND s.started_at >= $1 AND s.started_at < $2 AND ${IN_ENCLAVE}) AS sessions,
         (SELECT count(*) FROM session_commands x JOIN sessions s ON s.id = x.session_id JOIN credentials c ON c.id = s.credential_id JOIN assets a ON a.id = c.asset_id
          WHERE s.user_id = u.id AND x.outcome <> 'run' AND x.at >= $1 AND x.at < $2 AND ${IN_ENCLAVE}) AS violations
  FROM users u JOIN roles r ON r.id = u.role_id LEFT JOIN (
    SELECT u.id, array_agg(DISTINCT coalesce(e.name, 'No enclave')) AS enclaves, array_agg(DISTINCT t.name) AS platforms, count(DISTINCT a.id) AS assets, count(DISTINCT c.id) AS accounts ${MATRIX} AND ${IN_ENCLAVE} GROUP BY u.id
  ) m ON m.id = u.id
  WHERE u.created_at < $2 ORDER BY u.active DESC, u.display_name`;

/** Every use of a target: sessions, and passwords that were shown. */
const ACCESS = `
  WITH used AS (
    SELECT s.id AS session_id, s.request_id, s.credential_id, s.user_id, s.started_at, s.ended_at, s.duration_ms, s.client_ip, s.end_reason, s.kind, s.recording_state
    FROM sessions s WHERE s.started_at >= $1 AND s.started_at < $2
    UNION ALL
    SELECT NULL, q.id, q.credential_id, q.requester_id, q.used_at, NULL, NULL, '', '', 'reveal', NULL FROM requests q WHERE q.mode = 'reveal' AND q.used_at >= $1 AND q.used_at < $2
  )
  SELECT x.session_id, x.kind, x.recording_state, x.started_at AS started, x.ended_at AS ended, u.display_name AS person, c.username AS account, a.name AS asset, a.protocol, t.name AS platform, e.name AS enclave,
         x.duration_ms, x.client_ip AS from_address, q.reason, q.ticket, q.direct, x.end_reason AS how_it_ended,
         (SELECT coalesce(string_agg(au.display_name, ', ' ORDER BY ap.at), '') FROM approvals ap JOIN users au ON au.id = ap.user_id WHERE ap.request_id = q.id AND ap.decision = 'approve') AS approved_by,
         (SELECT count(*) FROM session_commands k WHERE k.session_id = x.session_id) AS actions,
         (SELECT count(*) FROM session_commands k WHERE k.session_id = x.session_id AND k.outcome <> 'run') AS violations
  FROM used x JOIN requests q ON q.id = x.request_id JOIN users u ON u.id = x.user_id JOIN credentials c ON c.id = x.credential_id
    JOIN assets a ON a.id = c.asset_id JOIN archetypes t ON t.id = a.archetype_id LEFT JOIN enclaves e ON e.id = a.enclave_id
  WHERE ${IN_ENCLAVE} ORDER BY x.started_at DESC`;

const VIOLATIONS = `SELECT v.* FROM (${COMMANDS}) v JOIN sessions s ON s.id = v.session_id JOIN credentials c ON c.id = s.credential_id JOIN assets a ON a.id = c.asset_id
  WHERE $6 = '' OR coalesce(a.enclave_id::text, 'none') = $6 ORDER BY v.id DESC`;

const FILES = `
  SELECT f.id, f.at, u.display_name AS person, c.username AS account, a.name AS asset, t.name AS platform, e.name AS enclave, f.direction, f.path, f.bytes, f.status, f.error, f.sha256, f.session_id
  FROM session_files f JOIN sessions s ON s.id = f.session_id JOIN users u ON u.id = s.user_id JOIN credentials c ON c.id = s.credential_id
    JOIN assets a ON a.id = c.asset_id JOIN archetypes t ON t.id = a.archetype_id LEFT JOIN enclaves e ON e.id = a.enclave_id
  WHERE f.at >= $1 AND f.at < $2 AND ${IN_ENCLAVE} ORDER BY f.id DESC`;

/** Reports over a period that the reader chooses. Each one also comes as a CSV file with every row. */
export async function reportRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit } = ctx;
  const access = 'reports.view' as const;
  const limited = { access, rateLimit: { max: 10, timeWindow: '1 minute' } };

  const compliance = async (p: Period) => {
    const rows = await db.rows(COMPLIANCE, values(p));
    return rows
      .map(({ username, kind, rotation_port, tried_ok, tried_error, rotate_after_use, ...r }) => ({
        ...r, ...rotationState({ username, kind, rotation_port, tried_ok, tried_error, rotate_after_use, ...r } as AccountState, p.to),
      }))
      .sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  };
  const people = (p: Period) => db.rows(PEOPLE, values(p));
  const used = (p: Period, limit: number) => db.rows(`${ACCESS} LIMIT ${limit}`, values(p));
  const moved = (p: Period, limit: number) => db.rows(`${FILES} LIMIT ${limit}`, values(p));
  const violations = (p: Period, limit: number) => db.rows(`${VIOLATIONS} LIMIT ${limit}`, ['', 'stopped', p.from, p.to, null, p.enclave]);

  app.get('/api/reports/compliance', { config: { access } }, (req) => compliance(parse(period, req.query)));
  app.get('/api/reports/people', { config: { access } }, (req) => people(parse(period, req.query)));
  app.get('/api/reports/access', { config: { access } }, (req) => used(parse(period, req.query), SCREEN_ROWS));
  app.get('/api/reports/files', { config: { access } }, (req) => moved(parse(period, req.query), SCREEN_ROWS));
  app.get('/api/reports/violations', { config: { access } }, (req) => violations(parse(period, req.query), SCREEN_ROWS));

  const files: Record<string, { columns: string[]; rows: (p: Period) => Promise<any[]> }> = {
    compliance: {
      columns: ['asset', 'account', 'platform', 'enclave', 'policy', 'status', 'reason', 'within_policy', 'rotations', 'failures', 'last_rotated', 'last_try', 'next_rotation'],
      rows: async (p) => (await compliance(p)).map((r) => ({ ...r, within_policy: r.withinPolicy, last_rotated: r.rotated_at, last_try: r.tried_at, next_rotation: r.rotatable ? r.next_rotation_at : null })),
    },
    people: {
      columns: ['person', 'username', 'role', 'status', 'two_step', 'added', 'last_sign_in', 'enclaves', 'platforms', 'assets', 'accounts', 'requests', 'sessions', 'violations'],
      rows: async (p) => (await people(p)).map((r) => ({ ...r, enclaves: r.enclaves.join('; '), platforms: r.platforms.join('; ') })),
    },
    access: {
      columns: ['started', 'ended', 'person', 'account', 'asset', 'platform', 'enclave', 'kind', 'minutes', 'reason', 'ticket', 'direct', 'approved_by', 'from_address', 'actions', 'violations', 'how_it_ended', 'session_id'],
      rows: async (p) => (await used(p, EXPORT_ROWS)).map((r) => ({ ...r, minutes: r.duration_ms === null ? null : Math.round(r.duration_ms / 6000) / 10 })),
    },
    files: { columns: ['at', 'person', 'account', 'asset', 'platform', 'enclave', 'direction', 'path', 'bytes', 'status', 'error', 'sha256', 'session_id'], rows: (p) => moved(p, EXPORT_ROWS) },
    violations: { columns: COMMAND_COLUMNS, rows: (p) => violations(p, EXPORT_ROWS) },
  };
  const send = async (user: User, reply: FastifyReply, name: string, p: Period) => {
    const rows = await files[name].rows(p);
    const [from, to] = [p.from.toISOString(), p.to.toISOString()];
    await audit.log(user, 'report.exported', name, { from, to, rows: rows.length });
    // The page names the file, because only the browser knows which days these are for the reader.
    reply.header('content-type', 'text/csv; charset=utf-8').header('content-disposition', 'attachment').header('cache-control', 'no-store');
    return sheet(files[name].columns, rows);
  };
  for (const name of Object.keys(files)) {
    app.get(`/api/reports/${name}.csv`, { config: limited }, (req, reply) => send(req.user, reply, name, parse(period, req.query)));
  }

  app.get('/api/reports/usage', { config: { access } }, async (req) => {
    const p = parse(period, req.query);
    const v = values(p);
    const at = `JOIN credentials c ON c.id = q.credential_id JOIN assets a ON a.id = c.asset_id`;
    const within = `q.created_at >= $1 AND q.created_at < $2 AND ${IN_ENCLAVE}`;
    const [requests, sessions, accounts, unused] = await Promise.all([
      db.rows(`SELECT q.status, count(*) AS n FROM requests q ${at} WHERE NOT q.direct AND ${within} GROUP BY q.status`, v),
      db.one(`SELECT count(*) AS n, coalesce(sum(q.duration_ms), 0)::bigint AS ms FROM sessions q ${at} WHERE q.started_at >= $1 AND q.started_at < $2 AND ${IN_ENCLAVE}`, v),
      db.rows(
        `SELECT c.username || ' on ' || a.name AS name, p.name AS policy, count(q.id) AS requests, count(DISTINCT q.requester_id) AS people
         FROM requests q ${at} JOIN policies p ON p.id = c.policy_id WHERE ${within} GROUP BY c.id, a.name, p.name ORDER BY requests DESC, 1 LIMIT 20`,
        v,
      ),
      db.rows(
        `SELECT c.username || ' on ' || a.name AS name, max(q.created_at) AS last_request FROM credentials c JOIN assets a ON a.id = c.asset_id LEFT JOIN requests q ON q.credential_id = c.id AND q.created_at < $2
         WHERE NOT c.is_manager AND c.created_at < $1 AND ${IN_ENCLAVE} GROUP BY c.id, a.name HAVING coalesce(max(q.created_at), '-infinity') < $1 ORDER BY 1 LIMIT 50`,
        v,
      ),
    ]);
    return { requests, sessions, accounts, unused };
  });
}
