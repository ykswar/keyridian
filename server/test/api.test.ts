import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { buildApp } from '../src/app.ts';
import { currentStep, totpAt } from '../src/totp.ts';
import { addPerson, adminQuery, pgTarget, startServer, until } from './helpers.ts';
import type { Client } from './helpers.ts';

let server: Awaited<ReturnType<typeof startServer>>;
let admin: Client;

before(async () => {
  server = await startServer();
  admin = await server.client().setup();
});
after(() => server.app.close());

test('setup needs the token and works once', async () => {
  const body = { username: 'evil', name: 'Evil', password: 'long enough password' };
  assert.equal((await server.client().call('POST', '/api/auth/setup', { ...body, token: 'wrong' })).status, 403);
  assert.equal((await server.client().call('POST', '/api/auth/setup', { ...body, token: 'setup-token-for-tests' })).status, 409);
});

test('every route but the public ones refuses a caller without a login', async () => {
  const paths = ['/api/requests', '/api/records', '/api/assets', '/api/credentials', '/api/policies', '/api/users', '/api/roles', '/api/health', '/api/audit', '/api/audit/export.csv', '/api/reports/compliance', '/api/reports/people.csv', '/api/reports/usage', '/api/settings', '/api/dashboard', '/api/search?q=a', '/api/enclaves', '/api/archetypes', '/api/command-rules', '/api/commands', '/api/commands/export.csv', '/api/matrix', '/api/matrix/export.csv', '/api/violations', '/api/violations/summary', '/api/violations/export.csv'];
  for (const path of paths) assert.equal((await server.client().call('GET', path)).status, 401, path);
});

test('forged requests are refused', async () => {
  assert.equal((await admin.call('POST', '/api/auth/logout', undefined, { 'x-keyridian': '' })).status, 403);
  assert.equal((await admin.call('GET', '/api/assets', undefined, { origin: 'https://evil.example' })).status, 403);
  const socket = admin.socket('/api/terminal?request=x', 'https://evil.example');
  await until(() => socket.status === 403, 'refused socket');
});

test('each role reaches only its own menus', async () => {
  const { client: user } = await addPerson(server, admin, 'plain', 'User');
  const { client: auditor } = await addPerson(server, admin, 'auditor', 'Auditor');
  const status = async (c: Client, method: string, path: string, body?: unknown) => (await c.call(method, path, body)).status;
  for (const path of ['/api/records', '/api/policies', '/api/roles', '/api/search?q=a', '/api/assets', '/api/credentials', '/api/users', '/api/audit', '/api/settings', '/api/health', '/api/reports/access', '/api/reports/violations.csv', '/api/enclaves', '/api/command-rules', '/api/commands', '/api/matrix', '/api/violations', '/api/violations/export.csv']) assert.equal(await status(user, 'GET', path), 403, path);
  assert.equal(await status(auditor, 'GET', '/api/audit'), 200);
  assert.equal(await status(auditor, 'POST', '/api/assets', {}), 403);
  assert.equal(await status(auditor, 'POST', '/api/policies', {}), 403);
  assert.equal(await status(auditor, 'GET', '/api/requests/options'), 403);
  assert.equal(await status(auditor, 'PUT', '/api/settings', {}), 403);
});

test('people wait for a new password before they can do anything', async () => {
  const { roles } = await admin.ok('GET', '/api/roles');
  const made = await admin.ok('POST', '/api/users', { username: 'fresh', name: 'Fresh', roleId: roles.find((r: any) => r.name === 'Administrator').id });
  const c = server.client();
  await c.ok('POST', '/api/auth/login', { username: 'fresh', password: made.temporaryPassword });
  assert.equal((await c.call('GET', '/api/users')).body.code, 'must_change_password');
});

test('repeated wrong passwords lock the account', async () => {
  const { password } = await addPerson(server, admin, 'locky', 'User');
  const c = server.client();
  for (let i = 0; i < 5; i++) assert.equal((await c.call('POST', '/api/auth/login', { username: 'locky', password: 'nope' })).body.code, 'bad_login');
  assert.equal((await c.call('POST', '/api/auth/login', { username: 'locky', password })).body.code, 'locked');
});

test('two-step sign-in is enforced and a code works once', async () => {
  const { client, password } = await addPerson(server, admin, 'mfa', 'User');
  const { secret } = await client.ok('POST', '/api/auth/mfa/start', { password });
  await client.ok('POST', '/api/auth/mfa/confirm', { code: totpAt(secret, currentStep()) });
  const c = server.client();
  assert.equal((await c.call('POST', '/api/auth/login', { username: 'mfa', password })).body.code, 'mfa_required');
  const used = await c.call('POST', '/api/auth/login', { username: 'mfa', password, code: totpAt(secret, currentStep()) });
  assert.equal(used.body.code, 'mfa_wrong');
  await c.ok('POST', '/api/auth/login', { username: 'mfa', password, code: totpAt(secret, currentStep() + 1) });
});

test('nobody can give or take more than they have', async () => {
  const { roles } = await admin.ok('GET', '/api/roles');
  const administrator = roles.find((r: any) => r.name === 'Administrator').id;
  await admin.ok('POST', '/api/roles', { name: 'Helpdesk', permissions: ['users.manage', 'assets.view'] });
  const { client: helpdesk } = await addPerson(server, admin, 'helpdesk', 'Helpdesk');
  const boss = (await admin.ok('GET', '/api/users')).find((u: any) => u.username === 'admin');
  assert.equal((await helpdesk.call('POST', '/api/users', { username: 'x', name: 'X', roleId: administrator })).status, 403);
  assert.equal((await helpdesk.call('POST', '/api/roles', { name: 'Big', permissions: ['config.manage'] })).status, 403);
  assert.equal((await helpdesk.call('POST', `/api/users/${boss.id}/reset`, {})).status, 403);
  assert.equal((await helpdesk.call('PUT', `/api/users/${boss.id}`, { name: 'x', roleId: administrator, active: false })).status, 403);
});

test('someone who manages only assets cannot send vault passwords to another server', async () => {
  await admin.ok('POST', '/api/roles', { name: 'Asset clerk', permissions: ['assets.view', 'assets.manage'] });
  const { client: clerk } = await addPerson(server, admin, 'clerk', 'Asset clerk');
  const archetypes = await admin.ok('GET', '/api/archetypes');
  const archetypeId = archetypes.find((t: any) => t.name === 'Linux').id;
  const asset = { name: 'moved-host', archetypeId, address: '127.0.0.1', port: 9 };
  const { id } = await clerk.ok('POST', '/api/assets', asset);
  await clerk.ok('PUT', `/api/assets/${id}`, { ...asset, port: 10 });
  const policyId = (await admin.ok('GET', '/api/policies'))[0].id;
  await admin.ok('POST', '/api/credentials', { assetId: id, username: 'root', kind: 'password', secret: 'x', policyId });
  await clerk.ok('PUT', `/api/assets/${id}`, { ...asset, port: 10, notes: 'rack 4' });
  assert.equal((await clerk.call('PUT', `/api/assets/${id}`, { ...asset, port: 11 })).status, 403);
  assert.equal((await clerk.call('PUT', `/api/assets/${id}`, { ...asset, port: 10, archetypeId: archetypes.find((t: any) => t.name === 'PostgreSQL').id })).status, 403);
});

test('background refreshes do not keep an unattended console signed in', async () => {
  const { client, id } = await addPerson(server, admin, 'idle', 'User');
  const age = () => server.ctx.db.pool.query("UPDATE auth_sessions SET last_seen_at = now() - interval '20 minutes' WHERE user_id = $1", [id]);
  const seen = async () => (await server.ctx.db.one("SELECT last_seen_at < now() - interval '10 minutes' AS old FROM auth_sessions WHERE user_id = $1", [id]))?.old;
  await age();
  assert.equal((await client.call('GET', '/api/requests', undefined, { 'x-keyridian-background': '1' })).status, 200);
  assert.equal(await seen(), true);
  await client.ok('GET', '/api/requests');
  assert.equal(await seen(), false);
  await server.ctx.db.pool.query("UPDATE auth_sessions SET last_seen_at = now() - interval '31 minutes' WHERE user_id = $1", [id]);
  assert.equal((await client.call('GET', '/api/requests')).status, 401);
});

test('the last administrator stays', async () => {
  const solo = await startServer();
  try {
    const a = await solo.client().setup();
    const [me] = await a.ok('GET', '/api/users');
    assert.equal((await a.call('PUT', `/api/users/${me.id}`, { name: 'x', roleId: me.role_id, active: false })).status, 409);
  } finally {
    await solo.app.close();
  }
});

test('approval rules hold', async () => {
  const { client: asker } = await addPerson(server, admin, 'asker', 'Approver');
  const { client: second } = await addPerson(server, admin, 'second', 'Approver');
  const policies = await admin.ok('GET', '/api/policies');
  const critical = policies.find((p: any) => p.name === 'Critical').id;
  const { id: assetId } = await admin.asset('Linux', { name: 'closed-host', address: '127.0.0.1', port: 9 });
  const { id: credentialId } = await admin.ok('POST', '/api/credentials', { assetId, username: 'root', kind: 'password', secret: 'x', policyId: critical });
  const ask = { credentialId, mode: 'session', reason: 'Patching', minutes: 30 };

  assert.match((await asker.call('POST', '/api/requests', ask)).body.message, /ticket/);
  assert.match((await asker.call('POST', '/api/requests', { ...ask, ticket: 'CHG-1', minutes: 600 })).body.message, /at most 60/);
  assert.match((await asker.call('POST', '/api/requests', { ...ask, ticket: 'CHG-1', mode: 'reveal' })).body.message, /does not allow/);
  const { id } = await asker.ok('POST', '/api/requests', { ...ask, ticket: 'CHG-1' });
  const decide = (c: Client, decision = 'approve') => c.call('POST', `/api/requests/${id}/decision`, { decision });

  assert.equal((await decide(asker)).status, 403);
  assert.equal((await decide(second)).body.status, 'pending');
  assert.equal((await decide(second)).status, 409);
  assert.equal((await decide(admin)).body.status, 'approved');
  assert.equal((await decide(admin, 'deny')).status, 409);

  const listed = (await admin.ok('GET', '/api/credentials')).find((c: any) => c.id === credentialId);
  assert.ok(!('secret' in listed) && !('pending_secret' in listed));
});

test('an administrator opens an account without a request, and nobody else does', async () => {
  const { client: person } = await addPerson(server, admin, 'direct', 'User');
  const { client: approver } = await addPerson(server, admin, 'indirect', 'Approver');
  const { client: chief, id: chiefId } = await addPerson(server, admin, 'chief', 'Administrator');
  const { id: enclaveId } = await admin.ok('POST', '/api/enclaves', { name: 'Direct zone' });
  const { id: assetId } = await admin.asset('Linux', { name: 'direct-host', enclaveId, address: '127.0.0.1', port: 9 });
  const policies = await admin.ok('GET', '/api/policies');
  const { roles } = await admin.ok('GET', '/api/roles');
  const { id: policyId } = await admin.ok('POST', '/api/policies', {
    name: 'Users only', description: '', approvalsRequired: 2, maxMinutes: 45, ticketRequired: true, allowReveal: true, rotationDays: null, rotateAfterUse: false, passwordLength: 24,
    requesterRoles: [roles.find((r: any) => r.name === 'User').id],
  });
  const add = async (username: string, policy: string) => (await admin.ok('POST', '/api/credentials', { assetId, username, kind: 'password', secret: `secret of ${username}`, policyId: policy })).id;
  const [open, critical] = [await add('ops', policyId), await add('root', policies.find((p: any) => p.name === 'Critical').id)];
  const direct = (c: Client, credentialId: string, mode = 'session') => c.call('POST', '/api/requests/direct', { credentialId, mode });

  for (const c of [person, approver]) assert.equal((await direct(c, open)).status, 403);
  assert.match((await direct(chief, critical, 'reveal')).body.message, /does not allow showing/);
  assert.equal((await direct(chief, critical)).status, 200);
  const shown = (await direct(chief, open, 'reveal')).body.id;
  assert.equal((await person.call('POST', `/api/requests/${shown}/reveal`)).status, 403);
  assert.equal((await person.call('GET', `/api/requests/${shown}`)).status, 404);
  assert.equal((await chief.ok('POST', `/api/requests/${shown}/reveal`)).secret, 'secret of ops');
  assert.ok(!(await approver.ok('GET', '/api/requests')).some((r: any) => r.direct));

  const zone = `enclave=${enclaveId}`;
  assert.deepEqual((await admin.ok('GET', `/api/reports/access?${zone}`)).map((r: any) => [r.person, r.account, r.direct, r.approved_by]), [['chief person', 'ops', true, '']]);
  assert.equal((await admin.ok('GET', `/api/reports/people?${zone}`)).find((p: any) => p.username === 'chief').requests, 0);
  const reach = async (id: string) => (await admin.ok('GET', `/api/matrix/${id}`)).filter((r: any) => r.asset === 'direct-host').map((r: any) => [r.account, r.access, r.approvals]);
  assert.deepEqual(await reach(chiefId), [['ops', 'direct', 0], ['root', 'direct', 0]]);
  assert.ok((await admin.ok('GET', '/api/audit?group=request')).some((e: any) => e.action === 'request.direct' && e.target === 'ops on direct-host'));

  // Access that never became a session does not stay open.
  const unused = (await direct(chief, open)).body.id;
  await server.ctx.db.pool.query("UPDATE requests SET created_at = now() - interval '3 minutes' WHERE id = $1", [unused]);
  await server.ctx.access.expireDue();
  assert.equal((await chief.ok('GET', `/api/requests/${unused}`)).status, 'finished');
  assert.equal((await chief.ok('GET', `/api/requests/${shown}`)).status, 'approved');

  // Losing the role ends what is open.
  const kept = (await direct(chief, open, 'reveal')).body.id;
  await admin.ok('PUT', `/api/users/${chiefId}`, { name: 'Chief', roleId: roles.find((r: any) => r.name === 'User').id, active: true });
  assert.equal((await server.ctx.db.one('SELECT status FROM requests WHERE id = $1', [kept])).status, 'revoked');
});

test('the audit log cannot be changed quietly', async () => {
  const { db, audit } = server.ctx;
  assert.equal((await audit.verify()).ok, true);
  await assert.rejects(db.pool.query("UPDATE audit_log SET actor_name = 'Nobody' WHERE seq = 2"), /append-only/);
  await assert.rejects(db.pool.query('DELETE FROM audit_log WHERE seq = 2'), /append-only/);
  // Someone who owns the database can drop the trigger. The keyed chain still shows it.
  await db.pool.query("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_change; UPDATE audit_log SET actor_name = 'Nobody' WHERE seq = 2; ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_change");
  assert.deepEqual(await audit.verify(), { ok: false, checked: 1, brokenAt: 2 });
});

test('a wrong master key stops the start', async () => {
  await assert.rejects(buildApp({ ...server.config, masterKey: randomBytes(32) }), /does not match this database/);
});

test('an install of the first version updates and keeps its assets', async () => {
  const name = `keyridian_test_${randomBytes(5).toString('hex')}`;
  await adminQuery(`CREATE DATABASE ${name}`);
  const { address, port } = pgTarget();
  const databaseUrl = `postgres://postgres:postgres@${address}:${port}/${name}`;
  const old = new pg.Client(databaseUrl);
  await old.connect();
  await old.query(readFileSync(new URL('../migrations/001_init.sql', import.meta.url), 'utf8'));
  await old.query("CREATE TABLE schema_migrations (name text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now()); INSERT INTO schema_migrations VALUES ('001_init.sql')");
  const before = [['web', 'linux', 'ssh'], ['dc', 'windows', 'rdp'], ['core', 'windows', 'ssh'], ['db', 'database', 'postgres'], ['fw', 'network', 'ssh'], ['odd', 'database', 'ssh']];
  for (const row of before) await old.query("INSERT INTO assets (name, type, protocol, address, port) VALUES ($1, $2, $3, 'host', 1)", row);
  await old.end();
  const updated = await startServer({ databaseUrl });
  try {
    const a = await updated.client().setup();
    const assets = await a.ok('GET', '/api/assets');
    const find = (n: string) => assets.find((x: any) => x.name === n);
    for (const [n, type, protocol] of before) assert.deepEqual([find(n).type, find(n).protocol], [type, protocol]);
    assert.deepEqual(before.map(([n]) => find(n).archetype), ['Linux', 'Windows', 'Windows over SSH', 'PostgreSQL', 'Network device', 'Database (ssh)']);
  } finally {
    await updated.app.close();
  }
});

test('enclaves and archetypes have unique names and stay while something uses them', async () => {
  const { id: enclaveId } = await admin.ok('POST', '/api/enclaves', { name: 'Production', description: 'Live systems' });
  assert.equal((await admin.call('POST', '/api/enclaves', { name: 'Production' })).status, 409);
  const palo = { name: 'Palo lab', type: 'network', protocol: 'ssh', port: 22 };
  const { id: archetypeId } = await admin.ok('POST', '/api/archetypes', palo);
  const { id: assetId } = await admin.ok('POST', '/api/assets', { name: 'fw-lab', enclaveId, archetypeId, address: '127.0.0.1', port: 9 });
  const asset = (await admin.ok('GET', '/api/assets')).find((x: any) => x.id === assetId);
  assert.deepEqual([asset.enclave, asset.archetype, asset.type, asset.protocol], ['Production', 'Palo lab', 'network', 'ssh']);
  assert.equal((await admin.call('PUT', `/api/archetypes/${archetypeId}`, { ...palo, type: 'linux' })).status, 409);
  await admin.ok('PUT', `/api/archetypes/${archetypeId}`, { ...palo, port: 2022 });
  assert.equal((await admin.call('DELETE', `/api/enclaves/${enclaveId}`)).status, 409);
  await admin.ok('DELETE', `/api/assets/${assetId}`);

  const rule = { name: 'No restarts', kind: 'command', patterns: ['reload'], action: 'suspend', enclaveIds: [enclaveId] };
  const { id: ruleId } = await admin.ok('POST', '/api/command-rules', rule);
  assert.match((await admin.call('DELETE', `/api/enclaves/${enclaveId}`)).body.message, /No restarts/);
  assert.equal((await admin.call('POST', '/api/command-rules', { ...rule, name: 'Everything', patterns: ['* *'] })).status, 400);
  assert.deepEqual(await admin.ok('POST', '/api/command-rules/try', { kind: 'command', patterns: ['reboot'], line: 'sudo reboot', type: 'linux' }), { matches: true });
  await admin.ok('DELETE', `/api/command-rules/${ruleId}`);
  await admin.ok('DELETE', `/api/enclaves/${enclaveId}`);
  await admin.ok('DELETE', `/api/archetypes/${archetypeId}`);
});

test('the user matrix follows the policies', async () => {
  const { client: person, id } = await addPerson(server, admin, 'matrix', 'User');
  const { id: enclaveId } = await admin.ok('POST', '/api/enclaves', { name: 'Matrix zone' });
  const { id: assetId } = await admin.asset('Linux', { name: 'matrix-host', enclaveId, address: '127.0.0.1', port: 9 });
  const policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  const { id: credentialId } = await admin.ok('POST', '/api/credentials', { assetId, username: 'ops', kind: 'password', secret: 'x', policyId });
  const cell = async () => (await admin.ok('GET', '/api/matrix?by=enclave')).cells.find((c: any) => c.person === id && c.group === enclaveId);
  assert.deepEqual(await cell(), { person: id, group: enclaveId, accounts: 1, assets: 1, open_now: 0 });
  const { id: request } = await person.ok('POST', '/api/requests', { credentialId, mode: 'session', reason: 'Look', minutes: 30 });
  await admin.ok('POST', `/api/requests/${request}/decision`, { decision: 'approve' });
  assert.equal((await cell()).open_now, 1);
  const row = (await admin.ok('GET', `/api/matrix/${id}`)).find((r: any) => r.asset === 'matrix-host');
  assert.deepEqual([row.enclave, row.archetype, row.account, row.policy, row.open_now], ['Matrix zone', 'Linux', 'ops', 'Standard', true]);
  assert.match((await admin.call('GET', '/api/matrix/export.csv')).body, /"Matrix zone","Linux","matrix-host","ops"/);

  const auditorRole = (await admin.ok('GET', '/api/roles')).roles.find((r: any) => r.name === 'Auditor').id;
  await admin.ok('PUT', `/api/users/${id}`, { name: 'Matrix', roleId: auditorRole, active: true });
  assert.equal(await cell(), undefined);
});

test('reports cover the period and the enclave that were asked for', async () => {
  const { client: person } = await addPerson(server, admin, 'reported', 'User');
  const { id: enclave } = await admin.ok('POST', '/api/enclaves', { name: 'Report zone' });
  const { id: assetId } = await admin.asset('Linux', { name: 'report-host', enclaveId: enclave, address: '127.0.0.1', port: 9 });
  const policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  const add = async (username: string) => (await admin.ok('POST', '/api/credentials', { assetId, username, kind: 'password', secret: 'x', policyId })).id;
  const [broken, fresh] = [await add('broken'), await add('fresh')];
  assert.equal((await admin.ok('POST', `/api/credentials/${broken}/rotate`)).ok, false);
  const { id: request } = await person.ok('POST', '/api/requests', { credentialId: fresh, mode: 'reveal', reason: 'Console work', minutes: 30 });
  await admin.ok('POST', `/api/requests/${request}/decision`, { decision: 'approve' });
  await person.ok('POST', `/api/requests/${request}/reveal`);

  const get = (name: string, more = '') => admin.ok('GET', `/api/reports/${name}?enclave=${enclave}${more}`);
  const rows = await get('compliance');
  assert.deepEqual(rows.map((r: any) => [r.account, r.status, r.failures]), [['broken', 'failed', 1], ['fresh', 'waiting', 0]]);
  assert.match(rows[0].reason, /The last try failed: ./);
  assert.match(rows[1].reason, /Never rotated/);
  assert.match((await admin.call('GET', `/api/reports/compliance.csv?enclave=${enclave}`)).body, /"report-host","broken","Linux","Report zone","Standard","failed"/);

  const used = await get('access');
  assert.deepEqual(used.map((r: any) => [r.person, r.account, r.kind, r.approved_by]), [['reported person', 'fresh', 'reveal', 'Ada Admin']]);
  const me = (await get('people')).find((p: any) => p.username === 'reported');
  assert.deepEqual([me.enclaves, me.accounts, me.requests], [['Report zone'], 2, 1]);
  assert.deepEqual(await get('violations'), []);
  assert.equal((await get('usage')).accounts[0].requests, 1);

  const past = '&from=2020-01-01T00:00:00Z&to=2020-02-01T00:00:00Z';
  for (const name of ['compliance', 'access', 'people']) assert.deepEqual(await get(name, past), [], name);
  assert.equal((await admin.call('GET', '/api/reports/access?from=2020-02-01T00:00:00Z&to=2020-01-01T00:00:00Z')).status, 400);
  assert.deepEqual(await admin.ok('GET', '/api/reports/compliance?enclave=none').then((all: any[]) => all.filter((r) => r.asset === 'report-host')), []);
});
