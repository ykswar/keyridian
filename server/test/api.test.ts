import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';
import { buildApp } from '../src/app.ts';
import { currentStep, totpAt } from '../src/totp.ts';
import { addPerson, startServer, until } from './helpers.ts';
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
  const paths = ['/api/requests', '/api/records', '/api/assets', '/api/credentials', '/api/policies', '/api/users', '/api/roles', '/api/health', '/api/audit', '/api/audit/export.csv', '/api/reports', '/api/settings', '/api/dashboard', '/api/search?q=a'];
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
  for (const path of ['/api/assets', '/api/credentials', '/api/users', '/api/audit', '/api/settings', '/api/health', '/api/reports']) assert.equal(await status(user, 'GET', path), 403, path);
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
  const asset = { name: 'moved-host', type: 'linux', address: '127.0.0.1', port: 9, protocol: 'ssh' };
  const { id } = await clerk.ok('POST', '/api/assets', asset);
  await clerk.ok('PUT', `/api/assets/${id}`, { ...asset, port: 10 });
  const policyId = (await admin.ok('GET', '/api/policies'))[0].id;
  await admin.ok('POST', '/api/credentials', { assetId: id, username: 'root', kind: 'password', secret: 'x', policyId });
  await clerk.ok('PUT', `/api/assets/${id}`, { ...asset, port: 10, notes: 'rack 4' });
  assert.equal((await clerk.call('PUT', `/api/assets/${id}`, { ...asset, port: 11 })).status, 403);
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
  const { id: assetId } = await admin.ok('POST', '/api/assets', { name: 'closed-host', type: 'linux', address: '127.0.0.1', port: 9, protocol: 'ssh' });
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
