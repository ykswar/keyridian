// Password rotation on a real Windows Server, prepared by windows-target.ps1. Runs when TEST_WINDOWS_PASSWORD is set.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { after, test } from 'node:test';
import { addPerson, startServer, stayAlive, until } from './helpers.ts';

const password = process.env.TEST_WINDOWS_PASSWORD;
const skip = !password && 'TEST_WINDOWS_PASSWORD is not set';
let server: Awaited<ReturnType<typeof startServer>>;
after(async () => {
  await server?.app.close();
});

test('passwords of local accounts rotate on Windows', { skip, timeout: 600_000 }, async (t) => {
  server = await startServer();
  const admin = await server.client().setup();
  const { client: user } = await addPerson(server, admin, 'dimas', 'User');
  const policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  const { id: assetId } = await admin.asset('Windows', { name: 'windows', address: '127.0.0.1', port: 3389, rotationPort: 22 });
  const asset = async () => (await admin.ok('GET', '/api/assets'))[0];
  const add = async (username: string, isManager = false, secret = password) => (await admin.ok('POST', '/api/credentials', { assetId, username, kind: 'password', secret, policyId, isManager })).id as string;
  const rotate = (id: string) => admin.ok('POST', `/api/credentials/${id}/rotate`);
  const check = (id: string) => admin.ok('POST', `/api/credentials/${id}/test`);
  const stored = async (id: string) => {
    const row = await server.ctx.db.one('SELECT secret FROM credentials WHERE id = $1', [id]);
    return server.ctx.vault.decrypt(row.secret, `credential:${id}`).toString();
  };
  const self = await add('krself');

  await t.test('nothing is sent before the SSH key is confirmed', async () => {
    const result = await rotate(self);
    assert.match(result.error, /Confirm the SSH key/);
    const { seenRotationKey, rotationKeyState } = await asset();
    assert.equal(rotationKeyState, 'confirm');
    const file = execFileSync('ssh-keygen', ['-lf', 'C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub'], { encoding: 'utf8' });
    const others = ['rsa', 'ecdsa'].map((k) => execFileSync('ssh-keygen', ['-lf', `C:\\ProgramData\\ssh\\ssh_host_${k}_key.pub`], { encoding: 'utf8' })).join('');
    assert.ok((file + others).includes(seenRotationKey));
    await admin.ok('POST', `/api/assets/${assetId}/confirm-rotation-key`, { fingerprint: seenRotationKey });
  });
  await t.test('an account without administrator rights changes its own password', async () => {
    assert.equal((await check(self)).state, 'ok');
    assert.deepEqual(await rotate(self), { ok: true });
    assert.notEqual(await stored(self), password);
    assert.equal((await check(self)).state, 'ok');
    // Again, so that the first new password is the old one now.
    assert.deepEqual(await rotate(self), { ok: true });
  });
  let other = '';
  await t.test('a wrong stored password changes nothing', async () => {
    other = await add('.\\krother', false, 'not the password');
    const result = await rotate(other);
    assert.equal(result.ok, false);
    assert.equal((await admin.ok('GET', '/api/credentials')).find((c: any) => c.id === other).rotation_state, 'failed');
  });
  await t.test('a manager sets the password of an account that may not sign in over SSH', async () => {
    const manager = await add('krmanager', true);
    assert.equal((await check(other)).state, 'refused');
    assert.deepEqual(await rotate(other), { ok: true });
    assert.equal((await check(other)).state, 'ok');
    assert.deepEqual(await rotate(manager), { ok: true });
    assert.deepEqual(await rotate(self), { ok: true });
  });
  await t.test('an account that does not exist is reported', async () => {
    const result = await rotate(await add('ghost'));
    assert.match(result.error, /Windows refused the change: \S/);
    console.log(result.error);
  });
  await t.test('a password that Windows does not accept leaves the old one in place', async () => {
    execFileSync('net', ['accounts', '/minpwlen:14']);
    await server.ctx.db.pool.query("UPDATE policies SET password_length = 12 WHERE id = $1", [policyId]);
    const before = await stored(other);
    const result = await rotate(other);
    console.log(result.error);
    assert.match(result.error, /Windows refused the change/);
    assert.equal(await stored(other), before);
    assert.equal((await admin.ok('GET', '/api/credentials')).find((c: any) => c.id === other).rotation_state, 'failed');
    execFileSync('net', ['accounts', '/minpwlen:0']);
    await server.ctx.db.pool.query("UPDATE policies SET password_length = 24 WHERE id = $1", [policyId]);
  });
  await t.test('an RDP session opens with the rotated password', async () => {
    const { seenHostKey } = await asset();
    await admin.ok('POST', `/api/assets/${assetId}/confirm-host-key`, { fingerprint: seenHostKey });
    const { id } = await user.ok('POST', '/api/requests', { credentialId: other, mode: 'session', reason: 'Test work', minutes: 30 });
    await admin.ok('POST', `/api/requests/${id}/decision`, { decision: 'approve' });
    const socket = user.socket(`/api/terminal?request=${id}&width=1024&height=768`);
    stayAlive(socket);
    await until(() => socket.ready || socket.ended, 'desktop', 60_000);
    assert.ok(socket.ready, socket.ended);
    await admin.ok('POST', `/api/records/${socket.ready!.id}/end`);
  });
  await t.test('no secret is in the audit log or the Windows event log', async () => {
    const secrets = [await stored(self), await stored(other)];
    const audit = JSON.stringify(await admin.ok('GET', '/api/audit'));
    const events = execFileSync('powershell', ['-NoProfile', '-Command', "Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational','Windows PowerShell' -MaxEvents 400 | ForEach-Object { $_.Message }"], { encoding: 'utf8', maxBuffer: 64e6 });
    for (const secret of secrets) assert.ok(!audit.includes(secret) && !events.includes(secret));
  });
});
