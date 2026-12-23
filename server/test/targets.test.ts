// Runs against real servers: see targets.sh for the SSH accounts.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { after, before, test } from 'node:test';
import pg from 'pg';
import { addPerson, adminQuery, pgTarget, startServer, until } from './helpers.ts';
import type { Client } from './helpers.ts';

let server: Awaited<ReturnType<typeof startServer>>;
let admin: Client;
let user: Client;
let userId: string;
let policyId: string;
let assetId: string;
const accounts: Record<string, string> = {};

const credential = async (id: string) => (await admin.ok('GET', '/api/credentials')).find((c: any) => c.id === id);

async function approved(credentialId: string, mode = 'session', client = user): Promise<string> {
  const { id } = await client.ok('POST', '/api/requests', { credentialId, mode, reason: 'Test work', minutes: 30 });
  await admin.ok('POST', `/api/requests/${id}/decision`, { decision: 'approve' });
  return id;
}

async function openShell(requestId: string) {
  const socket = user.socket(`/api/terminal?request=${requestId}&cols=100&rows=30`);
  await until(() => socket.ready || socket.ended, 'shell');
  assert.ok(socket.ready, socket.ended);
  return { socket, id: socket.ready!.id };
}

before(async () => {
  server = await startServer();
  admin = await server.client().setup();
  ({ client: user, id: userId } = await addPerson(server, admin, 'dimas', 'User'));
  policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  ({ id: assetId } = await admin.asset('Linux', { name: 'test-ssh', address: '127.0.0.1', port: 2222 }));
  for (const [username, secret, isManager] of [['krself', 'Self-start-1', false], ['krapp', 'App-start-1', false]] as const) {
    accounts[username] = (await admin.ok('POST', '/api/credentials', { assetId, username, kind: 'password', secret, policyId, isManager })).id;
  }
});
after(() => server.app.close());

test('nothing signs in before the host key is confirmed', async () => {
  const [asset] = await admin.ok('GET', '/api/assets');
  assert.equal(asset.reach_state, 'reachable');
  assert.equal(asset.hostKeyState, 'confirm');
  const result = await admin.ok('POST', `/api/credentials/${accounts.krself}/test`);
  assert.match(result.message, /Confirm the host key/);
  assert.equal((await admin.call('POST', `/api/assets/${assetId}/confirm-host-key`, { fingerprint: 'SHA256:other' })).status, 409);
  await admin.ok('POST', `/api/assets/${assetId}/confirm-host-key`, { fingerprint: asset.seenHostKey });
  assert.equal((await admin.ok('POST', `/api/credentials/${accounts.krself}/test`)).state, 'ok');
});

test('an account changes its own password with passwd', async () => {
  assert.deepEqual(await admin.ok('POST', `/api/credentials/${accounts.krself}/rotate`), { ok: true });
  assert.equal((await credential(accounts.krself)).rotation_state, 'ok');
  assert.equal((await admin.ok('POST', `/api/credentials/${accounts.krself}/test`)).state, 'ok');
});

test('a manager account changes the password of another account with sudo', async () => {
  accounts.krmanager = (await admin.ok('POST', '/api/credentials', { assetId, username: 'krmanager', kind: 'password', secret: 'Manager-start-1', policyId, isManager: true })).id;
  // The stored password of krapp does not have to be right for the manager to repair it.
  await admin.ok('PUT', `/api/credentials/${accounts.krapp}`, { policyId, isManager: false, secret: 'no longer correct' });
  assert.equal((await admin.ok('POST', `/api/credentials/${accounts.krapp}/test`)).state, 'refused');
  assert.deepEqual(await admin.ok('POST', `/api/credentials/${accounts.krapp}/rotate`), { ok: true });
  assert.equal((await admin.ok('POST', `/api/credentials/${accounts.krapp}/test`)).state, 'ok');
});

test('a rotation that never got in reports that nothing changed', async () => {
  const id = (await admin.ok('POST', '/api/credentials', { assetId, username: 'ghost', kind: 'password', secret: 'x', policyId })).id;
  await server.ctx.db.pool.query('UPDATE credentials SET is_manager = false WHERE id = $1', [accounts.krmanager]);
  assert.equal((await admin.ok('POST', `/api/credentials/${id}/rotate`)).ok, false);
  await server.ctx.db.pool.query('UPDATE credentials SET is_manager = true WHERE id = $1', [accounts.krmanager]);
  const { rows } = await server.ctx.db.pool.query('SELECT rotation_state, pending_secret FROM credentials WHERE id = $1', [id]);
  assert.deepEqual(rows[0], { rotation_state: 'failed', pending_secret: null });
});

test('a half finished rotation is recovered', async () => {
  const { db, vault } = server.ctx;
  const id = accounts.krapp;
  // The state after a crash between the change on the server and the save here: the live password is the pending one.
  await db.pool.query("UPDATE credentials SET pending_secret = secret, secret = $2, rotation_state = 'uncertain' WHERE id = $1", [id, vault.encrypt('the old one', `credential:${id}`)]);
  assert.deepEqual(await admin.ok('POST', `/api/credentials/${id}/rotate`), { ok: true });
  assert.equal((await admin.ok('POST', `/api/credentials/${id}/test`)).state, 'ok');
});

test('Windows rotation is off until it is turned on, and then starts its schedule from that moment', async () => {
  const { id } = await admin.asset('Windows', { name: 'win-1', address: '127.0.0.1', port: 1 });
  const add = async (username: string) => (await admin.ok('POST', '/api/credentials', { assetId: id, username, kind: 'password', secret: 'x', policyId })).id;
  const [local, dotted, domain, upn] = [await add('svc'), await add('.\\svc2'), await add('CORP\\svc'), await add('svc@corp.example')];
  const { db } = server.ctx;
  await db.pool.query("UPDATE credentials SET next_rotation_at = now() - interval '1 day' WHERE asset_id = $1", [id]);
  assert.equal((await credential(local)).rotatable, false);
  assert.equal((await admin.call('POST', `/api/credentials/${local}/rotate`)).status, 409);

  const { archetype_id: archetypeId } = (await admin.ok('GET', '/api/assets')).find((a: any) => a.id === id);
  const change = (more: object) => admin.ok('PUT', `/api/assets/${id}`, { name: 'win-1', address: '127.0.0.1', port: 1, archetypeId, ...more });
  await change({ rotationPort: 2222 });
  assert.deepEqual(await Promise.all([local, dotted, domain, upn].map(async (c) => (await credential(c)).rotatable)), [true, true, false, false]);
  assert.ok(new Date((await credential(local)).next_rotation_at) > new Date(Date.now() + 86_400_000));

  const asset = async () => (await admin.ok('GET', '/api/assets')).find((a: any) => a.id === id);
  assert.equal((await asset()).rotationKeyState, 'confirm');
  assert.match((await admin.ok('POST', `/api/credentials/${local}/rotate`)).error, /Confirm the SSH key/);
  assert.equal((await admin.call('POST', `/api/assets/${id}/confirm-rotation-key`, { fingerprint: 'SHA256:other' })).status, 409);
  await admin.ok('POST', `/api/assets/${id}/confirm-rotation-key`, { fingerprint: (await asset()).seenRotationKey });
  assert.equal((await asset()).rotationKeyState, 'confirmed');
  // Left out: stays. A new address is a new server.
  await change({ notes: 'x' });
  assert.equal((await asset()).rotationKeyState, 'confirmed');
  await change({ address: 'localhost' });
  assert.equal((await asset()).rotationKeyState, 'confirm');
  assert.ok(!('rotation_key' in (await asset())));
});

test('a PostgreSQL password rotates and the server never sees it in clear text', async () => {
  const role = `kr_dba_${Date.now()}`;
  await adminQuery(`CREATE ROLE ${role} LOGIN PASSWORD 'Db-start-1'`);
  try {
    const { id: dbAsset } = await admin.asset('PostgreSQL', { name: 'test-pg', ...pgTarget(), tlsMode: 'off' });
    const { id } = await admin.ok('POST', '/api/credentials', { assetId: dbAsset, username: role, kind: 'password', secret: 'Db-start-1', policyId });
    assert.deepEqual(await admin.ok('POST', `/api/credentials/${id}/rotate`), { ok: true });

    const request = await approved(id, 'reveal');
    const { secret } = await user.ok('POST', `/api/requests/${request}/reveal`);
    const client = new pg.Client({ host: pgTarget().address, port: pgTarget().port, user: role, password: secret, database: 'postgres' });
    await client.connect();
    await client.end();
    assert.equal((await admin.call('POST', `/api/requests/${request}/reveal`)).status, 403);
    await user.ok('POST', `/api/requests/${request}/close`);
    assert.equal((await user.call('POST', `/api/requests/${request}/reveal`)).status, 403);
    const { rows } = await server.ctx.db.pool.query('SELECT 1 FROM audit_log WHERE strpos(detail::text || target, $1) > 0', [secret]);
    assert.equal(rows.length, 0);
  } finally {
    await adminQuery(`DROP ROLE ${role}`);
  }
});

test('a session runs, is watched, locked, recorded and replayed', async () => {
  const request = await approved(accounts.krapp);
  const { socket, id } = await openShell(request);
  socket.type('echo hello-$((40+2))\n');
  await until(() => socket.output.includes('hello-42'), 'command output');

  const second = user.socket(`/api/terminal?request=${request}`);
  assert.match(await until(() => second.ended, 'refusal'), /already open/);

  const watcher = admin.socket(`/api/records/${id}/watch`);
  await until(() => watcher.output.includes('hello-42'), 'backlog for the watcher');
  assert.equal((await user.call('POST', `/api/records/${id}/lock`, { locked: true })).status, 403);

  await admin.ok('POST', `/api/records/${id}/lock`, { locked: true });
  await until(() => socket.messages.some((m) => m.t === 'lock' && m.v), 'lock notice');
  socket.type('echo typed-$((1+1))-locked\n');
  await new Promise((r) => setTimeout(r, 400));
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });
  await until(() => socket.messages.some((m) => m.t === 'lock' && !m.v), 'unlock notice');
  socket.type('echo after-$((2+2))\n');
  await until(() => watcher.output.includes('after-4'), 'watched output');
  assert.ok(!socket.output.includes('typed-2-locked'));

  await admin.ok('POST', `/api/records/${id}/end`);
  assert.match(await until(() => socket.ended, 'end'), /Ended by Ada Admin/);
  const record = await until(async () => (await admin.ok('GET', '/api/records')).find((r: any) => r.id === id && r.ended_at), 'saved record');
  assert.equal(record.recording_state, 'complete');
  const replay = await admin.ok('GET', `/api/records/${id}/replay`);
  assert.equal(replay.complete, true);
  const shown = replay.events.filter((e: any) => e[1] === 'o').map((e: any) => e[2]).join('');
  assert.ok(shown.includes('hello-42') && shown.includes('after-4'));

  assert.equal((await user.call('GET', `/api/records/${id}/replay`)).status, 403);
  const { client: approver } = await addPerson(server, admin, 'boss', 'Approver');
  await approver.ok('GET', `/api/records/${id}/replay`);
});

test('command rules stop a line before it runs, and every command is logged', async () => {
  const { id: enclaveId } = await admin.ok('POST', '/api/enclaves', { name: 'Elsewhere' });
  const rule = (name: string, patterns: string[], action: string, more = {}) => admin.ok('POST', '/api/command-rules', { name, kind: 'command', patterns, action, ...more });
  // Harmless stand-ins: if a rule fails to stop them, they print a marker.
  await rule('No blocked', ['printf'], 'block', { note: 'Ask the network team.' });
  await rule('No suspended', ['expr'], 'suspend');
  await rule('No ended', ['seq'], 'terminate');
  await rule('Not for this server', ['echo'], 'terminate', { enclaveIds: [enclaveId] });
  const commands = (id: string) => admin.ok('GET', `/api/records/${id}/commands`);
  const settle = () => new Promise((r) => setTimeout(r, 500));

  const { socket, id } = await openShell(await approved(accounts.krapp));
  const has = (text: string) => until(() => socket.output.includes(text), text);
  socket.type('echo ready-$((1+1))\r');
  await has('ready-2');

  // Typed key by key, with a mistake that is corrected.
  for (const key of 'prinx\x7ftf blocked-%s one\r') socket.type(key);
  await has('Command blocked by the rule "No blocked". Ask the network team.');
  // The blocked line is gone from the prompt, so Enter does not run it after all.
  socket.type('\r');
  await settle();
  // From history, where the keys alone say nothing.
  socket.type('echo printf; true\r');
  await settle();
  for (const keys of ['\x1b[A', '\x01', '\x1b[C'.repeat(5), '\x7f'.repeat(5), '\r']) { socket.type(keys); await settle(); }
  await until(() => socket.output.split('Command blocked').length === 3, 'block from history');
  // Several lines at once, and one line split over two.
  socket.type('echo first-$((2+1))\rpri\\\rntf blocked-%s two\recho dropped-$((1+1))\r');
  await until(() => socket.output.split('Command blocked').length === 4, 'block in pasted text');
  await has('first-3');

  // A password typed at a hidden prompt is not written down.
  socket.type('read -rs answer\r');
  await settle();
  socket.type('hunter2-secret\r');
  socket.type('echo len-${#answer}\r');
  await has('len-14');
  socket.type('echo $((6*7))-is-it\r');
  await has('42-is-it');

  socket.type('sudo expr 40 + 2\r');
  await has('Session suspended by the rule "No suspended"');
  assert.ok(socket.messages.some((m) => m.t === 'lock' && m.v && m.by === 'No suspended'));
  socket.type('echo while-$((1+1))-locked\r');
  await settle();
  const suspended = async () => (await admin.ok('GET', '/api/violations?outcome=suspend')).map((v: any) => v.suspended);
  await until(async () => (await suspended())[0], 'suspension in the list');
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });
  assert.deepEqual(await suspended(), [false]);
  socket.type('\recho back-$((3+3))\r');
  await has('back-6');

  socket.type('true && seq 3\r');
  assert.match(await until(() => socket.ended, 'end'), /command rule "No ended"/);
  for (const text of ['blocked-one', 'blocked-two', 'dropped-2', 'while-2', '\n42\r\n']) assert.ok(!socket.output.includes(text), text);

  await until(async () => (await commands(id)).some((c: any) => c.outcome === 'terminate'), 'saved command');
  const log = await commands(id);
  const lines = log.map((c: any) => `${c.outcome}: ${c.command}`);
  for (const line of ['run: echo ready-$((1+1))', 'block: printf blocked-%s one', 'run: echo printf; true', 'block: printf; true', 'run: (hidden input)', 'suspend: sudo expr 40 + 2', 'terminate: true && seq 3']) assert.ok(lines.includes(line), `${line} in ${JSON.stringify(lines)}`);
  assert.ok(!JSON.stringify(log).includes('hunter2'));

  const record = (await admin.ok('GET', '/api/records')).find((r: any) => r.id === id);
  assert.equal(record.violations, 5);
  assert.equal((await admin.ok('GET', '/api/commands?outcome=stopped&q=expr'))[0].rule, 'No suspended');
  const { client: approver } = await addPerson(server, admin, 'watcher', 'Approver');
  const violations = await approver.ok('GET', '/api/violations');
  assert.deepEqual(violations.map((v: any) => v.outcome), ['terminate', 'suspend', 'block', 'block', 'block']);
  assert.deepEqual(await approver.ok('GET', '/api/violations/summary'), { block: 3, suspend: 1, terminate: 1, people: 1 });
  const sheet = (await approver.call('GET', '/api/violations/export.csv?outcome=terminate')).body;
  assert.ok(sheet.includes('"true && seq 3"') && !sheet.includes('expr'));
  const audited = (await admin.ok('GET', '/api/audit?group=command')).map((e: any) => e.action);
  for (const action of ['command.block', 'command.suspend', 'command.terminate']) assert.ok(audited.includes(action), action);
  const replay = await admin.ok('GET', `/api/records/${id}/replay`);
  assert.ok(JSON.stringify(replay.events).includes('Session ended by the rule'));
  for (const r of await admin.ok('GET', '/api/command-rules')) await admin.ok('DELETE', `/api/command-rules/${r.id}`);
});

test('direct access of an administrator is recorded, follows the rules and ends with the session', async () => {
  const { id: rule } = await admin.ok('POST', '/api/command-rules', { name: 'No restarts for anyone', kind: 'command', patterns: ['reboot'], action: 'block', enclaveIds: [] });
  const { id: request } = await admin.ok('POST', '/api/requests/direct', { credentialId: accounts.krapp, mode: 'session' });
  const stranger = user.socket(`/api/terminal?request=${request}`);
  assert.match(await until(() => stranger.ended, 'refusal'), /not approved/);
  const socket = admin.socket(`/api/terminal?request=${request}`);
  await until(() => socket.ready ?? socket.ended, 'shell');
  assert.ok(socket.ready, socket.ended);
  socket.type('reboot\n');
  await until(() => socket.messages.some((m) => JSON.stringify(m).includes('No restarts for anyone')), 'blocked command');
  await admin.ok('POST', `/api/records/${socket.ready!.id}/end`);
  const record = await until(async () => (await admin.ok('GET', '/api/records')).find((r: any) => r.id === socket.ready!.id && r.ended_at), 'saved record');
  assert.deepEqual([record.person, record.violations, record.recording_state], ['Ada Admin', 1, 'complete']);
  await server.ctx.db.pool.query("UPDATE requests SET created_at = now() - interval '5 minutes' WHERE id = $1", [request]);
  await server.ctx.db.pool.query("UPDATE sessions SET ended_at = now() - interval '3 minutes' WHERE request_id = $1", [request]);
  await server.ctx.access.expireDue();
  assert.equal((await admin.ok('GET', `/api/requests/${request}`)).status, 'finished');
  await admin.ok('DELETE', `/api/command-rules/${rule}`);
});

test('files go up and down in an SSH session, within the policy, and are logged', async () => {
  const allow = (on: boolean) => server.ctx.db.pool.query('UPDATE policies SET allow_files = $1', [on]);
  await allow(false);
  const closed = await openShell(await approved(accounts.krapp));
  assert.equal(closed.socket.ready!.files, null);
  assert.equal((await user.upload(closed.id, '', 'no.txt', 'x')).status, 403);
  closed.socket.ws.close();

  // An administrator does not depend on the policy.
  const { id: direct } = await admin.ok('POST', '/api/requests/direct', { credentialId: accounts.krself, mode: 'session' });
  const own = admin.socket(`/api/terminal?request=${direct}`);
  await until(() => own.ready ?? own.ended, 'shell');
  assert.equal(own.ready!.files, 'server');
  assert.ok(Array.isArray((await admin.files(own.ready!.id)).entries));
  own.ws.close();

  await allow(true);
  const { socket, id } = await openShell(await approved(accounts.krapp));
  assert.equal(socket.ready!.files, 'server');
  const home = (await user.files(id)).path;
  const name = `up ${Date.now()} é.bin`;
  const data = Buffer.alloc(3_000_000, 'keyridian ');
  const sent = await user.upload(id, home, name, data);
  assert.deepEqual([sent.status, sent.body.bytes, sent.body.path], [200, data.length, `${home}/${name}`]);
  assert.equal((await user.files(id)).entries.find((e: any) => e.name === name).size, data.length);
  assert.equal((await user.upload(id, home, name, 'short')).body.code, 'exists');
  assert.equal((await user.upload(id, home, name, 'short', true)).status, 200);
  const back = await user.download(id, `${home}/${name}`);
  assert.deepEqual([back.status, back.body], [200, 'short']);
  assert.equal((await user.upload(id, home, 'empty', '', true)).status, 200);
  assert.equal((await user.download(id, `${home}/empty`)).body, '');

  assert.equal((await user.upload(id, '/etc', 'keyridian-test', 'x')).status, 403);
  assert.equal((await user.upload(id, home, '../up.txt', 'x')).status, 400);
  assert.equal((await user.download(id, '/etc/shadow')).status, 403);
  assert.equal((await user.download(id, home)).status, 400);
  // A session belongs to one person, also for someone who may open any account.
  assert.equal((await admin.call('GET', `/api/sessions/${id}/files`)).status, 404);

  const settings = await admin.ok('GET', '/api/settings');
  await admin.ok('PUT', '/api/settings', { ...settings, maxFileMb: 1 });
  assert.equal((await user.upload(id, home, 'large.bin', data)).status, 413);
  assert.ok(!(await user.files(id)).entries.some((e: any) => e.name === 'large.bin'));
  await admin.ok('PUT', '/api/settings', settings);

  await admin.ok('POST', `/api/records/${id}/lock`, { locked: true });
  assert.equal((await user.upload(id, home, 'locked.txt', 'x')).status, 409);
  assert.equal((await user.download(id, `${home}/${name}`)).status, 409);
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });

  // An upload that is under way stops with the session, and leaves nothing behind.
  let stopped!: () => void;
  const slow = fetch(`http://${server.base}/api/sessions/${id}/files/content?folder=&name=half.bin`, {
    method: 'PUT', duplex: 'half', headers: { cookie: user.cookie, 'x-forwarded-for': user.ip, 'x-keyridian': '1', 'content-type': 'application/octet-stream' },
    body: new ReadableStream({ start(c) { c.enqueue(Buffer.alloc(1000)); stopped = () => c.close(); } }),
  } as any).then((r) => r.status, () => 0);
  await until(async () => (await user.files(id)).entries.some((e: any) => e.name === 'half.bin'), 'the start of an upload');
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: true });
  await until(async () => (await server.ctx.db.rows("SELECT 1 FROM session_files WHERE path LIKE '%half.bin' AND status = 'failed'")).length, 'the end of that upload');
  stopped();
  assert.notEqual(await slow, 200);
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });
  assert.ok(!(await user.files(id)).entries.some((e: any) => e.name === 'half.bin'));

  socket.type('rm -f up* empty; exit\n');
  await until(() => socket.ended, 'end');
  assert.equal((await user.call('GET', `/api/sessions/${id}/files`)).status, 404);
  const now = Date.now();
  const report = await admin.ok('GET', `/api/reports/files?${new URLSearchParams({ from: new Date(now - 3_600_000).toISOString(), to: new Date(now + 60_000).toISOString(), enclave: '' })}`);
  const [last, first] = [report.find((f: any) => f.direction === 'download' && f.path.endsWith(name)), report.findLast((f: any) => f.path.endsWith(name))];
  assert.deepEqual([first.direction, first.status, Number(first.bytes), first.sha256], ['upload', 'done', data.length, createHash('sha256').update(data).digest('hex')]);
  assert.deepEqual([last.person, last.status, Number(last.bytes)], ['dimas person', 'done', 5]);
  const audit = (await admin.ok('GET', '/api/audit?group=file')).map((e: any) => e.action);
  for (const action of ['file.uploaded', 'file.downloaded', 'file.failed']) assert.ok(audit.includes(action), action);
  await allow(false);
});

test('revoking, expiry and blocking a person cut a live session', async () => {
  const revoked = await approved(accounts.krapp);
  const one = await openShell(revoked);
  await admin.ok('POST', `/api/requests/${revoked}/close`);
  assert.match(await until(() => one.socket.ended, 'revoke'), /revoked/);

  const expiring = await approved(accounts.krapp);
  await server.ctx.db.pool.query("UPDATE requests SET expires_at = now() + interval '2 seconds' WHERE id = $1", [expiring]);
  const two = await openShell(expiring);
  assert.match(await until(() => two.socket.ended, 'expiry'), /ran out/);
  const late = user.socket(`/api/terminal?request=${expiring}`);
  assert.match(await until(() => late.ended, 'refusal'), /not approved or has already ended/);

  const three = await openShell(await approved(accounts.krapp));
  const me = (await admin.ok('GET', '/api/users')).find((u: any) => u.id === userId);
  await admin.ok('PUT', `/api/users/${userId}`, { name: me.display_name, roleId: me.role_id, active: false });
  await until(() => three.socket.ended, 'block');
  assert.equal((await user.call('GET', '/api/requests')).status, 401);
});

test('a changed host key blocks every sign-in', async () => {
  await server.ctx.db.pool.query("UPDATE assets SET host_key = replace(host_key, right(host_key, 6), 'AAAAAA') WHERE id = $1", [assetId]);
  assert.match((await admin.ok('POST', `/api/credentials/${accounts.krapp}/test`)).message, /host key changed/);
  await admin.ok('POST', `/api/assets/${assetId}/check`);
  assert.equal((await admin.ok('GET', '/api/assets')).find((a: any) => a.id === assetId).hostKeyState, 'changed');
  const health = await admin.ok('POST', '/api/health/run');
  assert.equal(health.find((l: any) => l.id === 'records-assets').status, 'down');
});
