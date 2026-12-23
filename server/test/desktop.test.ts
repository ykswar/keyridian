// Pure parts always run. The rest needs guacd and the RDP server of rdp-target.sh, and runs when TEST_GUACD is set.
import assert from 'node:assert/strict';
import { appendFileSync, existsSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { filterInput, Framer, instruction } from '../src/desktop.ts';
import { addPerson, startServer, stayAlive, until } from './helpers.ts';
import type { Client, Socket } from './helpers.ts';

test('a stream is cut into whole instructions wherever it is split', () => {
  const stream = instruction('name', 'Zoë 😀 x😀') + instruction('sync', 12) + instruction('img', 'a'.repeat(300)) + instruction('x', '😀');
  for (let size = 1; size < 40; size++) {
    const framer = new Framer();
    const seen: string[][] = [];
    let out = '';
    for (let i = 0; i < stream.length; i += size) {
      const whole = framer.push(stream.slice(i, i + size), (e) => seen.push(e));
      assert.ok(!whole || whole.endsWith(';'));
      out += whole;
    }
    assert.equal(out, stream);
    assert.deepEqual(seen.map((e) => e[0]), ['name', 'sync', 'img', 'x']);
    assert.equal(seen[0][1], 'Zoë 😀 x😀');
  }
  assert.throws(() => new Framer().push('hello world, this is no instruction'));
});

test('a browser can move the mouse and type, and nothing else', () => {
  const mouse = instruction('mouse', 10, 20, 1);
  assert.deepEqual(filterInput(mouse + instruction('sync', 5), false), { keep: mouse + instruction('sync', 5), active: true, mouse: instruction('mouse', 10, 20) });
  assert.equal(filterInput(mouse + instruction('sync', 5), true)!.keep, instruction('sync', 5));
  for (const opcode of ['argv', 'clipboard', 'put', 'file', 'connect', 'select', 'disconnect', 'pipe']) assert.equal(filterInput(instruction(opcode, 0), false)!.keep, '', opcode);
  assert.equal(filterInput(instruction('size', 99999, 1), false)!.keep, instruction('size', 3840, 480));
  assert.equal(filterInput(`${mouse}4.argv,`, false), null);
  assert.equal(filterInput(instruction('key', '1;4.argv,1.0'), false), null);
});

const skip = !process.env.TEST_GUACD && 'TEST_GUACD is not set';
const MARK = '/tmp/keyridian-rdp-mark';
const SAY = '/tmp/keyridian-guard-say';
const HEARD = '/tmp/keyridian-guard-heard';
let server: Awaited<ReturnType<typeof startServer>>;
let admin: Client;
let user: Client;
let assetId: string;
let policyId: string;
let account: string;

const add = async (username: string, secret: string) => (await admin.ok('POST', '/api/credentials', { assetId, username, kind: 'password', secret, policyId })).id;
async function open(credentialId: string): Promise<Socket> {
  const { id } = await user.ok('POST', '/api/requests', { credentialId, mode: 'session', reason: 'Test work', minutes: 30 });
  await admin.ok('POST', `/api/requests/${id}/decision`, { decision: 'approve' });
  return user.socket(`/api/terminal?request=${id}&width=1024&height=768`);
}
const typeLine = async (socket: Socket, line: string) => {
  for (const key of [...line].map((c) => c.charCodeAt(0)).concat(0xff0d)) {
    socket.type(instruction('key', key, 1) + instruction('key', key, 0));
    await new Promise((r) => setTimeout(r, 15));
  }
};

before(async () => {
  if (skip) return;
  rmSync(MARK, { force: true });
  server = await startServer();
  admin = await server.client().setup();
  ({ client: user } = await addPerson(server, admin, 'dimas', 'User'));
  policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  ({ id: assetId } = await admin.asset('Windows', { name: 'test-rdp', address: '127.0.0.1', port: 3390 }));
  account = await add('krdesk', 'Desk-start-1');
});
after(() => server?.app.close());

test('a desktop only opens after its certificate was confirmed', { skip }, async () => {
  const early = await open(account);
  assert.match(await until(() => early.ended, 'refusal'), /Confirm the certificate/);
  const [asset] = await admin.ok('GET', '/api/assets');
  assert.equal(asset.hostKeyState, 'confirm');
  assert.match(asset.seenHostKey, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  await admin.ok('POST', `/api/assets/${assetId}/confirm-host-key`, { fingerprint: asset.seenHostKey });
});

test('a desktop session works, is watched, locked, recorded and replayed', { skip }, async () => {
  const socket = await open(account);
  stayAlive(socket);
  await until(() => socket.ready || socket.ended, 'desktop');
  assert.ok(socket.ready, socket.ended);
  const { id } = socket.ready!;
  await until(() => socket.output.includes('4.sync') && socket.output.length > 5000, 'picture', 20000);
  await new Promise((r) => setTimeout(r, 2500));
  socket.type(instruction('mouse', 200, 200, 0));

  const watcher = admin.socket(`/api/records/${id}/watch`);
  stayAlive(watcher);
  await until(() => watcher.output.includes('3.img') || watcher.output.includes('4.sync'), 'picture for the watcher');

  await admin.ok('POST', `/api/records/${id}/lock`, { locked: true });
  await until(() => socket.messages.some((m) => m.t === 'lock' && m.v), 'lock notice');
  await typeLine(socket, `touch ${MARK}`);
  // Someone who watches cannot type either.
  await typeLine(watcher, `touch ${MARK}`);
  await new Promise((r) => setTimeout(r, 700));
  assert.ok(!existsSync(MARK));
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });
  await until(() => socket.messages.some((m) => m.t === 'lock' && !m.v), 'unlock notice');
  await typeLine(socket, `touch ${MARK}`);
  await until(() => existsSync(MARK), 'typed command to run on the desktop');

  await admin.ok('POST', `/api/records/${id}/end`);
  assert.match(await until(() => socket.ended, 'end'), /Ended by Ada Admin/);
  await until(() => watcher.ws.readyState === watcher.ws.CLOSED, 'watcher to be cut off');
  const record = await until(async () => (await admin.ok('GET', '/api/records')).find((r: any) => r.id === id && r.ended_at), 'saved record');
  assert.deepEqual([record.kind, record.recording_state], ['desktop', 'complete']);
  const replay = await admin.call('GET', `/api/records/${id}/desktop`);
  assert.equal(replay.status, 200);
  const opcodes = new Set<string>();
  assert.equal(new Framer().push(replay.body, (e) => opcodes.add(e[0])), replay.body);
  for (const opcode of ['size', 'sync', 'mouse']) assert.ok(opcodes.has(opcode), opcode);
  assert.ok(!replay.body.includes('Desk-start-1'));
  assert.equal((await admin.call('GET', `/api/records/${id}/replay`)).status, 409);
  assert.equal((await admin.ok('GET', '/api/audit?group=session')).filter((e: any) => e.action === 'session.replayed').length, 1);
});

test('a desktop sees uploads as a drive, and what is copied there can be downloaded', { skip }, async () => {
  const copy = `${MARK}-file`;
  rmSync(copy, { force: true });
  const off = await open(account);
  stayAlive(off);
  await until(() => off.ready || off.ended, 'desktop');
  assert.equal(off.ready!.files, null);
  await admin.ok('POST', `/api/records/${off.ready!.id}/end`);
  await until(() => off.ended, 'end');

  await server.ctx.db.pool.query('UPDATE policies SET allow_files = true');
  const socket = await open(account);
  stayAlive(socket);
  await until(() => socket.ready || socket.ended, 'desktop');
  const { id, files } = socket.ready!;
  assert.equal(files, 'drive');
  assert.equal((await user.upload(id, '/', 'hello.txt', 'from the browser')).status, 200);
  assert.equal((await user.upload(id, '/', 'a:b', 'x')).status, 400);
  assert.equal((await user.call('GET', `/api/sessions/${id}/files?path=../..`)).body.path, '/');
  assert.equal((await user.download(id, '/../../etc/passwd')).status, 404);
  await until(() => socket.output.includes('4.sync') && socket.output.length > 5000, 'picture', 20000);
  await new Promise((r) => setTimeout(r, 2500));
  socket.type(instruction('mouse', 200, 200, 0));
  await typeLine(socket, `cp ~/thinclient_drives/*/hello.txt ${copy}; chmod 644 ${copy}`);
  await until(() => existsSync(copy) && readFileSync(copy, 'utf8') === 'from the browser', 'the upload on the desktop');
  await typeLine(socket, `cd ~/thinclient_drives/*/ && cp ${copy} back.txt`);
  await until(async () => (await user.files(id)).entries.find((e: any) => e.name === 'back.txt')?.size === 16, 'the copy in the drive');
  assert.equal((await user.download(id, '/back.txt')).body, 'from the browser');

  const { dir } = server.config.exchange!;
  assert.equal(readdirSync(dir).length, 1);
  await admin.ok('POST', `/api/records/${id}/end`);
  await until(() => socket.ended, 'end');
  await until(() => readdirSync(dir).length === 0, 'the folder to be removed');
  await server.ctx.db.pool.query('UPDATE policies SET allow_files = false');
});

test('Windows Guard reports what opens, and rules close it, suspend or end the session', { skip }, async () => {
  const rule = (name: string, action: string, more: object) => admin.ok('POST', '/api/command-rules', { name, action, kind: 'command', platform: 'windows', ...more });
  await rule('No Control Panel', 'block', { patterns: ['control'], note: 'Ask first.' });
  await rule('No registry', 'suspend', { patterns: ['regedit'] });
  await rule('No network', 'terminate', { kind: 'window', patterns: ['network connections'] });
  await rule('Linux only', 'terminate', { platform: 'linux', patterns: ['notepad'] });
  rmSync(SAY, { force: true });
  rmSync(HEARD, { force: true });
  const say = (message: object) => appendFileSync(SAY, `${JSON.stringify(message)}\n`);
  const heard = () => (existsSync(HEARD) ? readFileSync(HEARD, 'utf8') : '');

  const socket = await open(account);
  stayAlive(socket);
  await until(() => socket.ready || socket.ended, 'desktop');
  const { id } = socket.ready!;
  const record = async () => (await admin.ok('GET', '/api/records')).find((r: any) => r.id === id);
  assert.equal((await record()).live.guard, 'waiting');
  await until(() => socket.output.length > 5000, 'picture', 20000);
  await new Promise((r) => setTimeout(r, 2500));
  await typeLine(socket, 'clear; python3 /usr/local/lib/keyridian-fake-guard.py');
  await until(async () => (await record()).live.guard === 'active', 'guard', 10000);
  await until(async () => (await admin.ok('GET', '/api/assets'))[0].guard_seen_at, 'guard at the asset');

  const watcher = admin.socket(`/api/records/${id}/watch`);
  stayAlive(watcher);
  await until(() => watcher.output.includes('4.sync'), 'picture for the watcher');

  say({ t: 'open', id: 'p10', program: 'notepad', command: '"C:\\Windows\\notepad.exe" plan.txt', title: '', again: false });
  say({ t: 'open', id: 'p11', program: 'control', command: '"C:\\Windows\\System32\\control.exe"', title: '', again: false });
  say({ t: 'open', id: 's12', program: 'control', command: 'control', title: 'Configuratiescherm', again: false });
  await until(() => heard().includes('"p11"') && heard().includes('"s12"'), 'orders to close');
  assert.ok(!heard().includes('p10'));
  assert.deepEqual(socket.messages.filter((m) => m.t === 'rule').map((m) => [m.action, m.rule, m.note]), [['block', 'No Control Panel', 'Ask first.']]);
  assert.equal((await record()).live.locked, false);

  say({ t: 'open', id: 'p13', program: 'regedit', command: '', title: '', again: false });
  await until(async () => (await record()).live.lockedBy === 'No registry', 'suspension');
  assert.equal((await user.call('POST', `/api/records/${id}/lock`, { locked: false })).status, 403);
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });

  // What cannot be closed must not stay in use.
  say({ t: 'stuck', id: 'p11' });
  await until(async () => (await record()).live.lockedBy === 'No Control Panel', 'suspension');
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });

  say({ t: 'open', id: 'w14', program: 'explorer', command: '', title: 'Network Connections', again: false });
  assert.match(await until(() => socket.ended, 'end'), /Ended by the command rule "No network"/);
  await until(async () => (await record()).ended_at, 'saved record');

  const log = await admin.ok('GET', `/api/records/${id}/commands`);
  assert.deepEqual(log.map((c: any) => [c.command, c.outcome, c.rule]), [
    ['"C:\\Windows\\notepad.exe" plan.txt', 'run', ''], ['"C:\\Windows\\System32\\control.exe"', 'block', 'No Control Panel'], ['regedit', 'suspend', 'No registry'],
    ['(could not be closed)', 'suspend', 'No Control Panel'], ['Network Connections (explorer)', 'terminate', 'No network'],
  ]);
  const violations = await admin.ok('GET', '/api/violations');
  assert.deepEqual(violations.map((v: any) => [v.outcome, v.kind]), [['terminate', 'desktop'], ['suspend', 'desktop'], ['suspend', 'desktop'], ['block', 'desktop']]);
  // Browsers and the recording never see the guard's channel.
  const replay = (await admin.call('GET', `/api/records/${id}/desktop`)).body;
  for (const text of [socket.output, watcher.output, replay]) assert.ok(!text.includes('KRGUARD'));
  await admin.ok('POST', `/api/assets/${assetId}/forget-guard`);
  assert.equal((await admin.ok('GET', '/api/assets'))[0].guard_seen_at, null);
});

test('a changed certificate stops the session before the password is sent', { skip }, async () => {
  const { db } = server.ctx;
  const { host_key: real } = await db.one('SELECT host_key FROM assets WHERE id = $1', [assetId]);
  await db.pool.query('UPDATE assets SET host_key = $2 WHERE id = $1', [assetId, Buffer.from('another certificate').toString('base64')]);
  const socket = await open(account);
  assert.match(await until(() => socket.ended, 'refusal'), /certificate of this server changed/);
  await db.pool.query('UPDATE assets SET host_key = $2 WHERE id = $1', [assetId, real]);
});
