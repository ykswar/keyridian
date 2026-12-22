// Pure parts always run. The rest needs guacd and the RDP server of rdp-target.sh, and runs when TEST_GUACD is set.
import assert from 'node:assert/strict';
import { existsSync, rmSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { filterInput, Framer, instruction } from '../src/desktop.ts';
import { addPerson, startServer, until } from './helpers.ts';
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
/** Answers as the browser does, because guacd drops people who stay silent. */
const stayAlive = (socket: Socket) => {
  const framer = new Framer();
  let at = 0;
  const timer = setInterval(() => {
    framer.push(socket.output.slice(at), (e) => e[0] === 'sync' && socket.type(instruction('sync', e[1])));
    at = socket.output.length;
  }, 50);
  socket.ws.on('close', () => clearInterval(timer));
};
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
  const record = await until(async () => (await user.ok('GET', '/api/records')).find((r: any) => r.id === id && r.ended_at), 'saved record');
  assert.deepEqual([record.kind, record.recording_state], ['desktop', 'complete']);
  const replay = await user.call('GET', `/api/records/${id}/desktop`);
  assert.equal(replay.status, 200);
  const opcodes = new Set<string>();
  assert.equal(new Framer().push(replay.body, (e) => opcodes.add(e[0])), replay.body);
  for (const opcode of ['size', 'sync', 'mouse']) assert.ok(opcodes.has(opcode), opcode);
  assert.ok(!replay.body.includes('Desk-start-1'));
  assert.equal((await user.call('GET', `/api/records/${id}/replay`)).status, 409);
  assert.equal((await admin.ok('GET', '/api/audit?group=session')).filter((e: any) => e.action === 'session.replayed').length, 1);
});

test('a changed certificate stops the session before the password is sent', { skip }, async () => {
  const { db } = server.ctx;
  const { host_key: real } = await db.one('SELECT host_key FROM assets WHERE id = $1', [assetId]);
  await db.pool.query('UPDATE assets SET host_key = $2 WHERE id = $1', [assetId, Buffer.from('another certificate').toString('base64')]);
  const socket = await open(account);
  assert.match(await until(() => socket.ended, 'refusal'), /certificate of this server changed/);
  await db.pool.query('UPDATE assets SET host_key = $2 WHERE id = $1', [assetId, real]);
});
