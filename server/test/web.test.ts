// Pure parts always run. The rest needs guacd and the browser service (started as in ci.yml), and runs when TEST_GUACD and TEST_BROWSER are set.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { allows, innerAddresses } from '../../browser/src/proxy.ts';
import { instruction } from '../src/desktop.ts';
import { describePage, PageLog, pageMatches, readingsOfPage } from '../src/web.ts';
import { addPerson, startServer, stayAlive, until } from './helpers.ts';
import type { Client, Socket } from './helpers.ts';

test('a browser reaches the hosts of its asset only', () => {
  assert.ok(allows('app.example.com:8443', 'app.example.com', 8443));
  assert.ok(!allows('app.example.com:8443', 'app.example.com', 443));
  assert.ok(allows('cdn.example.com', 'cdn.example.com', 443));
  assert.ok(!allows('cdn.example.com', 'cdn.example.com', 22));
  assert.ok(!allows('cdn.example.com', 'evil-cdn.example.com', 443));
  assert.ok(allows('*.example.com', 'a.b.example.com', 443));
  for (const host of ['example.com', '.example.com', 'badexample.com']) assert.ok(!allows('*.example.com', host, 443), host);
  const inner = innerAddresses('127.0.0.1');
  for (const address of ['127.0.0.1', '127.8.8.8', '169.254.169.254', '0.0.0.0']) assert.ok(inner.check(address, 'ipv4'), address);
  for (const address of ['::1', '::ffff:127.0.0.1', 'fe80::1']) assert.ok(inner.check(address, 'ipv6'), address);
  assert.ok(!inner.check('10.0.0.8', 'ipv4'));
});

test('page rules see through other ways to write an address, and the log leaves out secrets', () => {
  const breaks = (pattern: string, method: string, url: string) => readingsOfPage(method, url).some((r) => pageMatches(pattern, r));
  for (const url of ['https://a.id/admin/users', 'https://a.id/%61dmin/users', 'https://a.id//Admin//users', 'https://a.id/#/admin/users']) assert.ok(breaks('/admin/*', 'GET', url), url);
  assert.ok(!breaks('/admin/*', 'GET', 'https://a.id/administrators'));
  assert.ok(breaks('DELETE /users', 'DELETE', 'https://a.id/api/users/3'));
  assert.ok(!breaks('DELETE /users', 'GET', 'https://a.id/api/users/3'));
  assert.ok(breaks('/export*format=csv', 'GET', 'https://a.id/export?format=csv'));
  assert.equal(describePage('GET', 'https://a.id/reset?token=s3cret#access_token=s3cret'), 'GET https://a.id/reset?…');
  assert.equal(describePage('GET', 'https://a.id/#/orders?x=s3cret'), 'GET https://a.id/#/orders');
  const log = new PageLog();
  assert.deepEqual([log.entry('a', false, 0), log.entry('a', false, 5000), log.entry('a', true, 6000), log.entry('b', false, 6000)], ['a', null, 'a', 'b']);
});

const skip = (!process.env.TEST_GUACD || !process.env.TEST_BROWSER) && 'TEST_GUACD or TEST_BROWSER is not set';
// Not 127.0.0.1: pages may not reach the machine that the browser runs on by that name.
const host = Object.values(networkInterfaces()).flat().find((a) => a?.family === 'IPv4' && !a.internal)?.address ?? '';
const PORT = 8453;
const SECRET = 'Web-demo-1';
let shop: ChildProcess;
let server: Awaited<ReturnType<typeof startServer>>;
let admin: Client;
let user: Client;
let assetId: string;
let archetypeId: string;
let policyId: string;
const asset = () => ({ name: 'shop', archetypeId, webUrl: `https://${host}:${PORT}/` });

const add = async (username: string, secret: string) => (await admin.ok('POST', '/api/credentials', { assetId, username, kind: 'password', secret, policyId })).id;
async function open(credentialId: string): Promise<Socket> {
  const { id } = await user.ok('POST', '/api/requests', { credentialId, mode: 'session', reason: 'Test work', minutes: 30 });
  await admin.ok('POST', `/api/requests/${id}/decision`, { decision: 'approve' });
  const socket = user.socket(`/api/terminal?request=${id}&width=1024&height=768`);
  stayAlive(socket);
  return socket;
}
const press = async (socket: Socket, ...keys: number[]) => {
  socket.type(keys.map((k) => instruction('key', k, 1)).join('') + keys.toReversed().map((k) => instruction('key', k, 0)).join(''));
  await new Promise((r) => setTimeout(r, 25));
};
const [CTRL, TAB, ENTER] = [0xffe3, 0xff09, 0xff0d];
const go = async (socket: Socket, path: string) => {
  await press(socket, CTRL, 108);
  for (const c of path.startsWith('http') ? path : `https://${host}:${PORT}${path}`) await press(socket, c.charCodeAt(0));
  await press(socket, ENTER);
};
const login = (socket: Socket) => until(() => socket.messages.find((m) => m.t === 'login')?.state ?? socket.ended, 'sign-in', 30_000);

before(async () => {
  if (skip) return;
  const dir = mkdtempSync(join(tmpdir(), 'keyridian-shop-'));
  const [key, cert] = [join(dir, 'key.pem'), join(dir, 'cert.pem')];
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-keyout', key, '-out', cert, '-subj', '/CN=shop'], { stdio: 'ignore' });
  shop = spawn(process.execPath, [new URL('../../deploy/demo-web/server.mjs', import.meta.url).pathname], { env: { ...process.env, HOST: host, PORT: String(PORT), DEMO_KEY: key, DEMO_CERT: cert, DEMO_PASSWORD: SECRET }, stdio: 'inherit' });
  server = await startServer();
  admin = await server.client().setup();
  ({ client: user } = await addPerson(server, admin, 'dimas', 'User'));
  policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  archetypeId = (await admin.ok('GET', '/api/archetypes')).find((t: any) => t.name === 'Web application').id;
  await new Promise((r) => setTimeout(r, 500));
  ({ id: assetId } = await admin.ok('POST', '/api/assets', asset()));
});
after(async () => {
  shop?.kill();
  await server?.app.close();
});

test('a web application only opens after its certificate was confirmed', { skip }, async () => {
  const early = await open(await add('early', SECRET));
  assert.match(await until(() => early.ended, 'refusal'), /Confirm the certificate/);
  const [seen] = await admin.ok('GET', '/api/assets');
  assert.deepEqual([seen.hostKeyState, seen.address, seen.port, seen.web_trusted], ['confirm', host, PORT, false]);
  await admin.ok('POST', `/api/assets/${assetId}/confirm-host-key`, { fingerprint: seen.seenHostKey });
  for (const webUrl of ['shop.example.com', 'ftp://shop/', 'https://a:b@shop/', '']) assert.equal((await admin.call('PUT', `/api/assets/${assetId}`, { ...asset(), webUrl })).status, 400, webUrl);
  assert.equal((await admin.call('PUT', `/api/assets/${assetId}`, { ...asset(), webHosts: ['https://x'] })).status, 400);
});

test('Keyridian signs in to a web application, logs its pages and applies rules', { skip }, async () => {
  const rule = (name: string, action: string, patterns: string[]) => admin.ok('POST', '/api/command-rules', { name, action, kind: 'page', platform: 'web', patterns });
  await rule('No settings', 'block', ['/settings']);
  await rule('No removing', 'suspend', ['DELETE /api/people']);
  await rule('No orders', 'terminate', ['#/orders']);
  // Rules for commands have nothing to say here.
  await admin.ok('POST', '/api/command-rules', { name: 'Commands', action: 'terminate', kind: 'contains', platform: 'any', patterns: ['people'] });
  assert.equal((await admin.call('POST', '/api/command-rules', { name: 'Odd', action: 'block', kind: 'command', platform: 'web', patterns: ['reboot'] })).status, 400);

  const socket = await open(await add('webadmin', SECRET));
  assert.equal(await login(socket), 'ok');
  const { id } = socket.ready!;
  const log = async () => (await admin.ok('GET', `/api/records/${id}/commands`)).map((c: any) => [c.command.replace(`https://${host}:${PORT}`, ''), c.outcome, c.rule]);
  const record = async () => (await admin.ok('GET', '/api/records')).find((r: any) => r.id === id);
  await until(async () => (await log()).some(([c]: string[]) => c === 'GET /people'), 'page after the sign-in');
  await until(() => socket.output.length > 5000, 'picture');

  await go(socket, '/settings?tab=s3cret');
  await until(() => socket.messages.some((m) => m.t === 'rule' && m.action === 'block'), 'block');
  await go(socket, '/people');
  await new Promise((r) => setTimeout(r, 1200));
  // Past the three links of the menu.
  for (let i = 0; i < 4; i++) await press(socket, TAB);
  await press(socket, 32);
  await until(async () => (await record()).live.lockedBy === 'No removing', 'suspension');
  await go(socket, '/#/orders');
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(socket.ended, undefined);
  await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });
  await go(socket, 'http://127.0.0.1:4823/');
  await until(async () => (await admin.ok('GET', '/api/assets'))[0].web_refused.includes('127.0.0.1:4823'), 'refused host');
  await go(socket, '/people#/orders');
  assert.match(await until(() => socket.ended, 'end'), /Ended by the command rule "No orders"/);
  await until(async () => (await record()).ended_at, 'saved record');

  const lines = await log();
  assert.deepEqual(lines.slice(0, 4), [['GET /', 'run', ''], ['GET /login', 'run', ''], ['POST /login', 'run', ''], ['GET /people', 'run', '']]);
  assert.deepEqual(lines.filter(([, outcome]: string[]) => outcome !== 'run'), [
    ['GET /settings?…', 'block', 'No settings'], ['DELETE /api/people/Rani', 'suspend', 'No removing'], ['GET /people#/orders', 'terminate', 'No orders'],
  ]);
  const replay = (await admin.call('GET', `/api/records/${id}/desktop`)).body;
  for (const text of [replay, socket.output, JSON.stringify(socket.messages), JSON.stringify(await admin.ok('GET', '/api/audit'))]) assert.ok(!text.includes(SECRET));
  assert.equal((await admin.ok('GET', '/api/reports/violations')).length, 3);
  const [used] = await admin.ok('GET', '/api/reports/access');
  assert.deepEqual([used.platform, used.account, used.violations], ['Web application', 'webadmin', 3]);
  const rotation = (await admin.ok('GET', '/api/reports/compliance')).find((r: any) => r.account === 'webadmin');
  assert.deepEqual([rotation.status, rotation.reason], ['manual', 'Passwords of web applications are not rotated automatically']);
});

test('a wrong password in the vault is said, and logged', { skip }, async () => {
  const socket = await open(await add('stale', 'Old-password-1'));
  assert.equal(await login(socket), 'failed');
  await until(async () => (await admin.ok('GET', '/api/audit?group=session')).some((e: any) => e.action === 'session.login_failed'), 'audit entry');
  await admin.ok('POST', `/api/records/${socket.ready!.id}/end`);
});

test('a changed certificate stops the session before the password is sent', { skip }, async () => {
  const { db } = server.ctx;
  await db.pool.query('UPDATE assets SET host_key = $2 WHERE id = $1', [assetId, Buffer.from('another certificate').toString('base64')]);
  const socket = await open(await add('later', SECRET));
  assert.match(await until(() => socket.ended, 'refusal'), /certificate of this server changed/);
});
