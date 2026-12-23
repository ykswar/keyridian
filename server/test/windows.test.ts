// A real Windows Server with Windows Guard, prepared by windows-target.ps1. Runs when TEST_WINDOWS_PASSWORD is set.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { after, test } from 'node:test';
import { instruction } from '../src/desktop.ts';
import { addPerson, startServer, stayAlive, until } from './helpers.ts';
import type { Client, Socket } from './helpers.ts';

const password = process.env.TEST_WINDOWS_PASSWORD;
const skip = !password && 'TEST_WINDOWS_PASSWORD is not set';
const WINDOWS_KEY = 0xffeb;
const ENTER = 0xff0d;
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

let server: Awaited<ReturnType<typeof startServer>>;
let admin: Client;
let user: Client;
let account: string;

after(async () => {
  await server?.app.close();
});

const press = async (socket: Socket, key: number, ...held: number[]) => {
  for (const h of held) socket.type(instruction('key', h, 1));
  socket.type(instruction('key', key, 1) + instruction('key', key, 0));
  for (const h of held) socket.type(instruction('key', h, 0));
  await pause(40);
};
/** Opens something the way people do: Windows key and R, its name, Enter. */
const run = async (socket: Socket, what: string) => {
  await press(socket, 'r'.charCodeAt(0), WINDOWS_KEY);
  await pause(1500);
  for (const c of what) await press(socket, c.charCodeAt(0));
  await press(socket, ENTER);
};
const running = (image: string) => execFileSync('tasklist', ['/fi', `imagename eq ${image}`, '/fi', 'username eq krwin'], { encoding: 'utf8' }).toLowerCase().includes(image);

async function open(): Promise<{ socket: Socket; id: string }> {
  const { id: request } = await user.ok('POST', '/api/requests', { credentialId: account, mode: 'session', reason: 'Test work', minutes: 30 });
  await admin.ok('POST', `/api/requests/${request}/decision`, { decision: 'approve' });
  const socket = user.socket(`/api/terminal?request=${request}&width=1280&height=800`);
  stayAlive(socket);
  await until(() => socket.ready || socket.ended, 'desktop', 60_000);
  assert.ok(socket.ready, socket.ended);
  const { id } = socket.ready!;
  await until(async () => socket.ended || (await record(id)).live?.guard === 'active', 'Windows Guard', 120_000);
  assert.equal(socket.ended, undefined);
  await pause(5000);
  return { socket, id };
}
const record = async (id: string) => (await admin.ok('GET', '/api/records')).find((r: any) => r.id === id);
const log = (id: string): Promise<any[]> => admin.ok('GET', `/api/records/${id}/commands`);
const keep = async (id: string, name: string) => {
  await until(async () => (await record(id)).ended_at, 'saved record');
  console.log(name, (await log(id)).map((c) => `${c.offset_ms} ${c.outcome} ${c.rule} ${c.command}`));
  if (!process.env.TEST_RECORDING) return;
  mkdirSync(process.env.TEST_RECORDING, { recursive: true });
  writeFileSync(`${process.env.TEST_RECORDING}/${name}.guac`, (await admin.call('GET', `/api/records/${id}/desktop`)).body);
  writeFileSync(`${process.env.TEST_RECORDING}/${name}.json`, JSON.stringify(await log(id), null, 1));
};

test('rules hold on a real Windows desktop', { skip, timeout: 600_000 }, async (t) => {
  server = await startServer();
  admin = await server.client().setup();
  ({ client: user } = await addPerson(server, admin, 'dimas', 'User'));
  const policyId = (await admin.ok('GET', '/api/policies')).find((p: any) => p.name === 'Standard').id;
  const { id: assetId } = await admin.asset('Windows', { name: 'windows', address: '127.0.0.1', port: 3389 });
  const asset = await until(async () => (await admin.ok('GET', '/api/assets')).find((a: any) => a.seenHostKey), 'certificate', 30_000);
  await admin.ok('POST', `/api/assets/${assetId}/confirm-host-key`, { fingerprint: asset.seenHostKey });
  account = (await admin.ok('POST', '/api/credentials', { assetId, username: 'krwin', kind: 'password', secret: password, policyId })).id;
  await server.ctx.db.pool.query('UPDATE policies SET allow_files = true');
  const rule = (name: string, action: string, patterns: string[], kind = 'command') => admin.ok('POST', '/api/command-rules', { name, action, patterns, kind, platform: 'windows' });
  await rule('No Control Panel', 'block', ['control', '*.cpl']);
  await rule('No Settings', 'block', ['SystemSettings']);
  await rule('No Web folder', 'block', ['web'], 'window');
  await rule('No registry', 'suspend', ['regedit']);
  await rule('No shell', 'terminate', ['cmd']);

  const { socket, id } = await open();
  const stopped = (name: string) => until(async () => (await log(id)).find((c) => c.rule === name), name, 20_000);
  const count = async (name: string) => (await log(id)).filter((c) => c.rule === name).length;
  t.after(() => keep(id, 'rules').catch((error) => console.error(error)));

  await t.test('an allowed program runs and is logged', async () => {
    await run(socket, 'notepad');
    await until(async () => (await log(id)).some((c) => c.outcome === 'run' && /notepad/i.test(c.command)), 'notepad in the log', 20_000);
    await pause(2000);
    assert.ok(running('notepad.exe'));
  });
  await t.test('files go to Windows and back through the drive', async () => {
    const folder = 'C:\\Users\\Public\\krfiles';
    mkdirSync(folder, { recursive: true });
    execFileSync('icacls', [folder, '/grant', 'krwin:(OI)(CI)F']);
    assert.equal((await user.upload(id, '/', 'hello.txt', 'from the browser')).status, 200);
    const arrived = () => existsSync(`${folder}\\hello.txt`) && readFileSync(`${folder}\\hello.txt`, 'utf8') === 'from the browser';
    // Windows may know the drive by its full name or by its short one.
    let drive = '';
    for (const name of ['files', 'guacfs']) {
      drive = `\\\\tsclient\\${name}\\`;
      await run(socket, `xcopy /y ${drive}hello.txt ${folder}\\`);
      if (await until(arrived, 'the upload on Windows', 15_000).catch(() => false)) break;
    }
    assert.ok(arrived());
    console.log('drive', drive);
    await pause(2000);
    writeFileSync(`${folder}\\back.txt`, 'from Windows');
    await run(socket, `xcopy /y ${folder}\\back.txt ${drive}`);
    await until(async () => (await user.files(id)).entries.some((e: any) => e.name === 'back.txt' && e.size === 12), 'the copy in the drive', 30_000);
    assert.equal((await user.download(id, '/back.txt')).body, 'from Windows');
    await pause(2000);
  });
  await t.test('Control Panel is closed', async () => {
    await run(socket, 'control');
    await stopped('No Control Panel');
    await pause(5000);
    assert.ok(!running('control.exe'));
    assert.equal((await record(id)).live.locked, false);
  });
  await t.test('Control Panel opened from Explorer is closed too', async () => {
    const before = await count('No Control Panel');
    await run(socket, 'shell:ControlPanelFolder');
    await until(async () => (await count('No Control Panel')) > before, 'Control Panel in Explorer', 20_000);
    await pause(3000);
  });
  await t.test('a page of Control Panel is closed', async () => {
    const before = await count('No Control Panel');
    await run(socket, 'timedate.cpl');
    await until(async () => (await count('No Control Panel')) > before, 'timedate.cpl', 20_000);
    await pause(3000);
  });
  await t.test('the Settings app is closed', async () => {
    await run(socket, 'ms-settings:about');
    await stopped('No Settings');
    await pause(4000);
    assert.equal((await record(id)).live.locked, false);
  });
  await t.test('a window is closed because of its title', async () => {
    await run(socket, 'C:\\Windows\\Web');
    await stopped('No Web folder');
    await pause(4000);
  });
  await t.test('nothing that was closed is still open, and nothing was stuck', async () => {
    assert.ok(!(await log(id)).some((c) => c.command === '(could not be closed)'));
  });
  await t.test('a suspended session takes no input', async () => {
    await run(socket, 'regedit');
    await until(async () => (await record(id)).live.lockedBy === 'No registry', 'suspension', 20_000);
    await pause(3000);
    assert.ok(!running('regedit.exe'));
    await admin.ok('POST', `/api/records/${id}/lock`, { locked: false });
  });
  await t.test('a rule can end the session', async () => {
    await run(socket, 'cmd');
    assert.match(await until(() => socket.ended, 'end', 20_000), /Ended by the command rule "No shell"/);
    await until(async () => (await record(id)).ended_at, 'saved record');
  });

  // The desktop is still there on the server: a second session comes back to it.
  await t.test('the guard reports again after someone comes back, and the session ends without it', async (t2) => {
    const back = await open();
    t2.after(() => keep(back.id, 'back').catch((error) => console.error(error)));
    await run(back.socket, 'control');
    await until(async () => (await log(back.id)).some((c) => c.rule === 'No Control Panel'), 'Control Panel', 20_000);
    execFileSync('taskkill', ['/f', '/fi', 'username eq krwin', '/fi', 'imagename eq powershell.exe']);
    const sweeping = setInterval(() => void server.ctx.gateway.sweep(), 2000);
    try {
      assert.match(await until(() => back.socket.ended, 'end', 60_000), /Windows Guard does not answer/);
    } finally {
      clearInterval(sweeping);
    }
  });
});
