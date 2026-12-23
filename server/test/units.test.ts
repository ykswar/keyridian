import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { appendFileSync, mkdtempSync, readFileSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../src/config.ts';
import { generatePassword, Vault } from '../src/crypto.ts';
import { RecordingStore } from '../src/recorder.ts';
import { scramVerifier } from '../src/rotation.ts';
import { csvCell } from '../src/routes/insight.ts';
import { rotationState } from '../src/routes/reports.ts';
import type { AccountState } from '../src/routes/reports.ts';
import { checkTotp, currentStep, totpAt } from '../src/totp.ts';

test('a vault value opens only with its own context and key', () => {
  const vault = new Vault(randomBytes(32));
  const box = vault.encrypt('s3cret', 'credential:a');
  assert.equal(vault.decrypt(box, 'credential:a').toString(), 's3cret');
  assert.throws(() => vault.decrypt(box, 'credential:b'));
  assert.throws(() => new Vault(randomBytes(32)).decrypt(box, 'credential:a'));
  const changed = Buffer.from(box);
  changed[changed.length - 20] ^= 1;
  assert.throws(() => vault.decrypt(changed, 'credential:a'));
  assert.ok(!box.includes('s3cret'));
});

test('TOTP matches the RFC 6238 vectors and refuses a used step', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"
  assert.equal(totpAt(secret, currentStep(59_000)), '287082');
  assert.equal(totpAt(secret, currentStep(1111111109_000)), '081804');
  const step = checkTotp(secret, '287082', 0, 59_000);
  assert.equal(step, 1);
  assert.equal(checkTotp(secret, '287082', step!, 59_000), null);
});

test('generated passwords have every class and are safe for chpasswd', () => {
  for (let i = 0; i < 500; i++) {
    const password = generatePassword(16);
    assert.match(password, /^(?!-)(?=.*[A-Z])(?=.*[a-z])(?=.*\d)[A-Za-z0-9_.+=@%^,-]{16}$/);
  }
});

test('SCRAM verifier matches the RFC 7677 example keys', () => {
  // RFC 7677 uses password "pencil", this salt and 4096 iterations.
  const verifier = scramVerifier('pencil', Buffer.from('W22ZaJ0SNY7soEsUEjb6gQ==', 'base64'));
  assert.equal(verifier, 'SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=');
});

test('a recording shows when it was cut off or changed', async () => {
  const store = new RecordingStore(mkdtempSync(join(tmpdir(), 'krec-')));
  const write = async (id: string) => {
    const recorder = await store.start(id, (error) => assert.fail(error));
    recorder.add('o', 'x'.repeat(70_000));
    recorder.add('o', 'secret output');
    await recorder.stop();
    return recorder.key;
  };
  const key = await write('one');
  const path = store.path('one');
  const whole = readFileSync(path);
  assert.ok(!whole.includes('secret output'));
  const full = await store.read('one', key);
  assert.equal(full.complete, true);
  assert.equal(full.events.length, 2);

  truncateSync(path, 4 + whole.readUInt32BE(0)); // Cut exactly after the first frame.
  assert.deepEqual([(await store.read('one', key)).complete, (await store.read('one', key)).events.length], [false, 1]);

  const bad = Buffer.from(whole);
  bad[100] ^= 1;
  writeFileSync(path, bad);
  assert.deepEqual(await store.read('one', key), { events: [], complete: false });

  writeFileSync(path, whole);
  appendFileSync(path, 'junk');
  assert.equal((await store.read('one', key)).complete, false);
});

test('CSV cells cannot run as formulas', () => {
  assert.equal(csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
  assert.equal(csvCell(null), '""');
});

test('configuration refuses unsafe values', () => {
  const good = { DATABASE_URL: 'postgres://x', KEYRIDIAN_MASTER_KEY: randomBytes(32).toString('base64'), KEYRIDIAN_PUBLIC_URL: 'https://pam.example', KEYRIDIAN_SETUP_TOKEN: 'x'.repeat(16) };
  assert.equal(loadConfig(good).secureCookies, true);
  assert.throws(() => loadConfig({ ...good, KEYRIDIAN_PUBLIC_URL: 'http://pam.example' }), /https/);
  assert.throws(() => loadConfig({ ...good, KEYRIDIAN_MASTER_KEY: 'c2hvcnQ=' }), /32 random bytes/);
  assert.throws(() => loadConfig({ ...good, KEYRIDIAN_SETUP_TOKEN: 'short' }), /16 characters/);
});

test('a report says why a password was not rotated', () => {
  const now = new Date('2026-06-30T00:00:00Z');
  const day = (n: number) => new Date(now.getTime() - n * 86_400_000);
  const base: AccountState = {
    kind: 'password', type: 'linux', protocol: 'ssh', username: 'app', rotation_port: null, rotatable: true, rotation_days: 30, rotate_after_use: false,
    next_rotation_at: day(-5), created_at: day(100), tried_at: null, tried_ok: null, tried_error: null, rotated_at: day(25),
  };
  const state = (change: Partial<AccountState>, to = now) => {
    const s = rotationState({ ...base, ...change }, to, now);
    return [s.status, s.withinPolicy, s.reason];
  };
  assert.deepEqual(state({ tried_at: day(2), tried_ok: true, rotated_at: day(2) }), ['rotated', 'yes', '']);
  assert.deepEqual(state({ tried_at: day(1), tried_ok: false, tried_error: 'No route' }), ['failed', 'yes', 'The last try failed: No route']);
  assert.deepEqual(state({}), ['waiting', 'yes', 'It is not due yet']);
  assert.deepEqual(state({ rotated_at: null, next_rotation_at: day(3) }).slice(0, 2), ['overdue', 'no']);
  assert.deepEqual(state({ rotation_days: null }), ['manual', 'no schedule', 'The policy has no rotation schedule']);
  assert.deepEqual(state({ rotatable: false, type: 'windows', protocol: 'rdp' }), ['manual', 'yes', 'Rotation is turned off for this asset']);
  assert.match(state({ rotatable: false, type: 'windows', protocol: 'rdp', rotation_port: 22 })[2], /Domain accounts/);
  assert.deepEqual(state({ rotated_at: null }, day(60)), ['overdue', 'no', 'Never rotated. No rotation was tried in this period']);
});
