import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ruleMatches, titleMatches } from '../src/commands.ts';
import type { CommandRule } from '../src/commands.ts';
import { Framer, instruction, Timeline } from '../src/desktop.ts';
import { GuardWatch, readGuard, readingsOf } from '../src/guard.ts';
import type { Opened } from '../src/guard.ts';

const opened = (o: Partial<Opened>): Opened => ({ id: 'p1', program: '', command: '', title: '', again: false, ...o });
const stops = (pattern: string, o: Partial<Opened>) => readingsOf(opened(o)).some((line) => ruleMatches({ kind: 'command', patterns: [pattern] }, line, 'windows'));

test('programs are recognised by name and by what comes after it', () => {
  assert.ok(stops('control', { program: 'control', command: '"C:\\Windows\\System32\\control.exe" /name Microsoft.System' }));
  assert.ok(stops('*.cpl', { program: 'ncpa', command: 'ncpa.cpl' }));
  assert.ok(stops('SystemSettings', { id: 'w1', program: 'SystemSettings', title: 'Settings' }));
  assert.ok(stops('mmc *services.msc', { program: 'mmc', command: '"C:\\Windows\\system32\\mmc.exe" "C:\\Windows\\system32\\services.msc" ' }));
  assert.ok(!stops('mmc *services.msc', { program: 'mmc', command: 'C:\\Windows\\system32\\mmc.exe eventvwr.msc' }));
  // A path with spaces and no quotes.
  assert.ok(stops('tool /wipe', { program: 'tool', command: 'C:\\Program Files (x86)\\My Tool\\Tool.exe /wipe' }));
  assert.ok(!stops('control', { program: 'notepad', command: 'notepad.exe control' }));
});

test('window titles match anywhere, whatever the capitals', () => {
  assert.ok(titleMatches({ kind: 'window', patterns: ['network conn'] }, 'Network Connections'));
  assert.ok(!titleMatches({ kind: 'window', patterns: ['network'] }, 'Notes'));
  assert.ok(!titleMatches({ kind: 'command', patterns: ['network'] }, 'network'));
});

test('odd reports are dropped', () => {
  for (const line of ['', '[]', 'null', '7', '{"t":"open","id":"p1\\"}"}', '{"t":"open","id":5}', '{"t":"other","id":"p1"}']) assert.equal(readGuard(line), null, line);
  assert.deepEqual(readGuard('{"t":"open","id":"p1","program":"a\\u0000b","command":7}'), { t: 'open', ...opened({ program: 'a b' }) });
});

test('a guard that should be there and is not is missed', () => {
  const now = Date.now();
  assert.equal(new GuardWatch(false).lost(now + 200_000), false);
  assert.equal(new GuardWatch(true).lost(now + 60_000), false);
  assert.equal(new GuardWatch(true).lost(now + 200_000), true);
  const seen = new GuardWatch(false);
  seen.heard();
  assert.equal(seen.lost(now + 10_000), false);
  assert.equal(seen.lost(now + 40_000), true);
});

test('one click is one violation, and the log skips what Windows does by itself', () => {
  const watch = new GuardWatch(false);
  const rule = { id: 'a' } as CommandRule;
  assert.deepEqual([0, 1000, 4000, 6000, 8000].map((ms) => watch.isNews(rule, 1e6 + ms)), [true, false, false, true, false]);
  assert.equal(watch.entry(opened({ program: 'conhost' })), null);
  assert.equal(watch.entry(opened({ program: 'notepad', command: 'notepad.exe a.txt' })), 'notepad.exe a.txt');
  assert.equal(watch.entry(opened({ id: 'w2', program: 'notepad', title: 'a.txt' })), null);
  assert.equal(watch.entry(opened({ id: 'w3', program: 'SystemSettings', title: 'Settings' })), 'Settings (SystemSettings)');
  const flood = Array.from({ length: 200 }, (_, i) => watch.entry(opened({ program: `x${i}` }))).filter(Boolean);
  assert.equal(flood.length, 99);
  assert.match(flood.at(-1)!, /more programs/);
});

test('instructions that are held back leave the rest whole', () => {
  const stream = instruction('sync', 1) + instruction('pipe', 0, 'x', 'KRGUARD') + instruction('img', 'abc') + instruction('blob', 0, 'zz') + instruction('sync', 2);
  for (let size = 1; size < 60; size++) {
    const framer = new Framer();
    let out = '';
    for (let i = 0; i < stream.length; i += size) out += framer.push(stream.slice(i, i + size), (e) => !['pipe', 'blob'].includes(e[0]));
    assert.equal(out, instruction('sync', 1) + instruction('img', 'abc') + instruction('sync', 2));
  }
});

test('a replay runs on the clock of the recording', () => {
  const timeline = new Timeline();
  const picture = instruction('img', 'abc');
  assert.equal(timeline.at(1200.4, picture + instruction('sync', 99)), picture + instruction('sync', 1200));
  assert.equal(timeline.at(1300, picture), picture);
  assert.equal(timeline.at(9000, instruction('mouse', 1, 2)), instruction('mouse', 1, 2) + instruction('sync', 9000));
});
