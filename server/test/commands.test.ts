import assert from 'node:assert/strict';
import { test } from 'node:test';
import { glob, ruleMatches } from '../src/commands.ts';
import type { AssetType } from '../src/commands.ts';

const hits = (pattern: string, line: string, type: AssetType = 'linux') => ruleMatches({ kind: 'command', patterns: [pattern] }, line, type);

test('a command rule sees through the usual ways to run a command', () => {
  for (const line of [
    'reboot', ' reboot now', '/sbin/reboot', 'sudo reboot', 'sudo -n reboot', 'sudo -u root /sbin/reboot', 'sudo --user=root reboot', 'cd /tmp && reboot', 'true;reboot', 'false || reboot',
    'echo y | sudo reboot', 'FOO=1 reboot', 'env FOO=1 reboot', 'nohup reboot &', '(reboot)', '$(reboot)', 'echo "$(reboot)"', 'echo `reboot`', 'bash -c reboot', 'bash -lc "sleep 1; reboot"',
    "su - root -c 'reboot'", "re'boo't", 're\\boot', '"reboot"', 'reboot>/dev/null', 'timeout 5 reboot', 'eval "reboot"', 'if true; then reboot; fi', 'find / -name x -exec reboot \\;', 'exec reboot',
  ]) assert.ok(hits('reboot', line), line);
});

test('a command rule leaves the word alone where it is not a command', () => {
  for (const line of ['echo reboot', 'grep reboot /var/log/syslog', 'cat reboot.txt', 'man reboot', 'rebootx', "echo 'a; reboot'", 'last | grep reboot', 'sudo grep reboot x', 'ls /etc/reboot']) assert.ok(!hits('reboot', line), line);
});

test('a rule can name arguments', () => {
  assert.ok(hits('systemctl reboot', 'sudo systemctl --no-block reboot'));
  assert.ok(!hits('systemctl reboot', 'systemctl status nginx'));
  assert.ok(hits('rm -rf *', 'rm -rf /var'));
  assert.ok(hits('mkfs*', 'mkfs.ext4 /dev/sda1'));
});

test('Windows and network devices ignore case, and network devices accept short forms', () => {
  assert.ok(hits('Restart-Computer', 'restart-computer -Force', 'windows'));
  assert.ok(hits('shutdown', 'C:\\Windows\\System32\\shutdown.exe /r', 'windows'));
  assert.ok(hits('shutdown', 'cmd /c "shutdown /r"', 'windows'));
  assert.ok(hits('request restart system', 'req restart sys', 'network'));
  assert.ok(hits('reload', 'rel', 'network'));
  assert.ok(!hits('reload', 're', 'network'));
  assert.ok(!hits('reload', 'rel'));
});

test('a contains rule looks at the whole line', () => {
  assert.ok(ruleMatches({ kind: 'contains', patterns: ['nothing', '/etc/shadow'] }, 'cat /etc/SHADOW', 'linux'));
});

test('patterns with many stars stay fast', () => {
  const started = performance.now();
  assert.equal(glob('*a'.repeat(50) + 'b', 'a'.repeat(4000)), false);
  assert.ok(performance.now() - started < 200);
});
