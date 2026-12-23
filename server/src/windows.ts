import type { Client } from 'ssh2';
import { exec } from './ssh.ts';

// Passwords of local Windows accounts, over the OpenSSH server that comes with Windows.

/** Windows itself allows no more for a local account. */
export const MAX_WINDOWS_PASSWORD = 127;

/** The name of a local account, without the ".\" that people may write in front. Null for a domain account. */
export function localName(username: string): string | null {
  const name = username.replace(/^\.\\/, '');
  return name && !/["/\\[\]:;|=,+*?<>@\0-\x1f]/.test(name) ? name : null;
}

export type WindowsJob =
  /** Someone changes their own password. Works for every account. */
  | { do: 'change'; user: string; old: string; new: string }
  /** An administrator sets it. */
  | { do: 'reset'; user: string; new: string }
  /** An administrator tries it, for accounts that may not sign in over SSH. */
  | { do: 'check'; user: string; old: string };

// Secrets come in over standard input: a command line would show them in the process list and the event log.
// A domain controller has no local accounts, so there the same call would change a domain account.
const SCRIPT = `
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
function Say($code, $text) { 'KEYRIDIAN:' + $code + ':' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$text)) }
function Text($s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }
try {
  $j = [Console]::In.ReadLine() | ConvertFrom-Json
  $user = Text $j.user; $old = Text $j.old; $new = Text $j.new
  if ((Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions').ProductType -eq 'LanmanNT') { throw 'This is a domain controller, and it has no local accounts.' }
  if ($j.do -eq 'check') {
    $api = Add-Type -PassThru -Name Logon -Namespace Keyridian -MemberDefinition '[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token); [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);'
    $token = [IntPtr]::Zero
    if ($api::LogonUser($user, $env:COMPUTERNAME, $old, 3, 0, [ref]$token)) { [void]$api::CloseHandle($token); Say 0 ''; exit }
    $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Say $code (New-Object ComponentModel.Win32Exception $code).Message; exit
  }
  $account = [ADSI]"WinNT://$env:COMPUTERNAME/$user,user"
  if ($j.do -eq 'reset') { $account.Invoke('SetPassword', $new) } else { $account.Invoke('ChangePassword', $old, $new) }
  Say 0 ''
} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; Say -1 $e.Message }
`;
const COMMAND = `powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ${Buffer.from(SCRIPT, 'utf16le').toString('base64')}`;

/** Windows error numbers. 0 is success, -1 an error without a number. */
export interface WindowsAnswer {
  code: number;
  message: string;
}

/** The right password for an account that may not sign in this way, such as one that is barred from the network. */
const RIGHT_BUT_BARRED = 1385;
export const WRONG_PASSWORD = 1326;
export const accepted = ({ code }: WindowsAnswer) => code === 0 || code === RIGHT_BUT_BARRED;

export async function runWindows(client: Client, job: WindowsJob): Promise<WindowsAnswer> {
  const box = (text: string) => Buffer.from(text).toString('base64');
  const input = JSON.stringify({ do: job.do, user: box(job.user), old: 'old' in job ? box(job.old) : '', new: 'new' in job ? box(job.new) : '' });
  const { code, output } = await exec(client, COMMAND, { input: `${input}\n`, timeoutMs: 60_000 });
  const answer = /KEYRIDIAN:(-?\d+):([\w+/=]*)/.exec(output);
  if (!answer) throw new Error(`PowerShell did not answer on the server (exit code ${code}).`);
  return { code: Number(answer[1]), message: Buffer.from(answer[2], 'base64').toString().trim().replace(/\s+/g, ' ') };
}
