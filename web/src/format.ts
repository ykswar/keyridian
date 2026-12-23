const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
const day = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

export const clock = (value: string) => time.format(new Date(value));

export function when(value: string | null | undefined, empty = 'Never'): string {
  if (!value) return empty;
  const date = new Date(value);
  const today = new Date();
  const days = Math.round((new Date(date).setHours(0, 0, 0, 0) - new Date(today).setHours(0, 0, 0, 0)) / 86_400_000);
  const name = days === 0 ? 'Today' : days === -1 ? 'Yesterday' : days === 1 ? 'Tomorrow' : day.format(date);
  return `${name}, ${time.format(date)}`;
}

/** A day as date fields write it, such as 2026-12-23, in local time. */
export const isoDay = (date: Date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;

/** Midnight at the start of such a day, or some days later. */
export function startOf(isoDate: string, daysLater = 0): Date {
  const date = new Date(`${isoDate}T00:00`);
  date.setDate(date.getDate() + daysLater);
  return date;
}

export function minutes(n: number): string {
  const h = Math.floor(n / 60);
  const m = n % 60;
  return [h && `${h} h`, (m || !h) && `${m} min`].filter(Boolean).join(' ');
}

export function timeLeft(until: string): string {
  const left = Math.ceil((new Date(until).getTime() - Date.now()) / 60_000);
  return left <= 0 ? 'ending now' : `${minutes(left)} left`;
}

export function duration(ms: number | null): string {
  const s = Math.round((ms ?? 0) / 1000);
  const two = (n: number) => String(n).padStart(2, '0');
  return s >= 3600 ? `${Math.floor(s / 3600)}:${two(Math.floor(s / 60) % 60)}:${two(s % 60)}` : `${Math.floor(s / 60)}:${two(s % 60)}`;
}

export function bytes(n: number): string {
  const step = n < 1024 ? 0 : Math.min(3, Math.floor(Math.log2(n) / 10));
  return `${(n / 1024 ** step).toLocaleString(undefined, { maximumFractionDigits: step ? 1 : 0 })} ${['B', 'KB', 'MB', 'GB'][step]}`;
}

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

export const TYPE: Record<string, string> = { linux: 'Linux', windows: 'Windows', database: 'Database', network: 'Network', web: 'Web application' };
export const PROTOCOL: Record<string, string> = { ssh: 'SSH', rdp: 'RDP', postgres: 'PostgreSQL', web: 'Browser' };

export const OUTCOME: Record<string, string> = { run: 'Ran', block: 'Blocked', suspend: 'Suspended the session', terminate: 'Ended the session' };

const ACTIONS: Record<string, string> = {
  'system.setup': 'Set up Keyridian',
  'login.ok': 'Signed in',
  'login.failed': 'Failed sign-in',
  logout: 'Signed out',
  'request.created': 'Requested access',
  'request.auto_approved': 'Got access without approval, as the policy allows',
  'request.direct': 'Opened access directly, without a request',
  'request.approved': 'Approved access',
  'request.denied': 'Denied access',
  'request.cancelled': 'Cancelled a request',
  'request.revoked': 'Revoked access',
  'request.finished': 'Access ended',
  'request.expired': 'Access or request ran out',
  'session.started': 'Started a recorded session',
  'session.ended': 'Session ended',
  'session.failed': 'Session could not start',
  'session.login_failed': 'Automatic sign-in to a web application failed',
  'session.watched': 'Watched a live session',
  'session.replayed': 'Replayed a recording',
  'session.locked': 'Locked session input',
  'session.unlocked': 'Unlocked session input',
  'file.uploaded': 'Uploaded a file to a server',
  'file.downloaded': 'Downloaded a file from a server',
  'file.failed': 'File transfer broken off',
  'credential.added': 'Added an account to the vault',
  'credential.changed': 'Changed an account',
  'credential.removed': 'Removed an account',
  'credential.rotated': 'Password rotated',
  'credential.rotation_failed': 'Rotation failed',
  'credential.revealed': 'Viewed a password',
  'credential.tested': 'Tested a stored password',
  'credential.retry_failed': 'Retried failed rotations',
  'asset.onboarded': 'Onboarded an asset',
  'asset.changed': 'Changed an asset',
  'asset.removed': 'Removed an asset',
  'asset.host_key_confirmed': 'Confirmed a host key or certificate',
  'asset.guard_forgotten': 'Stopped expecting Windows Guard',
  'asset.host_key_changed': 'Host key or certificate changed',
  'enclave.added': 'Added an enclave',
  'enclave.changed': 'Changed an enclave',
  'enclave.removed': 'Removed an enclave',
  'archetype.added': 'Added an archetype',
  'archetype.changed': 'Changed an archetype',
  'archetype.removed': 'Removed an archetype',
  'rule.added': 'Added a command rule',
  'rule.changed': 'Changed a command rule',
  'rule.removed': 'Removed a command rule',
  'command.block': 'Tried a blocked command',
  'command.suspend': 'Session suspended by a command rule',
  'command.terminate': 'Session ended by a command rule',
  'commands.exported': 'Exported the command log',
  'violations.exported': 'Exported the violations',
  'matrix.exported': 'Exported the user matrix',
  'policy.added': 'Added a policy',
  'policy.changed': 'Changed a policy',
  'policy.removed': 'Removed a policy',
  'user.added': 'Added a person',
  'user.changed': 'Changed a person',
  'user.reset': 'Reset a sign-in',
  'user.password_changed': 'Changed their own password',
  'user.mfa_enabled': 'Turned on two-step sign-in',
  'role.added': 'Added a role',
  'role.changed': 'Changed a role',
  'role.removed': 'Removed a role',
  'settings.changed': 'Changed settings',
  'recordings.purged': 'Removed old recordings',
  'report.exported': 'Exported a report',
  'audit.exported': 'Exported the audit log',
};
export const actionLabel = (action: string) => ACTIONS[action] ?? action;
export const isBadAction = (action: string) => /failed|denied|host_key_changed|^command\./.test(action);
