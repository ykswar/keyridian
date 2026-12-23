export const PERMISSIONS = {
  'requests.create': 'Ask for access and open approved sessions',
  'access.direct': 'Open any account at once, without a request or approval',
  'requests.approve': 'Approve or deny requests from other people',
  'records.view': 'Watch live sessions and replay recordings of everyone',
  'records.control': 'Lock input and end live sessions',
  'assets.view': 'See assets and accounts',
  'assets.manage': 'Onboard, change and remove assets',
  'credentials.manage': 'Add accounts to the vault and rotate passwords',
  'policies.manage': 'Change access and rotation rules',
  'users.manage': 'Manage people and roles',
  'health.view': 'See module health and run checks',
  'reports.view': 'Read reports and the audit log',
  'config.manage': 'Change system settings',
} as const;

export type Permission = keyof typeof PERMISSIONS;
export const ALL_PERMISSIONS = Object.keys(PERMISSIONS) as [Permission, ...Permission[]];
