import type { Access } from './access.ts';
import type { Audit } from './audit.ts';
import type { Logins } from './auth.ts';
import type { CommandRules } from './commands.ts';
import type { Config } from './config.ts';
import type { Vault } from './crypto.ts';
import type { Db } from './db.ts';
import type { Gateway } from './gateway.ts';
import type { Health } from './health.ts';
import type { RecordingStore } from './recorder.ts';
import type { Rotator } from './rotation.ts';
import type { SettingsStore } from './settings.ts';

export interface Context {
  config: Config;
  db: Db;
  vault: Vault;
  audit: Audit;
  settings: SettingsStore;
  logins: Logins;
  store: RecordingStore;
  rules: CommandRules;
  rotator: Rotator;
  gateway: Gateway;
  health: Health;
  access: Access;
}
