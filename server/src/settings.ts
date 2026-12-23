import { z } from 'zod';
import type { Db } from './db.ts';

export const settingsSchema = z.object({
  orgName: z.string().trim().max(80),
  loginNotice: z.string().trim().max(500),
  requireMfa: z.boolean(),
  consoleIdleMinutes: z.number().int().min(5).max(480),
  maxFailedLogins: z.number().int().min(3).max(20),
  lockoutMinutes: z.number().int().min(1).max(1440),
  sessionIdleMinutes: z.number().int().min(1).max(240),
  requestExpiryHours: z.number().int().min(1).max(168),
  recordingRetentionDays: z.number().int().min(0).max(3650),
  maxFileMb: z.number().int().min(1).max(10240).default(1024),
  healthIntervalMinutes: z.number().int().min(1).max(60),
});
export type Settings = z.infer<typeof settingsSchema>;

const DEFAULTS: Settings = {
  orgName: '',
  loginNotice: '',
  requireMfa: false,
  consoleIdleMinutes: 30,
  maxFailedLogins: 5,
  lockoutMinutes: 15,
  sessionIdleMinutes: 15,
  requestExpiryHours: 24,
  recordingRetentionDays: 90,
  maxFileMb: 1024,
  healthIntervalMinutes: 5,
};

export class SettingsStore {
  #db: Db;
  current: Settings = DEFAULTS;

  constructor(db: Db) {
    this.#db = db;
  }

  async load(): Promise<void> {
    const rows = await this.#db.rows<{ key: string; value: unknown }>("SELECT key, value FROM settings WHERE key NOT LIKE 'internal.%'");
    this.current = { ...DEFAULTS, ...Object.fromEntries(rows.map((r) => [r.key, r.value])) };
  }
}
