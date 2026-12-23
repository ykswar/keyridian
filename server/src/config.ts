import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

export interface Config {
  databaseUrl: string;
  masterKey: Buffer;
  setupToken: string;
  publicOrigin: string;
  secureCookies: boolean;
  dataDir: string;
  webDir: string;
  host: string;
  port: number;
  trustProxy: boolean;
  logLevel: string;
  /** Where guacd listens. Without it there are no RDP sessions. */
  guacd: { host: string; port: number } | null;
  /** Where the service listens that opens browsers. Without it there are no sessions on web applications. */
  browser: { host: string; port: number } | null;
  /** A folder that guacd sees too, for files in RDP sessions. Without it those have no file transfer. */
  exchange: { dir: string; guacd: string } | null;
}

/** Reads NAME, or the file named by NAME_FILE (how Docker secrets arrive). */
function read(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const file = env[`${name}_FILE`];
  return file ? readFileSync(file, 'utf8').trim() : env[name]?.trim();
}

function need(env: NodeJS.ProcessEnv, name: string): string {
  const value = read(env, name);
  if (!value) throw new Error(`${name} is not set. See deploy/README.md.`);
  return value;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const masterKey = Buffer.from(need(env, 'KEYRIDIAN_MASTER_KEY'), 'base64');
  if (masterKey.length !== 32) throw new Error('KEYRIDIAN_MASTER_KEY must be 32 random bytes in base64 (openssl rand -base64 32).');

  const url = new URL(need(env, 'KEYRIDIAN_PUBLIC_URL'));
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !local) {
    throw new Error('KEYRIDIAN_PUBLIC_URL must use https. Plain http is only accepted on localhost.');
  }

  const setupToken = need(env, 'KEYRIDIAN_SETUP_TOKEN');
  if (setupToken.length < 16) throw new Error('KEYRIDIAN_SETUP_TOKEN must have at least 16 characters.');

  const service = (address: string | undefined, usualPort: number) => {
    const url = address ? new URL(`tcp://${address}`) : null;
    return url && { host: url.hostname, port: Number(url.port || usualPort) };
  };

  return {
    databaseUrl: need(env, 'DATABASE_URL'),
    masterKey,
    setupToken,
    publicOrigin: url.origin,
    secureCookies: url.protocol === 'https:',
    dataDir: resolve(env.KEYRIDIAN_DATA_DIR ?? 'data'),
    webDir: resolve(env.KEYRIDIAN_WEB_DIR ?? new URL('../../web/dist', import.meta.url).pathname),
    host: env.HOST ?? '127.0.0.1',
    port: Number(env.PORT ?? 8080),
    trustProxy: env.KEYRIDIAN_TRUST_PROXY === 'true',
    logLevel: env.LOG_LEVEL ?? 'info',
    guacd: service(env.KEYRIDIAN_GUACD, 4822),
    browser: service(env.KEYRIDIAN_BROWSER, 4823),
    exchange: env.KEYRIDIAN_EXCHANGE_DIR ? { dir: resolve(env.KEYRIDIAN_EXCHANGE_DIR), guacd: env.KEYRIDIAN_GUACD_EXCHANGE_DIR ?? resolve(env.KEYRIDIAN_EXCHANGE_DIR) } : null,
  };
}
