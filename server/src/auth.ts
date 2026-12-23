import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { Actor } from './audit.ts';
import type { Config } from './config.ts';
import { newToken, sha256 } from './crypto.ts';
import type { Db } from './db.ts';
import { forbidden, HttpError } from './errors.ts';
import type { Permission } from './permissions.ts';
import type { SettingsStore } from './settings.ts';

export interface User extends Actor {
  id: string;
  username: string;
  roleId: string;
  roleName: string;
  permissions: Permission[];
  mfaEnabled: boolean;
  mustChangePassword: boolean;
  loginHash: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    user: User;
  }
  interface FastifyContextConfig {
    /** 'public' needs no login, 'onboarding' also works before the first password change or MFA setup, a permission needs that permission, and a list needs one of them. */
    access?: 'public' | 'onboarding' | 'any' | Permission | Permission[];
  }
}

export const can = (user: User, permission: Permission) => user.permissions.includes(permission);

export class Logins {
  #db: Db;
  #settings: SettingsStore;
  cookie: string;
  #secure: boolean;

  constructor(db: Db, settings: SettingsStore, config: Config) {
    this.#db = db;
    this.#settings = settings;
    this.#secure = config.secureCookies;
    this.cookie = config.secureCookies ? '__Host-keyridian' : 'keyridian';
  }

  cookieOptions = () => ({ path: '/', httpOnly: true, sameSite: 'strict', secure: this.#secure }) as const;

  async create(userId: string, ip: string): Promise<string> {
    const token = newToken();
    await this.#db.pool.query('INSERT INTO auth_sessions (token_hash, user_id, ip) VALUES ($1,$2,$3)', [sha256(token), userId, ip]);
    return token;
  }

  async resolve(req: FastifyRequest): Promise<User | null> {
    const token = req.cookies[this.cookie];
    if (!token) return null;
    const hash = sha256(token);
    const row = await this.#db.one(
      `UPDATE auth_sessions s SET last_seen_at = CASE WHEN $3 THEN s.last_seen_at ELSE now() END FROM users u JOIN roles r ON r.id = u.role_id
       WHERE s.token_hash = $1 AND u.id = s.user_id AND u.active
         AND s.last_seen_at > now() - make_interval(mins => $2) AND s.created_at > now() - interval '12 hours'
       RETURNING u.id, u.username, u.display_name, u.mfa_enabled, u.must_change_password, r.id AS role_id, r.name AS role_name, r.permissions`,
      [hash, this.#settings.current.consoleIdleMinutes, req.headers['x-keyridian-background'] === '1'],
    );
    if (!row) return null;
    return {
      id: row.id,
      name: row.display_name,
      ip: req.ip,
      username: row.username,
      roleId: row.role_id,
      roleName: row.role_name,
      permissions: row.permissions,
      mfaEnabled: row.mfa_enabled,
      mustChangePassword: row.must_change_password,
      loginHash: hash.toString('hex'),
    };
  }
}

/** Every /api route must state who may call it. A route without `config.access` stops the server from starting. */
export function guard(app: FastifyInstance, logins: Logins, settings: SettingsStore, config: Config): void {
  app.addHook('onRoute', (route) => {
    if (route.url.startsWith('/api/') && !route.config?.access) throw new Error(`Route ${route.method} ${route.url} has no access rule.`);
  });

  app.addHook('onRequest', async (req) => {
    const access = req.routeOptions.config?.access;
    if (!access) return;
    const origin = req.headers.origin;
    const isSocket = req.headers.upgrade?.toLowerCase() === 'websocket';
    if (isSocket ? origin !== config.publicOrigin : origin !== undefined && origin !== config.publicOrigin) {
      throw new HttpError(403, 'bad_origin', `Open Keyridian at ${config.publicOrigin}.`);
    }
    // Browsers do not send a custom header across sites without asking first, so this blocks forged requests.
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.headers['x-keyridian'] !== '1') throw new HttpError(403, 'bad_origin', 'Missing X-Keyridian header.');
    if (access === 'public') return;

    const user = await logins.resolve(req);
    if (!user) throw new HttpError(401, 'signed_out', 'Sign in to continue.');
    req.user = user;
    if (access === 'onboarding') return;
    if (user.mustChangePassword) throw new HttpError(403, 'must_change_password', 'Choose a new password first.');
    if (settings.current.requireMfa && !user.mfaEnabled) throw new HttpError(403, 'must_set_mfa', 'Set up two-step sign-in first.');
    if (access !== 'any' && ![access].flat().some((p) => can(user, p))) throw forbidden();
  });
}
