import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Context } from '../context.ts';
import type { User } from '../auth.ts';
import { hashPassword, safeEqual, verifyPassword } from '../crypto.ts';
import { badRequest, conflict, HttpError } from '../errors.ts';
import { checkTotp, newTotpSecret, totpUri } from '../totp.ts';
import { newPassword, parse, required, text } from './validate.ts';

const USERNAME = required(64).toLowerCase().regex(/^[a-z0-9][a-z0-9._@-]*$/, 'may use letters, digits and . _ @ -');
const mfaContext = (userId: string) => `mfa:${userId}`;
const strict = { rateLimit: { max: 10, timeWindow: '1 minute' } };

export async function authRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, vault, audit, settings, logins, config, gateway } = ctx;
  // Checked when the username does not exist, so both cases take the same time.
  const decoy = await hashPassword('decoy');

  const describe = (user: User) => ({
    id: user.id, name: user.name, username: user.username, role: user.roleName, permissions: user.permissions, mfaEnabled: user.mfaEnabled,
    next: user.mustChangePassword ? 'password' : settings.current.requireMfa && !user.mfaEnabled ? 'mfa' : null,
  });

  app.get('/api/auth/status', { config: { access: 'public' } }, async (req) => {
    const user = await logins.resolve(req);
    const { n } = (await db.one<{ n: number }>('SELECT count(*) AS n FROM users'))!;
    return { setupNeeded: n === 0, orgName: settings.current.orgName, loginNotice: settings.current.loginNotice, user: user && describe(user) };
  });

  app.post('/api/auth/setup', { config: { access: 'public', ...strict } }, async (req, reply) => {
    const body = parse(z.object({ token: required(200), username: USERNAME, name: required(80), password: newPassword }), req.body);
    if (!safeEqual(body.token, config.setupToken)) throw new HttpError(403, 'bad_token', 'The setup token is not correct.');
    const hash = await hashPassword(body.password);
    const id = await db.tx(async (client) => {
      await client.query('LOCK TABLE users IN EXCLUSIVE MODE');
      if ((await client.query('SELECT 1 FROM users LIMIT 1')).rowCount) throw conflict('Keyridian is already set up. Sign in instead.');
      const user = await client.query(
        "INSERT INTO users (username, display_name, password_hash, last_login_at, role_id) VALUES ($1,$2,$3, now(), (SELECT id FROM roles WHERE name = 'Administrator')) RETURNING id",
        [body.username, body.name, hash],
      );
      await audit.logIn(client, { id: user.rows[0].id, name: body.name, ip: req.ip }, 'system.setup', body.username);
      return user.rows[0].id as string;
    });
    reply.setCookie(logins.cookie, await logins.create(id, req.ip), logins.cookieOptions());
    return { ok: true };
  });

  app.post('/api/auth/login', { config: { access: 'public', ...strict } }, async (req, reply) => {
    const body = parse(z.object({ username: text(64).toLowerCase(), password: z.string().max(256), code: z.string().max(10).optional() }), req.body);
    const user = await db.one('SELECT * FROM users WHERE username = $1', [body.username]);
    const attempt = { id: user?.id ?? null, name: user?.display_name ?? 'Unknown person', ip: req.ip };
    const refuse = new HttpError(401, 'bad_login', 'Username or password is not correct.');

    const right = await verifyPassword(body.password, user?.password_hash ?? decoy);
    if (!user || !user.active) {
      await audit.log(attempt, 'login.failed', body.username);
      throw refuse;
    }
    if (user.locked_until && user.locked_until > new Date()) {
      await audit.log(attempt, 'login.failed', body.username, { locked: true });
      // Said only to someone who knows the password, so a guesser cannot tell a locked account from a wrong password.
      throw right ? new HttpError(401, 'locked', 'Too many failed attempts. Try again later or ask an administrator.') : refuse;
    }
    const fail = async (detail: object) => {
      const row = await db.one<{ locked: boolean }>(
        `UPDATE users SET failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END,
           locked_until = CASE WHEN failed_logins + 1 >= $2 THEN now() + make_interval(mins => $3) ELSE locked_until END
         WHERE id = $1 RETURNING coalesce(locked_until > now(), false) AS locked`,
        [user.id, settings.current.maxFailedLogins, settings.current.lockoutMinutes],
      );
      await audit.log(attempt, 'login.failed', body.username, { ...detail, ...(row?.locked && { lockedOut: true }) });
    };
    if (!right) {
      await fail({});
      throw refuse;
    }
    if (user.mfa_enabled) {
      if (!body.code) throw new HttpError(401, 'mfa_required', 'Enter the 6 digit code from your authenticator app.');
      const step = checkTotp(vault.decrypt(user.mfa_secret, mfaContext(user.id)).toString(), body.code, user.mfa_last_step);
      // The condition on mfa_last_step stops two requests from using one code at the same moment.
      const used = step !== null && (await db.one('UPDATE users SET mfa_last_step = $2 WHERE id = $1 AND mfa_last_step < $2 RETURNING id', [user.id, step]));
      if (!used) {
        await fail({ step: 'mfa' });
        throw new HttpError(401, 'mfa_wrong', 'That code is not correct or was already used.');
      }
    }
    await db.pool.query('UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = $1', [user.id]);
    await audit.log(attempt, 'login.ok', body.username);
    reply.setCookie(logins.cookie, await logins.create(user.id, req.ip), logins.cookieOptions());
    return { ok: true };
  });

  app.post('/api/auth/logout', { config: { access: 'onboarding' } }, async (req, reply) => {
    await db.pool.query("DELETE FROM auth_sessions WHERE token_hash = decode($1, 'hex')", [req.user.loginHash]);
    await gateway.endWhere((live) => live.loginHash === req.user.loginHash, 'Signed out of the console', req.user);
    await audit.log(req.user, 'logout', req.user.username);
    reply.clearCookie(logins.cookie, logins.cookieOptions());
    return { ok: true };
  });

  const confirmPassword = async (userId: string, password: string) => {
    const row = await db.one('SELECT password_hash FROM users WHERE id = $1', [userId]);
    if (!(await verifyPassword(password, row.password_hash))) throw badRequest('Your current password is not correct.');
  };

  app.post('/api/auth/password', { config: { access: 'onboarding', ...strict } }, async (req) => {
    const body = parse(z.object({ current: z.string().max(256), next: newPassword }), req.body);
    await confirmPassword(req.user.id, body.current);
    if (body.current === body.next) throw badRequest('Choose a password that is different from the current one.');
    const hash = await hashPassword(body.next);
    await db.tx(async (client) => {
      await client.query('UPDATE users SET password_hash = $2, must_change_password = false WHERE id = $1', [req.user.id, hash]);
      await client.query("DELETE FROM auth_sessions WHERE user_id = $1 AND token_hash <> decode($2, 'hex')", [req.user.id, req.user.loginHash]);
      await audit.logIn(client, req.user, 'user.password_changed', req.user.username);
    });
    return { ok: true };
  });

  app.post('/api/auth/mfa/start', { config: { access: 'onboarding', ...strict } }, async (req) => {
    const body = parse(z.object({ password: z.string().max(256) }), req.body);
    await confirmPassword(req.user.id, body.password);
    if (req.user.mfaEnabled) throw conflict('Two-step sign-in is already on. Ask an administrator to reset it.');
    const secret = newTotpSecret();
    await db.pool.query('UPDATE users SET mfa_secret = $2, mfa_last_step = 0 WHERE id = $1 AND NOT mfa_enabled', [req.user.id, vault.encrypt(secret, mfaContext(req.user.id))]);
    return { secret, uri: totpUri(secret, req.user.username, settings.current.orgName ? `Keyridian ${settings.current.orgName}` : 'Keyridian') };
  });

  app.post('/api/auth/mfa/confirm', { config: { access: 'onboarding', ...strict } }, async (req) => {
    const body = parse(z.object({ code: z.string().max(10) }), req.body);
    const row = await db.one('SELECT mfa_secret, mfa_enabled FROM users WHERE id = $1', [req.user.id]);
    if (!row.mfa_secret || row.mfa_enabled) throw conflict('Start the setup again.');
    const step = checkTotp(vault.decrypt(row.mfa_secret, mfaContext(req.user.id)).toString(), body.code, 0);
    if (step === null) throw badRequest('That code is not correct. Check the clock on your phone and try the next code.');
    await db.tx(async (client) => {
      await client.query('UPDATE users SET mfa_enabled = true, mfa_last_step = $2 WHERE id = $1', [req.user.id, step]);
      await audit.logIn(client, req.user, 'user.mfa_enabled', req.user.username);
    });
    return { ok: true };
  });
}
