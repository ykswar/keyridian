import type { FastifyInstance } from 'fastify';
import { randomInt } from 'node:crypto';
import type pg from 'pg';
import { z } from 'zod';
import type { User } from '../auth.ts';
import type { Context } from '../context.ts';
import { hashPassword } from '../crypto.ts';
import { badRequest, conflict, forbidden, notFound } from '../errors.ts';
import { ALL_PERMISSIONS, PERMISSIONS } from '../permissions.ts';
import { settingsSchema } from '../settings.ts';
import type { Settings } from '../settings.ts';
import { idParam, isForeignKeyViolation, isUniqueViolation, parse, required, text, uuid } from './validate.ts';

const policyBody = z.object({
  name: required(60),
  description: text(300).default(''),
  approvalsRequired: z.number().int().min(0).max(3),
  maxMinutes: z.number().int().min(5).max(1440),
  ticketRequired: z.boolean(),
  allowReveal: z.boolean(),
  rotationDays: z.number().int().min(1).max(365).nullable(),
  rotateAfterUse: z.boolean(),
  passwordLength: z.number().int().min(12).max(128),
  requesterRoles: z.array(uuid).max(50),
});

const roleBody = z.object({ name: required(40), description: text(200).default(''), permissions: z.array(z.enum(ALL_PERMISSIONS)) });

const temporaryPassword = () => Array.from({ length: 4 }, () => Array.from({ length: 5 }, () => 'abcdefghjkmnpqrstuvwxyz23456789'[randomInt(31)]).join('')).join('-');

export async function controlRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, settings, access } = ctx;

  // Policies

  app.get('/api/policies', { config: { access: 'assets.view' } }, async () =>
    db.rows(
      `SELECT p.*, (SELECT count(*) FROM credentials c WHERE c.policy_id = p.id) AS accounts,
              (SELECT coalesce(array_agg(r.name ORDER BY r.name), '{}') FROM roles r WHERE r.id = ANY(p.requester_roles)) AS requester_role_names FROM policies p ORDER BY p.name`,
    ),
  );

  const savePolicy = async (user: User, id: string | null, body: unknown) => {
    const b = parse(policyBody, body);
    const values = [b.name, b.description, b.approvalsRequired, b.maxMinutes, b.ticketRequired, b.allowReveal, b.rotationDays, b.rotateAfterUse, b.passwordLength, [...new Set(b.requesterRoles)]];
    return db
      .tx(async (client) => {
        const known = await client.query('SELECT 1 FROM roles WHERE id = ANY($1)', [values[9]]);
        if (known.rowCount !== (values[9] as string[]).length) throw badRequest('One of the roles no longer exists.');
        let policyId = id;
        if (id) {
          const old = (await client.query('SELECT rotation_days FROM policies WHERE id = $1 FOR UPDATE', [id])).rows[0];
          if (!old) throw notFound('Policy');
          await client.query(
            `UPDATE policies SET name=$1, description=$2, approvals_required=$3, max_minutes=$4, ticket_required=$5, allow_reveal=$6, rotation_days=$7,
               rotate_after_use=$8, password_length=$9, requester_roles=$10 WHERE id=$11`,
            [...values, id],
          );
          if (old.rotation_days !== b.rotationDays) {
            await client.query('UPDATE credentials SET next_rotation_at = coalesce(last_rotated_at, now()) + make_interval(days => $2::int) WHERE policy_id = $1', [id, b.rotationDays]);
          }
        } else {
          policyId = (
            await client.query(
              `INSERT INTO policies (name, description, approvals_required, max_minutes, ticket_required, allow_reveal, rotation_days, rotate_after_use, password_length, requester_roles)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
              values,
            )
          ).rows[0].id;
        }
        await audit.logIn(client, user, id ? 'policy.changed' : 'policy.added', b.name, { ...b });
        return { id: policyId };
      })
      .catch((error) => {
        throw isUniqueViolation(error) ? conflict('A policy with this name already exists.') : error;
      });
  };

  app.post('/api/policies', { config: { access: 'policies.manage' } }, (req) => savePolicy(req.user, null, req.body));
  app.put('/api/policies/:id', { config: { access: 'policies.manage' } }, (req) => savePolicy(req.user, parse(idParam, req.params).id, req.body));

  app.delete('/api/policies/:id', { config: { access: 'policies.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    await db
      .tx(async (client) => {
        const row = (await client.query('DELETE FROM policies WHERE id = $1 RETURNING name', [id])).rows[0];
        if (!row) throw notFound('Policy');
        await audit.logIn(client, req.user, 'policy.removed', row.name);
      })
      .catch((error) => {
        throw isForeignKeyViolation(error) ? conflict('Accounts still use this policy. Move them to another one first.') : error;
      });
    return { ok: true };
  });

  // Users and roles. Nobody can hand out, or take over, more than they have themselves.

  const within = (user: User, permissions: string[]) => permissions.every((p) => (user.permissions as string[]).includes(p));

  const roleFor = async (client: pg.PoolClient, user: User, roleId: string) => {
    const role = (await client.query('SELECT * FROM roles WHERE id = $1', [roleId])).rows[0];
    if (!role) throw badRequest('This role no longer exists.');
    if (!within(user, role.permissions)) throw forbidden(`The ${role.name} role can do more than your own role, so you cannot assign it.`);
    return role;
  };

  /** Runs after a change, in the same transaction, so the system can never lose its last person who manages users. */
  const keepAnAdministrator = async (client: pg.PoolClient) => {
    const left = await client.query("SELECT 1 FROM users u JOIN roles r ON r.id = u.role_id WHERE u.active AND r.name = 'Administrator' AND r.builtin LIMIT 1");
    if (!left.rowCount) throw conflict('At least one active Administrator has to remain.');
  };

  app.get('/api/users', { config: { access: 'users.manage' } }, async () =>
    db.rows(
      `SELECT u.id, u.username, u.display_name, u.email, u.active, u.mfa_enabled, u.must_change_password, u.last_login_at, u.created_at, u.role_id, r.name AS role,
              coalesce(u.locked_until > now(), false) AS locked FROM users u JOIN roles r ON r.id = u.role_id ORDER BY u.display_name`,
    ),
  );

  app.post('/api/users', { config: { access: 'users.manage' } }, async (req) => {
    const b = parse(
      z.object({ username: required(64).toLowerCase().regex(/^[a-z0-9][a-z0-9._@-]*$/, 'may use letters, digits and . _ @ -'), name: required(80), email: text(200).default(''), roleId: uuid }),
      req.body,
    );
    const password = temporaryPassword();
    const hash = await hashPassword(password);
    return db
      .tx(async (client) => {
        const role = await roleFor(client, req.user, b.roleId);
        const row = await client.query('INSERT INTO users (username, display_name, email, password_hash, role_id, must_change_password) VALUES ($1,$2,$3,$4,$5,true) RETURNING id', [
          b.username, b.name, b.email, hash, b.roleId,
        ]);
        await audit.logIn(client, req.user, 'user.added', b.username, { role: role.name });
        return { id: row.rows[0].id, temporaryPassword: password };
      })
      .catch((error) => {
        throw isUniqueViolation(error) ? conflict('This username is already taken.') : error;
      });
  });

  const target = async (client: pg.PoolClient, user: User, id: string) => {
    const row = (await client.query('SELECT u.*, r.permissions, r.name AS role FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = $1 FOR UPDATE OF u', [id])).rows[0];
    if (!row) throw notFound('Person');
    if (!within(user, row.permissions)) throw forbidden('This person can do more than you, so you cannot change their account.');
    return row;
  };

  app.put('/api/users/:id', { config: { access: 'users.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const b = parse(z.object({ name: required(80), email: text(200).default(''), roleId: uuid, active: z.boolean() }), req.body);
    const demoted = await db.tx(async (client) => {
      await client.query("SELECT pg_advisory_xact_lock(hashtext('keyridian.admins'))");
      const old = await target(client, req.user, id);
      const role = await roleFor(client, req.user, b.roleId);
      await client.query('UPDATE users SET display_name=$2, email=$3, role_id=$4, active=$5 WHERE id=$1', [id, b.name, b.email, b.roleId, b.active]);
      await keepAnAdministrator(client);
      const cut = !b.active || old.role_id !== b.roleId;
      if (cut) await client.query("DELETE FROM auth_sessions WHERE user_id = $1 AND token_hash <> decode($2, 'hex')", [id, req.user.loginHash]);
      await audit.logIn(client, req.user, 'user.changed', old.username, { role: role.name, roleBefore: old.role, active: b.active });
      return cut;
    });
    if (demoted) await access.closeForUser(id, req.user);
    return { ok: true };
  });

  app.post('/api/users/:id/reset', { config: { access: 'users.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    if (id === req.user.id) throw badRequest('Change your own password from your profile.');
    const b = parse(z.object({ mfa: z.boolean().default(false) }), req.body);
    const password = temporaryPassword();
    const hash = await hashPassword(password);
    await db.tx(async (client) => {
      const row = await target(client, req.user, id);
      await client.query(
        `UPDATE users SET password_hash = $2, must_change_password = true, failed_logins = 0, locked_until = NULL,
           mfa_enabled = mfa_enabled AND NOT $3, mfa_secret = CASE WHEN $3 THEN NULL ELSE mfa_secret END WHERE id = $1`,
        [id, hash, b.mfa],
      );
      await client.query('DELETE FROM auth_sessions WHERE user_id = $1', [id]);
      await audit.logIn(client, req.user, 'user.reset', row.username, { mfaRemoved: b.mfa });
    });
    return { temporaryPassword: password };
  });

  app.get('/api/roles', { config: { access: 'assets.view' } }, async () => ({
    permissions: PERMISSIONS,
    roles: await db.rows('SELECT r.*, (SELECT count(*) FROM users u WHERE u.role_id = r.id) AS people FROM roles r ORDER BY r.builtin DESC, r.name'),
  }));

  const saveRole = async (user: User, id: string | null, body: unknown) => {
    const b = parse(roleBody, body);
    const permissions = [...new Set(b.permissions)];
    if (!within(user, permissions)) throw forbidden('You cannot give a role more than your own role has.');
    return db
      .tx(async (client) => {
        let roleId = id;
        if (id) {
          const old = (await client.query('SELECT * FROM roles WHERE id = $1 FOR UPDATE', [id])).rows[0];
          if (!old) throw notFound('Role');
          if (old.builtin) throw conflict('Built-in roles cannot be changed. Add a new role instead.');
          if (!within(user, old.permissions)) throw forbidden('This role can do more than your own role, so you cannot change it.');
          await client.query('UPDATE roles SET name=$2, description=$3, permissions=$4 WHERE id=$1', [id, b.name, b.description, permissions]);
          // Everyone with the role signs in again, so open live views do not outlast the change.
          await client.query('DELETE FROM auth_sessions s USING users u WHERE u.id = s.user_id AND u.role_id = $1 AND u.id <> $2', [id, user.id]);
        } else {
          roleId = (await client.query('INSERT INTO roles (name, description, permissions) VALUES ($1,$2,$3) RETURNING id', [b.name, b.description, permissions])).rows[0].id;
        }
        await audit.logIn(client, user, id ? 'role.changed' : 'role.added', b.name, { permissions });
        return { id: roleId };
      })
      .catch((error) => {
        throw isUniqueViolation(error) ? conflict('A role with this name already exists.') : error;
      });
  };

  app.post('/api/roles', { config: { access: 'users.manage' } }, (req) => saveRole(req.user, null, req.body));
  app.put('/api/roles/:id', { config: { access: 'users.manage' } }, (req) => saveRole(req.user, parse(idParam, req.params).id, req.body));

  app.delete('/api/roles/:id', { config: { access: 'users.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    await db
      .tx(async (client) => {
        const row = (await client.query('DELETE FROM roles WHERE id = $1 AND NOT builtin RETURNING name', [id])).rows[0];
        if (!row) throw conflict('Built-in roles cannot be removed.');
        await client.query('UPDATE policies SET requester_roles = array_remove(requester_roles, $1)', [id]);
        await audit.logIn(client, req.user, 'role.removed', row.name);
      })
      .catch((error) => {
        throw isForeignKeyViolation(error) ? conflict('People still have this role. Give them another one first.') : error;
      });
    return { ok: true };
  });

  // Configuration

  app.get('/api/settings', { config: { access: 'config.manage' } }, async () => settings.current);

  app.put('/api/settings', { config: { access: 'config.manage' } }, async (req) => {
    const next = parse(settingsSchema, req.body);
    const before = settings.current;
    if (next.requireMfa && !before.requireMfa && !req.user.mfaEnabled) throw badRequest('Turn on two-step sign-in for yourself first, so you do not lock yourself out.');
    const changed = (Object.keys(next) as (keyof Settings)[]).filter((k) => next[k] !== before[k]);
    if (changed.length) {
      await db.tx(async (client) => {
        for (const key of changed) {
          await client.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = excluded.value', [key, JSON.stringify(next[key])]);
        }
        await audit.logIn(client, req.user, 'settings.changed', '', Object.fromEntries(changed.map((k) => [k, { from: before[k], to: next[k] }])));
      });
      await settings.load();
    }
    return settings.current;
  });
}
