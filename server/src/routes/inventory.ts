import type { FastifyInstance } from 'fastify';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import ssh2 from 'ssh2';
import { z } from 'zod';
import type { User } from '../auth.ts';
import { can } from '../auth.ts';
import type { Context } from '../context.ts';
import type { Queryable } from '../db.ts';
import { badRequest, conflict, forbidden, notFound } from '../errors.ts';
import { LINUX_USER, ROTATABLE, secretContext } from '../rotation.ts';
import { fingerprint, fingerprintFor } from '../ssh.ts';
import { isEncrypted } from '../web.ts';
import { idParam, isForeignKeyViolation, isUniqueViolation, line, parse, required, text, uuid } from './validate.ts';

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/i;

const isHostEntry = (entry: string) => {
  const [, name, port] = /^(?:\*\.)?(.*?)(?::(\d{1,5}))?$/.exec(entry)!;
  return (HOSTNAME.test(name) || (isIP(name) === 4 && !entry.startsWith('*'))) && (!port || (Number(port) > 0 && Number(port) < 65536));
};

const assetBody = z.object({
  name: required(80),
  enclaveId: uuid.nullable().default(null),
  archetypeId: uuid,
  /** A web application has webUrl instead of an address and a port. */
  address: text(253).refine((v) => !v || isIP(v) !== 0 || HOSTNAME.test(v), 'must be an IP address or a host name').default(''),
  port: z.number().int().min(1).max(65535).default(443),
  tlsMode: z.enum(['off', 'require', 'verify']).default('verify'),
  notes: text(500).default(''),
  /** SSH port for changing Windows passwords. Left out: stays as it is. */
  rotationPort: z.number().int().min(1).max(65535).nullable().optional(),
  webUrl: text(500).default(''),
  webHosts: z.array(line(260).toLowerCase().refine(isHostEntry, 'must be a host such as cdn.example.com, *.example.com or sso.example.com:8443')).max(50).default([]),
  webUserField: line(200).default(''),
  webPasswordField: line(200).default(''),
  webSubmitButton: line(200).default(''),
});

/** Where an asset is. For a web application, that follows from the page where people sign in. */
function whereabouts(b: z.infer<typeof assetBody>, protocol: string) {
  if (protocol !== 'web') {
    if (!b.address) throw badRequest('Address is required.');
    return { address: b.address, port: b.port, web: [null, [], '', '', ''] };
  }
  const url = URL.parse(b.webUrl);
  const host = url?.hostname.replace(/^\[|\]$/g, '') ?? '';
  if (!url || !/^https?:$/.test(url.protocol) || !(isIP(host) || HOSTNAME.test(host))) throw badRequest('The address has to be a full one, such as https://app.example.com/login.');
  if (url.username || url.password) throw badRequest('Leave the username and password out of the address. They belong in the vault.');
  return { address: host, port: Number(url.port) || (url.protocol === 'https:' ? 443 : 80), web: [url.href, [...new Set(b.webHosts)], b.webUserField, b.webPasswordField, b.webSubmitButton] };
}
const WEB_COLUMNS = ['web_url', 'web_hosts', 'web_user_field', 'web_password_field', 'web_submit_button'];

const enclaveBody = z.object({ name: required(60), description: text(300).default('') });
const archetypeBody = enclaveBody.extend({
  type: z.enum(['linux', 'windows', 'database', 'network', 'web']),
  protocol: z.enum(['ssh', 'postgres', 'rdp', 'web']),
  port: z.number().int().min(1).max(65535),
}).refine((b) => (b.type === 'web') === (b.protocol === 'web'), 'A web application opens in a browser, and nothing else does');

async function placeOf(client: Queryable, b: { enclaveId: string | null; archetypeId: string }) {
  const archetype = (await client.query('SELECT name, type, protocol FROM archetypes WHERE id = $1 FOR SHARE', [b.archetypeId])).rows[0];
  if (!archetype) throw badRequest('This archetype no longer exists.');
  const enclave = b.enclaveId && (await client.query('SELECT name FROM enclaves WHERE id = $1 FOR SHARE', [b.enclaveId])).rows[0];
  if (b.enclaveId && !enclave) throw badRequest('This enclave no longer exists.');
  return { type: archetype.type as string, protocol: archetype.protocol as string, names: { archetype: archetype.name, enclave: enclave ? enclave.name : null } };
}

/** Other systems change passwords over the port they are opened with. */
const rotationPortOf = (place: { type: string; protocol: string }, port: number | null | undefined) => (place.type === 'windows' && place.protocol === 'rdp' ? (port ?? null) : null);

/** Vault secrets are sent to whatever server an asset points at, so redirecting an asset that has accounts needs the right to manage those accounts too. */
async function mayRedirect(client: Queryable, user: User, assetId: string): Promise<void> {
  if (can(user, 'credentials.manage')) return;
  if ((await client.query('SELECT 1 FROM credentials WHERE asset_id = $1 LIMIT 1', [assetId])).rowCount) {
    throw forbidden('This asset has accounts in the vault, so only someone who manages credentials can change where it points.');
  }
}

const managed = (asset: { protocol: string; type: string }) => asset.protocol === 'ssh' || asset.type === 'windows';

const secretBody = z.string().min(1, 'is required').max(20000);

function checkSecret(kind: 'password' | 'ssh_key', secret: string): string {
  if (kind === 'password') {
    if (/[\r\n]/.test(secret)) throw badRequest('A password cannot contain a line break.');
    return secret;
  }
  const key = ssh2.utils.parseKey(secret);
  if (key instanceof Error) throw badRequest('This private key cannot be read. Use an OpenSSH or PEM key without a passphrase.');
  if (!(Array.isArray(key) ? key[0] : key).isPrivateKey()) throw badRequest('This is a public key. Paste the private key.');
  return secret;
}

export async function inventoryRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, vault, health, rotator, gateway } = ctx;

  // Assets

  app.get('/api/assets', { config: { access: 'assets.view' } }, async () => {
    const rows = await db.rows(
      `SELECT a.*, e.name AS enclave, t.name AS archetype, count(c.id) AS accounts, max(c.last_rotated_at) AS last_rotated_at, coalesce(bool_or(c.rotation_state IN ('failed','uncertain')), false) AS rotation_failed
       FROM assets a JOIN archetypes t ON t.id = a.archetype_id LEFT JOIN enclaves e ON e.id = a.enclave_id LEFT JOIN credentials c ON c.asset_id = a.id GROUP BY a.id, e.id, t.id ORDER BY a.name`,
    );
    return rows.map(({ host_key, seen_host_key, rotation_key, seen_rotation_key, ...row }) => ({
      ...row,
      hostKey: host_key && fingerprintFor(row.protocol, host_key),
      seenHostKey: seen_host_key && fingerprintFor(row.protocol, seen_host_key),
      rotationKey: rotation_key && fingerprint(rotation_key),
      seenRotationKey: seen_rotation_key && fingerprint(seen_rotation_key),
      rotationKeyState: !row.rotation_port ? 'none' : !rotation_key ? (seen_rotation_key ? 'confirm' : 'unknown') : seen_rotation_key && seen_rotation_key !== rotation_key ? 'changed' : 'confirmed',
      hostKeyState: row.protocol === 'postgres' || (row.protocol === 'web' && !isEncrypted(row.web_url)) ? 'none' : row.web_trusted ? 'confirmed' : !host_key ? (seen_host_key ? 'confirm' : 'unknown') : seen_host_key && seen_host_key !== host_key ? 'changed' : 'confirmed',
    }));
  });

  const nameTaken = (error: unknown): never => {
    throw isUniqueViolation(error) ? conflict('An asset with this name already exists.') : error;
  };

  app.post('/api/assets', { config: { access: 'assets.manage' } }, async (req) => {
    const b = parse(assetBody, req.body);
    const id = await db
      .tx(async (client) => {
        const place = await placeOf(client, b);
        const at = whereabouts(b, place.protocol);
        const row = await client.query(
          `INSERT INTO assets (name, type, address, port, protocol, tls_mode, notes, enclave_id, archetype_id, rotation_port, ${WEB_COLUMNS.join(', ')})
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id`,
          [b.name, place.type, at.address, at.port, place.protocol, b.tlsMode, b.notes, b.enclaveId, b.archetypeId, rotationPortOf(place, b.rotationPort), ...at.web],
        );
        await audit.logIn(client, req.user, 'asset.onboarded', b.name, { address: at.web[0] ?? at.address, port: at.port, ...place.names });
        return row.rows[0].id as string;
      })
      .catch(nameTaken);
    await health.checkAsset(id);
    return { id };
  });

  app.put('/api/assets/:id', { config: { access: 'assets.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const b = parse(assetBody, req.body);
    const moved = await db
      .tx(async (client) => {
        const old = (await client.query('SELECT * FROM assets WHERE id = $1 FOR UPDATE', [id])).rows[0];
        if (!old) throw notFound('Asset');
        const place = await placeOf(client, b);
        const at = whereabouts(b, place.protocol);
        // A new address is a new server until someone confirms its host key.
        const changed = old.address !== at.address || old.port !== at.port || old.protocol !== place.protocol;
        // Each of these decides where a stored password ends up.
        const webChanged = JSON.stringify(WEB_COLUMNS.map((c) => old[c])) !== JSON.stringify(at.web);
        const rotationPort = rotationPortOf(place, b.rotationPort === undefined ? old.rotation_port : b.rotationPort);
        const rotationMoved = old.rotation_port !== rotationPort || old.address !== at.address;
        if (changed || webChanged || rotationMoved || old.tls_mode !== b.tlsMode) await mayRedirect(client, req.user, id);
        await client.query(
          `UPDATE assets SET name=$2, type=$3, address=$4, port=$5, protocol=$6, tls_mode=$7, notes=$8, enclave_id=$10, archetype_id=$11,
             host_key = CASE WHEN $9 THEN NULL ELSE host_key END, seen_host_key = CASE WHEN $9 THEN NULL ELSE seen_host_key END,
             web_trusted = web_trusted AND NOT $9, ${WEB_COLUMNS.map((c, i) => `${c}=$${12 + i}`).join(', ')}, web_refused = CASE WHEN $17 THEN '{}' ELSE web_refused END WHERE id = $1`,
          [id, b.name, place.type, at.address, at.port, place.protocol, b.tlsMode, b.notes, changed, b.enclaveId, b.archetypeId, ...at.web, webChanged],
        );
        if (rotationMoved) {
          await client.query("UPDATE assets SET rotation_port = $2, rotation_key = NULL, seen_rotation_key = NULL, rotation_link_error = '' WHERE id = $1", [id, rotationPort]);
        }
        // Accounts that waited in the vault would all be overdue, and change at once. Their schedule starts now instead.
        if (!old.rotation_port && rotationPort) {
          await client.query('UPDATE credentials c SET next_rotation_at = now() + make_interval(days => p.rotation_days) FROM policies p WHERE p.id = c.policy_id AND c.asset_id = $1', [id]);
        }
        await audit.logIn(client, req.user, 'asset.changed', b.name, { address: at.web[0] ?? at.address, port: at.port, ...place.names, ...(webChanged && { webHosts: at.web[1] }), tlsMode: b.tlsMode, hostKeyReset: changed, rotationPort });
        return changed || webChanged || rotationMoved;
      })
      .catch(nameTaken);
    if (moved) await health.checkAsset(id);
    return { ok: true };
  });

  app.post('/api/assets/:id/check', { config: { access: 'assets.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    await health.checkAsset(id);
    return { ok: true };
  });

  app.post('/api/assets/:id/confirm-host-key', { config: { access: 'assets.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const body = parse(z.object({ fingerprint: required(100) }), req.body);
    await db.tx(async (client) => {
      const row = (await client.query('SELECT name, protocol, seen_host_key FROM assets WHERE id = $1 FOR UPDATE', [id])).rows[0];
      // The person confirms the fingerprint they saw, not whatever was scanned since.
      if (!row?.seen_host_key || fingerprintFor(row.protocol, row.seen_host_key) !== body.fingerprint) throw conflict('The host key changed while you were looking. Check it again.');
      await mayRedirect(client, req.user, id);
      await client.query('UPDATE assets SET host_key = seen_host_key WHERE id = $1', [id]);
      await audit.logIn(client, req.user, 'asset.host_key_confirmed', row.name, { fingerprint: body.fingerprint });
    });
    return { ok: true };
  });

  app.post('/api/assets/:id/confirm-rotation-key', { config: { access: 'assets.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const body = parse(z.object({ fingerprint: required(100) }), req.body);
    await db.tx(async (client) => {
      const row = (await client.query('SELECT name, seen_rotation_key FROM assets WHERE id = $1 FOR UPDATE', [id])).rows[0];
      if (!row?.seen_rotation_key || fingerprint(row.seen_rotation_key) !== body.fingerprint) throw conflict('The host key changed while you were looking. Check it again.');
      await mayRedirect(client, req.user, id);
      await client.query('UPDATE assets SET rotation_key = seen_rotation_key WHERE id = $1', [id]);
      await audit.logIn(client, req.user, 'asset.host_key_confirmed', row.name, { for: 'password rotation', fingerprint: body.fingerprint });
    });
    return { ok: true };
  });

  /** Scripts for Windows servers. They hold nothing secret. */
  for (const name of ['guard', 'rotation']) {
    app.get(`/api/windows-${name}`, { config: { access: 'assets.manage' } }, async (_req, reply) => {
      reply.header('content-type', 'application/octet-stream').header('content-disposition', `attachment; filename="keyridian-${name}.ps1"`);
      return readFile(new URL(`../../guard/keyridian-${name}.ps1`, import.meta.url));
    });
  }

  /** Once the guard was there, sessions without it end. This is for when it was removed on purpose. */
  app.post('/api/assets/:id/forget-guard', { config: { access: 'assets.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    await db.tx(async (client) => {
      const row = (await client.query('UPDATE assets SET guard_seen_at = NULL WHERE id = $1 RETURNING name', [id])).rows[0];
      if (!row) throw notFound('Asset');
      await audit.logIn(client, req.user, 'asset.guard_forgotten', row.name);
    });
    return { ok: true };
  });

  app.delete('/api/assets/:id', { config: { access: 'assets.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    await db
      .tx(async (client) => {
        const row = (await client.query('DELETE FROM assets WHERE id = $1 RETURNING name', [id])).rows[0];
        if (!row) throw notFound('Asset');
        await audit.logIn(client, req.user, 'asset.removed', row.name);
      })
      .catch((error) => {
        throw isForeignKeyViolation(error) ? conflict('Remove the accounts on this asset first.') : error;
      });
    return { ok: true };
  });

  // Enclaves (groups of servers) and archetypes (platforms)

  app.get('/api/enclaves', { config: { access: 'assets.view' } }, async () =>
    db.rows('SELECT e.*, (SELECT count(*) FROM assets a WHERE a.enclave_id = e.id) AS assets FROM enclaves e ORDER BY e.name'),
  );
  app.get('/api/archetypes', { config: { access: 'assets.view' } }, async () =>
    db.rows('SELECT t.*, (SELECT count(*) FROM assets a WHERE a.archetype_id = t.id) AS assets FROM archetypes t ORDER BY t.name'),
  );

  const saveEnclave = async (user: User, id: string | null, body: unknown) => {
    const b = parse(enclaveBody, body);
    return db
      .tx(async (client) => {
        const row = (
          id
            ? await client.query('UPDATE enclaves SET name=$1, description=$2 WHERE id=$3 RETURNING id', [b.name, b.description, id])
            : await client.query('INSERT INTO enclaves (name, description) VALUES ($1,$2) RETURNING id', [b.name, b.description])
        ).rows[0];
        if (!row) throw notFound('Enclave');
        await audit.logIn(client, user, id ? 'enclave.changed' : 'enclave.added', b.name);
        return { id: row.id as string };
      })
      .catch((error) => {
        throw isUniqueViolation(error) ? conflict('An enclave with this name already exists.') : error;
      });
  };

  const saveArchetype = async (user: User, id: string | null, body: unknown) => {
    const b = parse(archetypeBody, body);
    const values = [b.name, b.description, b.type, b.protocol, b.port];
    return db
      .tx(async (client) => {
        if (id) {
          const old = (await client.query('SELECT type, protocol FROM archetypes WHERE id = $1 FOR UPDATE', [id])).rows[0];
          if (!old) throw notFound('Archetype');
          if ((old.type !== b.type || old.protocol !== b.protocol) && (await client.query('SELECT 1 FROM assets WHERE archetype_id = $1 LIMIT 1', [id])).rowCount) {
            throw conflict('Assets use this archetype, so its system and protocol stay as they are. Add another archetype and move the assets there.');
          }
          await client.query('UPDATE archetypes SET name=$1, description=$2, type=$3, protocol=$4, port=$5 WHERE id=$6', [...values, id]);
        }
        const saved = id ?? ((await client.query('INSERT INTO archetypes (name, description, type, protocol, port) VALUES ($1,$2,$3,$4,$5) RETURNING id', values)).rows[0].id as string);
        await audit.logIn(client, user, id ? 'archetype.changed' : 'archetype.added', b.name, { type: b.type, protocol: b.protocol, port: b.port });
        return { id: saved };
      })
      .catch((error) => {
        throw isUniqueViolation(error) ? conflict('An archetype with this name already exists.') : error;
      });
  };

  /** A command rule that names a removed group would end up applying to everything, so the group stays while a rule needs it. */
  const removePlace = async (user: User, table: 'enclaves' | 'archetypes', id: string) => {
    const what = table === 'enclaves' ? 'enclave' : 'archetype';
    await db
      .tx(async (client) => {
        const row = (await client.query(`DELETE FROM ${table} WHERE id = $1 RETURNING name`, [id])).rows[0];
        if (!row) throw notFound(table === 'enclaves' ? 'Enclave' : 'Archetype');
        const rule = (await client.query(`SELECT name FROM command_rules WHERE $1 = ANY(${what}_ids) LIMIT 1`, [id])).rows[0];
        if (rule) throw conflict(`The command rule "${rule.name}" names this ${what}. Change the rule first.`);
        await audit.logIn(client, user, `${what}.removed`, row.name);
      })
      .catch((error) => {
        throw isForeignKeyViolation(error) ? conflict(`Assets still belong to this ${what}. Move them first.`) : error;
      });
    return { ok: true };
  };

  app.post('/api/enclaves', { config: { access: 'assets.manage' } }, (req) => saveEnclave(req.user, null, req.body));
  app.put('/api/enclaves/:id', { config: { access: 'assets.manage' } }, (req) => saveEnclave(req.user, parse(idParam, req.params).id, req.body));
  app.delete('/api/enclaves/:id', { config: { access: 'assets.manage' } }, (req) => removePlace(req.user, 'enclaves', parse(idParam, req.params).id));
  app.post('/api/archetypes', { config: { access: 'assets.manage' } }, (req) => saveArchetype(req.user, null, req.body));
  app.put('/api/archetypes/:id', { config: { access: 'assets.manage' } }, (req) => saveArchetype(req.user, parse(idParam, req.params).id, req.body));
  app.delete('/api/archetypes/:id', { config: { access: 'assets.manage' } }, (req) => removePlace(req.user, 'archetypes', parse(idParam, req.params).id));

  // Accounts in the vault. No route here returns a secret.

  app.get('/api/credentials', { config: { access: 'assets.view' } }, async () => {
    const rows = await db.rows(
      `SELECT c.id, c.asset_id, c.username, c.kind, c.policy_id, c.is_manager, c.rotation_state, c.rotation_error, c.last_rotated_at, c.next_rotation_at, c.created_at,
              a.name AS asset, a.type AS asset_type, a.protocol, a.rotation_port, p.name AS policy, p.allow_reveal, ${ROTATABLE} AS rotatable
       FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id ORDER BY a.name, c.username`,
    );
    return rows.map((r) => ({ ...r, rotating: rotator.isRunning(r.id) }));
  });

  const credentialConflict = (error: unknown): never => {
    if (isUniqueViolation(error)) {
      throw conflict((error as { constraint?: string }).constraint === 'one_manager_per_asset' ? 'This asset already has a manager account.' : 'This account is already in the vault.');
    }
    throw isForeignKeyViolation(error) ? badRequest('The asset or policy does not exist.') : error;
  };

  app.post('/api/credentials', { config: { access: 'credentials.manage' } }, async (req) => {
    const b = parse(
      z.object({ assetId: uuid, username: required(64), kind: z.enum(['password', 'ssh_key']), secret: secretBody, policyId: uuid, isManager: z.boolean().default(false) }),
      req.body,
    );
    const asset = await db.one('SELECT name, type, protocol FROM assets WHERE id = $1', [b.assetId]);
    if (!asset) throw notFound('Asset');
    if (asset.type === 'linux' && !LINUX_USER.test(b.username)) throw badRequest('This is not a valid Linux username.');
    if (b.kind === 'ssh_key' && asset.protocol !== 'ssh') throw badRequest('SSH keys only work on assets that open with SSH.');
    if (b.isManager && !managed(asset)) throw badRequest('Only Linux and Windows assets use a manager account.');
    const secret = checkSecret(b.kind, b.secret);
    const id = crypto.randomUUID();
    await db
      .tx(async (client) => {
        await client.query(
          `INSERT INTO credentials (id, asset_id, username, kind, policy_id, is_manager, secret, next_rotation_at)
           SELECT $1,$2,$3,$4,$5,$6,$7, now() + make_interval(days => rotation_days) FROM policies WHERE id = $5`,
          [id, b.assetId, b.username, b.kind, b.policyId, b.isManager, vault.encrypt(secret, secretContext(id))],
        ).then((r) => {
          if (!r.rowCount) throw badRequest('The policy does not exist.');
        });
        await audit.logIn(client, req.user, 'credential.added', `${b.username} on ${asset.name}`, { kind: b.kind, manager: b.isManager });
      })
      .catch(credentialConflict);
    return { id };
  });

  /** Changes the policy or role of an account, or replaces the stored secret after it was changed by hand on the server. */
  app.put('/api/credentials/:id', { config: { access: 'credentials.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const b = parse(z.object({ policyId: uuid, isManager: z.boolean(), secret: secretBody.optional() }), req.body);
    if (rotator.isRunning(id)) throw conflict('This password is being rotated. Try again in a moment.');
    await db
      .tx(async (client) => {
        const row = (
          await client.query('SELECT c.*, a.name AS asset, a.protocol, a.type FROM credentials c JOIN assets a ON a.id = c.asset_id WHERE c.id = $1 FOR UPDATE OF c', [id])
        ).rows[0];
        if (!row) throw notFound('Account');
        if (b.isManager && !managed(row)) throw badRequest('Only Linux and Windows assets use a manager account.');
        await client.query(
          `UPDATE credentials c SET policy_id = p.id, is_manager = $3,
             next_rotation_at = CASE WHEN c.policy_id = p.id THEN c.next_rotation_at ELSE coalesce(c.last_rotated_at, now()) + make_interval(days => p.rotation_days) END
           FROM policies p WHERE c.id = $1 AND p.id = $2`,
          [id, b.policyId, b.isManager],
        ).then((r) => {
          if (!r.rowCount) throw badRequest('The policy does not exist.');
        });
        if (b.secret !== undefined) {
          await client.query('INSERT INTO credential_history (credential_id, secret) VALUES ($1,$2)', [id, row.secret]);
          await client.query("UPDATE credentials SET secret = $2, pending_secret = NULL, rotation_state = 'never', rotation_error = '' WHERE id = $1", [
            id, vault.encrypt(checkSecret(row.kind, b.secret), secretContext(id)),
          ]);
        }
        await audit.logIn(client, req.user, 'credential.changed', `${row.username} on ${row.asset}`, {
          policyChanged: row.policy_id !== b.policyId, manager: b.isManager, secretReplaced: b.secret !== undefined,
        });
      })
      .catch(credentialConflict);
    return { ok: true };
  });

  app.post('/api/credentials/:id/rotate', { config: { access: 'credentials.manage' } }, async (req) => rotator.rotate(parse(idParam, req.params).id, req.user));

  app.post('/api/credentials/:id/test', { config: { access: 'credentials.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const row = await db.one("SELECT c.username || ' on ' || a.name AS label FROM credentials c JOIN assets a ON a.id = c.asset_id WHERE c.id = $1", [id]);
    if (!row) throw notFound('Account');
    const result = await rotator.test(id);
    await audit.log(req.user, 'credential.tested', row.label, { result: result.state });
    return result;
  });

  app.post('/api/credentials/retry-failed', { config: { access: 'credentials.manage' } }, async (req) => {
    const rows = await db.rows("UPDATE credentials SET next_rotation_at = now() WHERE rotation_state IN ('failed', 'uncertain') RETURNING id");
    await audit.log(req.user, 'credential.retry_failed', '', { count: rows.length });
    void rotator.runDue().catch((error) => app.log.error({ err: error }, 'retry failed'));
    return { queued: rows.length };
  });

  app.delete('/api/credentials/:id', { config: { access: 'credentials.manage' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    if (rotator.isRunning(id)) throw conflict('This password is being rotated. Try again in a moment.');
    await db
      .tx(async (client) => {
        const row = (await client.query('DELETE FROM credentials c USING assets a WHERE c.id = $1 AND a.id = c.asset_id RETURNING c.username, a.name AS asset', [id])).rows[0];
        if (!row) throw notFound('Account');
        await audit.logIn(client, req.user, 'credential.removed', `${row.username} on ${row.asset}`);
      })
      .catch((error) => {
        throw isForeignKeyViolation(error) ? conflict('This account has requests or recordings, so it stays for the audit trail.') : error;
      });
    await gateway.endWhere((live) => live.credentialId === id, 'The account was removed', req.user);
    return { ok: true };
  });

  app.get('/api/search', { config: { access: 'assets.view' } }, async (req) => {
    const { q } = parse(z.object({ q: z.string().trim().min(1).max(100) }), req.query);
    return db.rows(
      `SELECT * FROM (
         SELECT 'asset' AS kind, name AS label, address AS hint FROM assets WHERE strpos(lower(name || ' ' || address), lower($1)) > 0
         UNION ALL SELECT 'account', c.username || ' on ' || a.name, p.name || ' policy' FROM credentials c JOIN assets a ON a.id = c.asset_id JOIN policies p ON p.id = c.policy_id
           WHERE strpos(lower(c.username || ' ' || a.name), lower($1)) > 0
         UNION ALL SELECT 'person', u.display_name, r.name FROM users u JOIN roles r ON r.id = u.role_id WHERE $2 AND strpos(lower(u.display_name || ' ' || u.username), lower($1)) > 0
       ) found ORDER BY kind, label LIMIT 12`,
      [q, can(req.user, 'users.manage')],
    );
  });
}
