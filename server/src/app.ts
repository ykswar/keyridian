import cookie from '@fastify/cookie';
import rateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import websocket from '@fastify/websocket';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { existsSync } from 'node:fs';
import { Access } from './access.ts';
import { Audit } from './audit.ts';
import { guard, Logins } from './auth.ts';
import { CommandRules } from './commands.ts';
import type { Config } from './config.ts';
import type { Context } from './context.ts';
import { Vault } from './crypto.ts';
import { Db } from './db.ts';
import { HttpError } from './errors.ts';
import { clearExchange } from './files.ts';
import { Gateway } from './gateway.ts';
import { Health } from './health.ts';
import { RecordingStore } from './recorder.ts';
import { Rotator } from './rotation.ts';
import { authRoutes } from './routes/auth.ts';
import { controlRoutes } from './routes/control.ts';
import { fileRoutes } from './routes/files.ts';
import { insightRoutes } from './routes/insight.ts';
import { inventoryRoutes } from './routes/inventory.ts';
import { recordRoutes } from './routes/records.ts';
import { reportRoutes } from './routes/reports.ts';
import { requestRoutes } from './routes/requests.ts';
import { closeOrphans, startScheduler } from './scheduler.ts';
import { SettingsStore } from './settings.ts';

const CSP = [
  "default-src 'self'",
  // xterm.js sets styles on its rows, and React writes style attributes.
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

export async function buildApp(config: Config): Promise<{ app: FastifyInstance; ctx: Context }> {
  const app = Fastify({
    trustProxy: config.trustProxy,
    bodyLimit: 256 * 1024,
    logger: { level: config.logLevel, serializers: { req: (req) => ({ method: req.method, url: req.url?.split('?')[0], ip: req.ip }) } },
  });

  const db = new Db(config.databaseUrl);
  db.pool.on('error', (error) => app.log.error({ err: error }, 'database connection lost'));
  await db.migrate();
  const vault = new Vault(config.masterKey);
  // Every entry also goes to the process log, so it can be shipped to another system.
  const audit = new Audit(db, vault, (entry) => app.log.info({ audit: entry }, 'audit'));
  const settings = new SettingsStore(db);
  await settings.load();
  const store = new RecordingStore(config.dataDir);
  const health = new Health(db, vault, audit, store, config);
  await health.checkMasterKey();
  const rotator = new Rotator(db, vault, audit, app.log);
  const rules = new CommandRules(db);
  await rules.load();
  const gateway = new Gateway({ rules, guacd: config.guacd, browser: config.browser, exchange: config.exchange, db, vault, audit, store, settings, log: app.log });
  const access = new Access(db, audit, gateway, settings);
  const logins = new Logins(db, settings, config);
  const ctx: Context = { config, db, vault, audit, settings, logins, store, rules, rotator, gateway, health, access };
  await closeOrphans(db, audit, store);
  if (config.exchange) await clearExchange(config.exchange).catch((error) => app.log.error({ err: error }, 'the folder for files cannot be used'));

  app.setErrorHandler((error: Error & { statusCode?: number }, req, reply) => {
    if (error instanceof HttpError) return reply.code(error.status).send({ code: error.code, message: error.message });
    const status = error.statusCode ?? 500;
    if (status >= 500) req.log.error({ err: error }, 'request failed');
    return reply.code(status).send({ code: status === 429 ? 'slow_down' : 'error', message: status === 429 ? 'Too many attempts. Wait a minute and try again.' : status < 500 ? error.message : 'Something went wrong on the server.' });
  });

  app.addHook('onSend', async (req, reply) => {
    reply.header('content-security-policy', CSP).header('x-content-type-options', 'nosniff').header('referrer-policy', 'no-referrer').header('x-frame-options', 'DENY');
    if (config.secureCookies) reply.header('strict-transport-security', 'max-age=31536000');
    if (req.url.startsWith('/api/') && !reply.hasHeader('cache-control')) reply.header('cache-control', 'no-store');
  });

  await app.register(cookie);
  await app.register(rateLimit, { max: 3000, timeWindow: '1 minute' });
  await app.register(websocket, { options: { maxPayload: 256 * 1024 } });
  guard(app, logins, settings, config);

  app.get('/healthz', async () => {
    await db.pool.query('SELECT 1');
    return { ok: true };
  });
  await app.register(async (api) => {
    await authRoutes(api, ctx);
    await requestRoutes(api, ctx);
    await recordRoutes(api, ctx);
    await inventoryRoutes(api, ctx);
    await controlRoutes(api, ctx);
    await insightRoutes(api, ctx);
    await reportRoutes(api, ctx);
    await api.register((files) => fileRoutes(files, ctx));
  });

  const hasWeb = existsSync(config.webDir);
  if (hasWeb) await app.register(fastifyStatic, { root: config.webDir });
  app.setNotFoundHandler((req, reply) => {
    if (hasWeb && req.method === 'GET' && !req.url.startsWith('/api/')) return reply.sendFile('index.html');
    return reply.code(404).send({ code: 'not_found', message: 'Not found.' });
  });

  const stop = startScheduler({ db, audit, access, gateway, rotator, health, store, settings, log: app.log });
  app.addHook('preClose', async () => {
    stop();
    await gateway.endWhere(() => true, 'Keyridian is restarting');
  });
  app.addHook('onClose', async () => {
    await db.pool.end();
  });
  return { app, ctx };
}
