import { randomBytes } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import pg from 'pg';
import WebSocket from 'ws';
import { buildApp } from '../src/app.ts';
import type { Config } from '../src/config.ts';
import { Framer, instruction } from '../src/desktop.ts';

const ADMIN_URL = process.env.TEST_DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/postgres';

export async function adminQuery(sql: string): Promise<pg.QueryResult> {
  const client = new pg.Client(ADMIN_URL);
  await client.connect();
  try {
    return await client.query(sql);
  } finally {
    await client.end();
  }
}

export const pgTarget = () => {
  const url = new URL(ADMIN_URL);
  return { address: url.hostname, port: Number(url.port || 5432) };
};

export async function startServer(overrides: Partial<Config> = {}) {
  let databaseUrl = overrides.databaseUrl;
  if (!databaseUrl) {
    const name = `keyridian_test_${randomBytes(5).toString('hex')}`;
    await adminQuery(`CREATE DATABASE ${name}`);
    const url = new URL(ADMIN_URL);
    url.pathname = `/${name}`;
    databaseUrl = url.href;
  }
  // A folder of its own, because a start clears what is in there.
  const dir = mkdtempSync(join(process.env.TEST_EXCHANGE ?? tmpdir(), 'keyridian-files-'));
  const config: Config = {
    databaseUrl,
    masterKey: randomBytes(32),
    setupToken: 'setup-token-for-tests',
    publicOrigin: 'http://localhost',
    secureCookies: false,
    dataDir: mkdtempSync(join(tmpdir(), 'keyridian-')),
    webDir: '/nonexistent',
    host: '127.0.0.1',
    port: 0,
    trustProxy: true, // Lets each test client have its own address, so the login rate limit does not mix them.
    logLevel: 'silent',
    guacd: process.env.TEST_GUACD ? { host: '127.0.0.1', port: Number(process.env.TEST_GUACD) } : null,
    browser: process.env.TEST_BROWSER ? { host: '127.0.0.1', port: Number(process.env.TEST_BROWSER) } : null,
    exchange: { dir, guacd: process.env.TEST_GUACD_EXCHANGE ? `${process.env.TEST_GUACD_EXCHANGE}/${basename(dir)}` : dir },
    ...overrides,
  };
  const { app, ctx } = await buildApp(config);
  await app.listen({ host: '127.0.0.1', port: 0 });
  const base = `127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  return { app, ctx, config, base, client: () => new Client(base) };
}

let nextIp = 1;

export class Client {
  base: string;
  cookie = '';
  ip = `10.9.${nextIp >> 8}.${nextIp++ & 255}`;

  constructor(base: string) {
    this.base = base;
  }

  async call(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<{ status: number; body: any }> {
    const res = await fetch(`http://${this.base}${path}`, {
      method,
      headers: {
        'x-forwarded-for': this.ip,
        ...(this.cookie && { cookie: this.cookie }),
        ...(method !== 'GET' && { 'x-keyridian': '1' }),
        ...(body !== undefined && { 'content-type': 'application/json' }),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const set = res.headers.getSetCookie()[0];
    if (set) this.cookie = set.split(';')[0];
    const raw = await res.text();
    return { status: res.status, body: res.headers.get('content-type')?.includes('json') ? JSON.parse(raw) : raw };
  }

  /** Like call(), but fails the test on any error status. */
  async ok(method: string, path: string, body?: unknown): Promise<any> {
    const res = await this.call(method, path, body);
    if (res.status >= 400) throw new Error(`${method} ${path}: ${res.status} ${JSON.stringify(res.body)}`);
    return res.body;
  }

  /** Uploads to a live session, as the files panel does. */
  async upload(session: string, folder: string, name: string, data: string | Buffer, replace = false): Promise<{ status: number; body: any }> {
    const res = await fetch(`http://${this.base}/api/sessions/${session}/files/content?${new URLSearchParams({ folder, name, replace: replace ? '1' : '0' })}`, {
      method: 'PUT', headers: { cookie: this.cookie, 'x-forwarded-for': this.ip, 'x-keyridian': '1', 'content-type': 'application/octet-stream' }, body: data as any,
    });
    return { status: res.status, body: await res.json() };
  }

  files = (session: string, path = '') => this.ok('GET', `/api/sessions/${session}/files?${new URLSearchParams({ path })}`);
  download = (session: string, path: string) => this.call('GET', `/api/sessions/${session}/files/content?${new URLSearchParams({ path })}`);

  async setup(): Promise<this> {
    await this.ok('POST', '/api/auth/setup', { token: 'setup-token-for-tests', username: 'admin', name: 'Ada Admin', password: 'correct horse battery' });
    return this;
  }

  /** Onboards an asset on one of the built-in archetypes. */
  async asset(archetype: string, body: object): Promise<{ id: string }> {
    const archetypes = await this.ok('GET', '/api/archetypes');
    return this.ok('POST', '/api/assets', { archetypeId: archetypes.find((t: any) => t.name === archetype).id, ...body });
  }

  socket(path: string, origin = 'http://localhost'): Socket {
    return new Socket(new WebSocket(`ws://${this.base}${path}`, { headers: { cookie: this.cookie, origin, 'x-forwarded-for': this.ip } }));
  }
}

export class Socket {
  ws: WebSocket;
  messages: any[] = [];
  output = '';
  status = 0;

  constructor(ws: WebSocket) {
    this.ws = ws;
    ws.on('message', (raw) => {
      const message = JSON.parse(raw.toString());
      this.messages.push(message);
      if (message.t === 'o') this.output += message.d;
    });
    ws.on('unexpected-response', (_req, res) => (this.status = res.statusCode ?? 0));
    ws.on('error', () => {});
  }

  type(text: string): void {
    this.ws.send(JSON.stringify({ t: 'i', d: text }));
  }

  get ended(): string | undefined {
    return this.messages.find((m) => m.t === 'end')?.reason;
  }

  get ready(): { id: string; files: 'drive' | 'server' | null } | undefined {
    return this.messages.find((m) => m.t === 'ready');
  }
}

/** Answers as the browser does, because guacd drops people who stay silent. */
export const stayAlive = (socket: Socket) => {
  const framer = new Framer();
  let at = 0;
  const timer = setInterval(() => {
    framer.push(socket.output.slice(at), (e) => e[0] === 'sync' && socket.type(instruction('sync', e[1])));
    at = socket.output.length;
  }, 50);
  const nop = setInterval(() => socket.type(instruction('nop')), 5000);
  socket.ws.on('close', () => (clearInterval(timer), clearInterval(nop)));
};

export async function until<T>(check: () => T | Promise<T>, what: string, ms = 12000): Promise<NonNullable<T>> {
  const end = Date.now() + ms;
  for (;;) {
    const value = await check();
    if (value) return value as NonNullable<T>;
    if (Date.now() > end) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** Creates a person, signs them in and walks them through the forced password change. */
export async function addPerson(server: { client: () => Client }, admin: Client, username: string, role: string): Promise<{ id: string; client: Client; password: string }> {
  const { roles } = await admin.ok('GET', '/api/roles');
  const made = await admin.ok('POST', '/api/users', { username, name: `${username} person`, roleId: roles.find((r: any) => r.name === role).id });
  const client = server.client();
  await client.ok('POST', '/api/auth/login', { username, password: made.temporaryPassword });
  const password = `${username}-password-123`;
  await client.ok('POST', '/api/auth/password', { current: made.temporaryPassword, next: password });
  return { id: made.id, client, password };
}
