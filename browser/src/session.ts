import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { access, mkdtemp, rm, writeFile } from 'node:fs/promises';
import type { BlockList } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { Cdp } from './cdp.ts';
import { signInStep } from './login.ts';
import type { Fields, Step } from './login.ts';
import { startProxy } from './proxy.ts';

export interface Order {
  url: string;
  /** Other hosts that pages of this application need. */
  hosts: string[];
  username: string;
  password: string;
  fields: Fields;
  /** The certificate that an administrator confirmed, in base64. Null when public authorities vouch for the server. */
  certificate: string | null;
  width: number;
  height: number;
}

export type Report =
  /** Signing in is over. Until then nobody else gets to use the page. */
  | { t: 'login'; state: 'ok' | 'failed' | 'no-form' }
  /** Waits for allow(). "page" opens in the window, "action" changes something, "read" is the rest that a page fetches. */
  | { t: 'ask'; id: string; what: 'page' | 'action' | 'read'; method: string; url: string }
  /** The page changed its own address, without loading anything. */
  | { t: 'moved'; url: string }
  | { t: 'refused'; host: string }
  | { t: 'end' };

export const CHROMIUM = process.env.KEYRIDIAN_CHROMIUM ?? 'chromium';
const FIRST_DISPLAY = 50;
const FORM_MS = 20_000;
const ANSWER_MS = 15_000;
const STEP_MS = 250;

export const SANDBOX = process.env.KEYRIDIAN_BROWSER_SANDBOX === 'off' ? ['--no-sandbox'] : [];

const displays = new Set<number>();

/** Nothing from the environment of the service, such as proxy settings, gets to the programs. */
const environment = (home: string, more: Record<string, string> = {}) => ({ PATH: process.env.PATH ?? '', LANG: 'C.UTF-8', HOME: home, XDG_CONFIG_HOME: home, XDG_CACHE_HOME: home, ...more });

/** An X11 authority file for any host: without this cookie a program cannot see or control the display. */
function authority(display: number, cookie: Buffer): Buffer {
  const field = (data: Buffer) => Buffer.concat([Buffer.from([data.length >> 8, data.length & 255]), data]);
  return Buffer.concat([Buffer.from([0xff, 0xff]), field(Buffer.alloc(0)), field(Buffer.from(String(display))), field(Buffer.from('MIT-MAGIC-COOKIE-1')), field(cookie)]);
}

async function vncPasswordFile(path: string, password: string): Promise<void> {
  const made = spawn('vncpasswd', ['-f'], { stdio: ['pipe', 'pipe', 'inherit'] });
  made.stdin.end(`${password}\n`);
  const chunks: Buffer[] = [];
  made.stdout.on('data', (chunk) => chunks.push(chunk));
  await once(made, 'close');
  await writeFile(path, Buffer.concat(chunks), { mode: 0o600 });
}

/** One browser on a screen of its own, that signs in to one web application and reports what happens in it. */
export class Session {
  #order: Order;
  #report: (r: Report) => void;
  #home = '';
  #display = 0;
  #children: ChildProcess[] = [];
  #proxy: { port: number; close: () => void } | undefined;
  #cdp!: Cdp;
  #page: { session: string; target: string } | undefined;
  #pages = new Set<string>();
  /** Hosts that pages asked for. The browser itself calls home too, which nobody needs to hear about. */
  #wanted = new Set<string>();
  #refused = new Set<string>();
  #told = new Set<string>();
  #held = new Map<string, string>();
  #closed = false;
  #asked = false;

  constructor(order: Order, report: (r: Report) => void) {
    this.#order = order;
    this.#report = (r) => void (this.#closed || report(r));
  }

  async open(listenOn: string, inner: BlockList): Promise<{ port: number; password: string }> {
    const { url, hosts, width, height, certificate } = this.#order;
    const at = new URL(url);
    for (this.#display = FIRST_DISPLAY; displays.has(this.#display); ) this.#display++;
    displays.add(this.#display);
    this.#home = await mkdtemp(join(tmpdir(), 'keyridian-'));
    const file = (name: string) => join(this.#home, name);
    const password = randomBytes(6).toString('base64url');
    await Promise.all([writeFile(file('xauth'), authority(this.#display, randomBytes(16)), { mode: 0o600 }), vncPasswordFile(file('vnc'), password)]);
    this.#proxy = await startProxy([`${at.hostname}:${at.port || (at.protocol === 'https:' ? 443 : 80)}`, ...hosts], inner, (host) => {
      this.#refused.add(host);
      this.#tell(host);
    });

    const port = 5900 + this.#display;
    const env = environment(this.#home, { DISPLAY: `:${this.#display}`, XAUTHORITY: file('xauth') });
    this.#start('Xvnc', [
      `:${this.#display}`, '-geometry', `${width}x${height}`, '-depth', '24', '-auth', file('xauth'), '-nolisten', 'tcp', '-rfbport', String(port), '-interface', listenOn,
      '-SecurityTypes', 'VncAuth', '-PasswordFile', file('vnc'), '-NeverShared', '-DisconnectClients=0', '-AcceptSetDesktopSize=1', '-AcceptCutText=0', '-SendCutText=0', '-localhost=0',
    ], env);
    const socket = `/tmp/.X11-unix/X${this.#display}`;
    for (let i = 0; !(await access(socket).then(() => true, () => false)); i++) {
      if (i > 100) throw new Error('The screen did not start.');
      await sleep(50);
    }
    this.#start('openbox', ['--config-file', new URL('../openbox.xml', import.meta.url).pathname], env);

    const pin = certificate && createHash('sha256').update(new X509Certificate(Buffer.from(certificate, 'base64')).publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
    const chromium = this.#start(CHROMIUM, [
      ...SANDBOX, `--user-data-dir=${file('profile')}`, '--remote-debugging-pipe', `--proxy-server=http://127.0.0.1:${this.#proxy.port}`, '--proxy-bypass-list=<-loopback>',
      ...(pin ? [`--ignore-certificate-errors-spki-list=${pin}`] : []),
      '--no-first-run', '--no-default-browser-check', '--no-service-autorun', '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-breakpad',
      // A page that was left must not come back with the password still in its form.
      '--disable-features=BackForwardCache,Translate,MediaRouter,OptimizationHints',
      '--password-store=basic', '--disable-gpu', '--window-position=0,0', `--window-size=${width},${height}`, 'about:blank',
    ], env, true);
    this.#cdp = new Cdp(chromium.stdio[3] as Writable, chromium.stdio[4] as Readable, (method, params, session) => this.#hear(method, params, session));
    await this.#cdp.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    for (let i = 0; !this.#page; i++) {
      if (i > 200 || this.#closed) throw new Error('The browser did not start.');
      await sleep(50);
    }
    return { port, password };
  }

  #start(program: string, args: string[], env: Record<string, string>, pipes = false): ChildProcess {
    const child = spawn(program, args, { env, stdio: ['ignore', 'ignore', process.env.KEYRIDIAN_BROWSER_LOG ? 'inherit' : 'ignore', ...(pipes ? (['pipe', 'pipe'] as const) : [])] });
    child.on('error', (error) => {
      console.error(`${program}: ${error.message}`);
      void this.close();
    });
    child.on('exit', () => void this.close());
    this.#children.push(child);
    return child;
  }

  #tell(host: string): void {
    if (!this.#refused.has(host) || !this.#wanted.has(host) || this.#told.has(host) || this.#told.size >= 50) return;
    this.#told.add(host);
    this.#report({ t: 'refused', host });
  }

  #hear(method: string, p: Record<string, any>, session: string): void {
    if (method === 'Target.attachedToTarget') void this.#attached(p.sessionId, p.targetInfo);
    else if (method === 'Target.detachedFromTarget') {
      this.#pages.delete(p.sessionId);
      if (p.sessionId === this.#page?.session) this.#page = undefined;
    } else if (method === 'Fetch.requestPaused') {
      const { method: verb, urlFragment = '' } = p.request as { method: string; urlFragment?: string };
      const url: string = p.request.url + urlFragment;
      const host = URL.parse(url);
      if (host) {
        const name = host.port ? `${host.hostname}:${host.port}` : host.hostname;
        this.#wanted.add(name);
        this.#tell(name);
      }
      const main = p.resourceType === 'Document' && this.#pages.has(session) && p.frameId === this.#targets.get(session);
      if (p.resourceType !== 'Document' && p.resourceType !== 'XHR' && p.resourceType !== 'Fetch' && p.resourceType !== 'Ping') {
        void this.#cdp.send('Fetch.continueRequest', { requestId: p.requestId }, session).catch(() => {});
        return;
      }
      const id = `${session}/${p.requestId}`;
      this.#held.set(id, session);
      this.#report({ t: 'ask', id, what: main ? 'page' : ['GET', 'HEAD', 'OPTIONS'].includes(verb) ? 'read' : 'action', method: verb, url });
    } else if (method === 'Fetch.authRequired') {
      // The sign-in that the browser itself asks for. One try: a second question means that the password was refused.
      const mine = !this.#asked && !!this.#order.password && p.authChallenge.source !== 'Proxy' && p.authChallenge.origin === new URL(this.#order.url).origin;
      this.#asked ||= mine;
      const answer = mine ? { response: 'ProvideCredentials', username: this.#order.username, password: this.#order.password } : { response: 'Default' };
      void this.#cdp.send('Fetch.continueWithAuth', { requestId: p.requestId, authChallengeResponse: answer }, session).catch(() => {});
    } else if (method === 'Page.navigatedWithinDocument' && this.#pages.has(session) && p.frameId === this.#targets.get(session)) {
      this.#report({ t: 'moved', url: p.url });
    }
  }

  #targets = new Map<string, string>();

  async #attached(session: string, info: { type: string; targetId: string }): Promise<void> {
    const send = (method: string, params = {}) => this.#cdp.send(method, params, session);
    const optional = (method: string, params = {}) => send(method, params).catch(() => {});
    this.#targets.set(session, info.targetId);
    if (info.type === 'page') this.#pages.add(session);
    try {
      // Nothing in the new page runs before this is in place. All requests come by, because the names of refused hosts help an administrator.
      if (info.type === 'page' || info.type === 'iframe') {
        await send('Fetch.enable', { patterns: [{ urlPattern: '*' }], handleAuthRequests: true });
        await send('Page.enable');
        await optional('Network.enable', { maxTotalBufferSize: 0, maxResourceBufferSize: 0 });
        await optional('Network.setBypassServiceWorker', { bypass: true });
        await optional('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
      } else await optional('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
      await optional('Runtime.runIfWaitingForDebugger');
      if (info.type === 'page') this.#page ??= { session, target: info.targetId };
    } catch (error) {
      // A page that cannot be followed must not stay open.
      if (info.type === 'page' && !this.#closed) {
        console.error('a page could not be followed:', (error as Error).message);
        void this.close();
      }
    }
  }

  /** The answer to an "ask". Without it, the request waits. */
  allow(id: string, ok: boolean): void {
    const session = this.#held.get(id);
    if (session === undefined) return;
    this.#held.delete(id);
    const requestId = id.slice(session.length + 1);
    void (ok
      ? this.#cdp.send('Fetch.continueRequest', { requestId }, session)
      // "Aborted" leaves the page that is open as it is.
      : this.#cdp.send('Fetch.failRequest', { requestId, errorReason: 'Aborted' }, session)
    ).catch(() => {});
  }

  /** Leaves a page that a rule forbids, when it could only be seen after it had opened. */
  async leave(url: string): Promise<void> {
    for (const session of this.#pages) {
      const history = await this.#cdp.send('Page.getNavigationHistory', {}, session).catch(() => null);
      if (history?.entries[history.currentIndex]?.url !== url) continue;
      const before = history.entries.slice(0, history.currentIndex).findLast((e: { url: string }) => e.url !== url && e.url !== 'about:blank');
      if (before) await this.#cdp.send('Page.navigateToHistoryEntry', { entryId: before.id }, session).catch(() => {});
      else await this.#cdp.send('Page.navigate', { url: 'about:blank' }, session).catch(() => {});
    }
  }

  async signIn(): Promise<void> {
    let state: 'ok' | 'failed' | 'no-form' = 'failed';
    try {
      const { errorText } = await this.#cdp.send('Page.navigate', { url: this.#order.url }, this.#page!.session);
      if (errorText) state = 'no-form';
      else state = await this.#fill();
    } catch {
      // Released all the same: the person sees what the page says.
    }
    this.#order.password = '';
    this.#order.username = '';
    if (state !== 'no-form' && this.#page) await this.#cdp.send('Page.resetNavigationHistory', {}, this.#page.session).catch(() => {});
    this.#report({ t: 'login', state });
  }

  async #step(act: 'look' | 'fill' | 'check' | 'clear'): Promise<Step> {
    const { session, target } = this.#page!;
    const { url, username, password, fields } = this.#order;
    // The page may move on between any two calls.
    try {
      const { frameTree } = await this.#cdp.send('Page.getFrameTree', {}, session);
      // A sign-in that starts encrypted never goes on without encryption.
      if (new URL(url).protocol === 'https:' && !frameTree.frame.url.startsWith('https:')) return 'loading';
      const { executionContextId } = await this.#cdp.send('Page.createIsolatedWorld', { frameId: target, worldName: 'keyridian' }, session);
      const { result } = await this.#cdp.send('Runtime.callFunctionOn', {
        functionDeclaration: signInStep.toString(), executionContextId, returnByValue: true,
        arguments: [act === 'fill' ? username : '', act === 'fill' || act === 'clear' ? password : '', fields, act].map((value) => ({ value })),
      }, session);
      return result.value ?? 'loading';
    } catch (error) {
      if (this.#closed || !this.#page) throw error;
      return 'loading';
    }
  }

  async #fill(): Promise<'ok' | 'failed' | 'no-form'> {
    let userSent = 0;
    let steady = 0;
    for (const end = Date.now() + FORM_MS; Date.now() < end; await sleep(STEP_MS)) {
      const seen = await this.#step('look');
      // Scripts often take over a form just after it shows.
      steady = seen === 'ready' ? steady + 1 : 0;
      if (this.#asked && seen === 'none') return 'ok';
      if (steady < 3) continue;
      if (userSent && Date.now() - userSent < 3000) {
        // Waiting for the password field, which some applications show on a second page.
        if ((await this.#step('check')) === 'gone') continue;
      }
      const did = await this.#step('fill');
      if (did === 'user-sent') userSent = Date.now();
      if (did === 'sent') return this.#answered();
    }
    return userSent ? 'failed' : 'no-form';
  }

  async #answered(): Promise<'ok' | 'failed'> {
    let gone = 0;
    let again = 0;
    for (const end = Date.now() + ANSWER_MS; Date.now() < end; ) {
      await sleep(STEP_MS);
      const seen = await this.#step('check');
      gone = seen === 'gone' ? gone + 1 : 0;
      again = seen === 'again' ? again + 1 : 0;
      if (gone >= 3) return 'ok';
      if (again >= 3) break;
    }
    // Otherwise the person could make the page show what is still in the field.
    for (let i = 0; !this.#closed && (await this.#step('clear')) !== 'none'; i++) {
      if (i > 20) await this.close();
      await sleep(STEP_MS);
    }
    return 'failed';
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#report({ t: 'end' });
    this.#closed = true;
    this.#proxy?.close();
    // Chromium first: it writes to its folder until it is gone.
    await Promise.all(
      this.#children.reverse().map(async (child) => {
        if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
        const gone = once(child, 'exit');
        child.kill('SIGTERM');
        const kill = setTimeout(() => child.kill('SIGKILL'), 1500);
        await gone;
        clearTimeout(kill);
      }),
    );
    displays.delete(this.#display);
    if (this.#home) await rm(this.#home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch((error) => console.error('could not clean up:', error.message));
  }
}
