import { connect as tcpConnect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { glob } from './commands.ts';
import { HostKeyError } from './ssh.ts';

// Web applications open in a browser that runs in a container of its own (see the folder "browser").
// Keyridian asks for one, signs in through it, and hears of every page before it opens.

type Address = { host: string; port: number };

export interface WebTarget {
  web_url: string;
  web_hosts: string[];
  web_user_field: string;
  web_password_field: string;
  web_submit_button: string;
  address: string;
  port: number;
  host_key: string | null;
}

export const isEncrypted = (url: string) => new URL(url).protocol === 'https:';

/** Reads the certificate of a web server, and whether a public authority vouches for it. */
export function scanWeb(address: string, port: number, timeoutMs = 8000): Promise<{ certificate: string; trusted: boolean }> {
  return new Promise((resolve, reject) => {
    // The certificate is judged below: either a public authority or an administrator has to vouch for it.
    const socket = tlsConnect({ host: address, port, servername: /^[\d.]+$|:/.test(address) ? undefined : address, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const certificate = socket.getPeerX509Certificate()?.raw.toString('base64');
      const trusted = socket.authorized;
      socket.destroy();
      certificate ? resolve({ certificate, trusted }) : reject(new Error('The server sent no certificate.'));
    });
    socket.once('timeout', () => socket.destroy(new Error('No reply')));
    socket.once('error', reject);
  });
}

export interface WebAsk {
  id: string;
  /** "page" opens in the window, "action" changes something, "read" is the rest that a page fetches. */
  what: 'page' | 'action' | 'read';
  method: string;
  url: string;
}
export type LoginState = 'ok' | 'failed' | 'no-form';

export interface WebHandlers {
  onAsk: (ask: WebAsk) => void;
  /** The page changed its own address without loading anything, so this is known only afterwards. */
  onMoved: (url: string) => void;
  onLogin: (state: LoginState) => void;
  onRefused: (host: string) => void;
  onClose: () => void;
}

export interface Browser {
  /** Where guacd finds the screen. */
  screen: { host: string; port: number; password: string };
  signIn(): void;
  answer(id: string, ok: boolean): void;
  leave(url: string): void;
  close(): void;
}

const MAX_LINE = 1024 * 1024;

function lines(service: Address, onLine: (message: any) => void, onClose: (error?: Error) => void) {
  const socket = tcpConnect(service);
  let rest = '';
  let failure: Error | undefined;
  socket.setEncoding('utf8');
  socket.setKeepAlive(true, 15_000);
  socket.on('error', (error) => (failure = error));
  socket.on('close', () => onClose(failure));
  socket.on('data', (chunk: string) => {
    rest += chunk;
    if (rest.length > MAX_LINE) return void socket.destroy();
    const whole = rest.split('\n');
    rest = whole.pop()!;
    try {
      for (const line of whole) onLine(JSON.parse(line));
    } catch (error) {
      socket.destroy(error as Error);
    }
  });
  return { send: (message: object) => void (socket.writable && socket.write(`${JSON.stringify(message)}\n`)), close: () => void socket.destroy() };
}

/** Starts a browser for one session. It opens nothing until signIn(). */
export async function openBrowser(service: Address, target: WebTarget, login: { username: string; secret: string }, screen: { width: number; height: number }, handlers: WebHandlers): Promise<Browser> {
  let certificate: string | null = null;
  if (isEncrypted(target.web_url)) {
    const seen = await scanWeb(target.address, target.port);
    if (!seen.trusted) {
      if (!target.host_key) throw new HostKeyError('Confirm the certificate of this asset first.');
      if (seen.certificate !== target.host_key) throw new HostKeyError('The certificate of this server changed. Nothing was sent. Check the server, then confirm the new certificate.');
      certificate = target.host_key;
    }
  }
  return new Promise((resolve, reject) => {
    let ready = false;
    const timer = setTimeout(() => link.close(), 30_000);
    const link = lines(
      service,
      (m) => {
        if (m.t === 'ready') {
          ready = true;
          clearTimeout(timer);
          resolve({
            screen: { host: service.host, port: m.port, password: m.password },
            signIn: () => link.send({ t: 'sign-in' }),
            answer: (id, ok) => link.send({ t: 'answer', id, ok }),
            leave: (url) => link.send({ t: 'leave', url }),
            close: link.close,
          });
        } else if (m.t === 'error') {
          reject(new Error(m.message));
          link.close();
        } else if (m.t === 'ask') handlers.onAsk({ id: m.id, what: m.what, method: m.method, url: m.url });
        else if (m.t === 'moved') handlers.onMoved(m.url);
        else if (m.t === 'login') handlers.onLogin(m.state);
        else if (m.t === 'refused') handlers.onRefused(String(m.host).slice(0, 260));
      },
      (error) => {
        clearTimeout(timer);
        if (ready) handlers.onClose();
        else reject(new Error('The browser service does not answer.', { cause: error }));
      },
    );
    link.send({
      t: 'open', url: target.web_url, hosts: target.web_hosts, username: login.username, password: login.secret, certificate, ...screen,
      fields: { user: target.web_user_field, password: target.web_password_field, submit: target.web_submit_button },
    });
  });
}

/** Asks the service whether it can open browsers. Resolves with what is wrong, or an empty text. */
export const askBrowser = (service: Address, timeoutMs = 5000): Promise<string> =>
  new Promise((resolve, reject) => {
    const timer = setTimeout(() => link.close(), timeoutMs);
    const link = lines(service, (m) => (resolve(m.problem || (m.open >= m.most ? `All ${m.most} browsers are in use.` : '')), link.close()), (error) => {
      clearTimeout(timer);
      reject(error ?? new Error('No reply'));
    });
    link.send({ t: 'ping' });
  });

// Rules and the log

const decoded = (text: string) => {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
};

/** Applications that never load a new page keep their place after the #. Anything else there can be a sign-in token. */
const placeAfterHash = (hash: string) => (/^#!?\//.test(hash) ? hash.split('?')[0] : '');

/** How it reads in the log. What follows the ? is left out, because it can hold tokens and personal data. */
export function describePage(method: string, address: string): string {
  const url = URL.parse(address);
  if (!url || !/^https?:$/.test(url.protocol)) return `${method} ${address.split(/[?#,]/)[0].slice(0, 300)}`;
  return `${method} ${url.origin}${url.pathname}${url.search && '?…'}${placeAfterHash(url.hash)}`.slice(0, 1000);
}

/** Every way to write the same address, so that a rule for /admin also sees /%61dmin and //admin. */
export function readingsOfPage(method: string, address: string): string[] {
  const url = URL.parse(address);
  if (!url) return [`${method} ${address}`];
  const plain = `${url.origin}${url.pathname.replace(/\/{2,}/g, '/')}${url.search}${placeAfterHash(url.hash)}`;
  return [...new Set([`${method} ${address}`, `${method} ${plain}`, `${method} ${decoded(plain)}`])];
}

/** A pattern is a part of the address, such as "/admin/*", with or without a method in front: "DELETE /users". */
export function pageMatches(pattern: string, reading: string): boolean {
  const space = reading.indexOf(' ');
  const [, method, part] = /^(?:(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+)?(.*)$/i.exec(pattern.trim())!;
  if (method && method.toUpperCase() !== reading.slice(0, space)) return false;
  return glob(`*${part.toLowerCase()}*`, reading.slice(space + 1).toLowerCase());
}

const REPEAT_MS = 10_000;
const MOST_PER_PERIOD = 200;

/** Keeps what a page repeats by itself, such as asking for news every second, from filling the log. */
export class PageLog {
  #seen = new Map<string, number>();

  /** What to write down, if anything. A page that opens again counts again. */
  entry(text: string, opens = false, now = Date.now()): string | null {
    for (const [old, at] of this.#seen) if (now - at > REPEAT_MS) this.#seen.delete(old);
    const entry = this.#seen.size < MOST_PER_PERIOD ? text : '(more pages at once than the log takes)';
    if (this.#seen.has(entry) && !(opens && entry === text)) return null;
    this.#seen.set(entry, now);
    return entry;
  }
}
