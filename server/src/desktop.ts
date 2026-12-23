import { createHash } from 'node:crypto';
import { connect as tcpConnect } from 'node:net';
import type { Socket } from 'node:net';
import { StringDecoder } from 'node:string_decoder';
import { connect as tlsConnect } from 'node:tls';
import { HostKeyError } from './ssh.ts';

// The Guacamole protocol: "4.size,4.1024,3.768;". Lengths count code points.

const codePoints = (s: string) => (/[\ud800-\udbff]/.test(s) ? [...s].length : s.length);
export const instruction = (...elements: (string | number)[]) => `${elements.map((e) => `${codePoints(String(e))}.${e}`).join(',')};`;

/** Cuts a stream into whole instructions. Only small ones come back parsed; pictures are passed through as text. */
export class Framer {
  #rest = '';
  /** Where to go on reading in #rest, so that a large instruction is not read again from its start with every chunk. */
  #at = 0;
  #elements: string[] = [];
  #limit: number;

  constructor(limit = 32 * 1024 * 1024) {
    this.#limit = limit;
  }

  /** Returns the whole instructions. One for which `each` returns false is left out. */
  push(text: string, each?: (elements: string[]) => unknown): string {
    this.#rest += text;
    let whole = '';
    let from = 0;
    let done = 0;
    for (;;) {
      const dot = this.#rest.indexOf('.', this.#at);
      if (dot < 0) {
        if (this.#rest.length - this.#at > 10) throw new Error('Not a Guacamole instruction.');
        break;
      }
      const digits = this.#rest.slice(this.#at, dot);
      if (!/^\d{1,9}$/.test(digits)) throw new Error('Not a Guacamole instruction.');
      const length = Number(digits);
      if (length > this.#limit) throw new Error('This instruction is too long.');
      let end = dot + 1 + length;
      if (this.#rest.length <= end) break;
      let value = this.#rest.slice(dot + 1, end);
      if (/[\ud800-\udfff]/.test(value)) {
        for (let short = length - codePoints(value); short > 0; short = length - codePoints(value)) {
          end += short;
          value = this.#rest.slice(dot + 1, end);
          if (this.#rest.length <= end) break;
        }
        if (/[\ud800-\udbff]$/.test(value)) value = this.#rest.slice(dot + 1, ++end);
        if (this.#rest.length <= end) break;
      }
      const mark = this.#rest[end];
      if (mark !== ',' && mark !== ';') throw new Error('Not a Guacamole instruction.');
      this.#elements.push(value);
      this.#at = end + 1;
      if (mark === ';') {
        const keep = each?.(this.#elements) !== false;
        this.#elements = [];
        if (!keep) {
          whole += this.#rest.slice(from, done);
          from = this.#at;
        }
        done = this.#at;
      }
    }
    whole += this.#rest.slice(from, done);
    this.#rest = this.#rest.slice(done);
    this.#at -= done;
    return whole;
  }
}

/**
 * Puts recorded events on the clock of the recording. guacd stamps pictures with its own
 * clock and stays silent while nothing moves, so a player would run ahead of the session.
 */
export class Timeline {
  #framer = new Framer();

  at(ms: number, text: string): string {
    let moment = false;
    const rest = this.#framer.push(text, ([opcode]) => {
      moment ||= opcode === 'sync' || opcode === 'mouse';
      return opcode !== 'sync';
    });
    return moment ? rest + instruction('sync', Math.round(ms)) : rest;
  }
}

// What an RDP server says about itself before anyone signs in

export interface RdpServer {
  /** Certificate in base64. It takes the place that a host key has with SSH. */
  certificate: string;
  security: 'nla' | 'tls';
}

/** Asks for TLS, and reads the certificate. Servers that only offer the old RDP encryption are refused, because nothing proves who they are. */
export function scanRdp(address: string, port: number, timeoutMs = 8000): Promise<RdpServer> {
  return new Promise((resolve, reject) => {
    const socket = tcpConnect({ host: address, port });
    const timer = setTimeout(() => fail(new Error('No reply')), timeoutMs);
    const fail = (error: Error) => {
      clearTimeout(timer);
      socket.destroy();
      reject(error);
    };
    socket.on('error', fail);
    socket.on('close', () => fail(new Error('The server closed the connection.')));
    socket.once('connect', () => {
      // An X.224 connection request that offers TLS (1) and NLA (2).
      socket.write(Buffer.from([3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]));
    });
    let reply = Buffer.alloc(0);
    socket.on('data', function read(chunk: Buffer) {
      reply = Buffer.concat([reply, chunk]);
      if (reply.length < 4) return;
      if (reply[0] !== 3) return fail(new Error('This does not answer like an RDP server.'));
      const length = reply.readUInt16BE(2);
      if (reply.length < length) return;
      socket.off('data', read);
      const chosen = length >= 19 && reply[11] === 2 ? reply.readUInt32LE(15) : 0;
      if (chosen !== 1 && chosen !== 2) return fail(new Error('This RDP server does not offer TLS or NLA. Turn on Network Level Authentication on it.'));
      // The certificate is checked against the one an administrator confirmed, not against public authorities.
      const tls = tlsConnect({ socket, rejectUnauthorized: false, minVersion: 'TLSv1.2' }, () => {
        const certificate = tls.getPeerX509Certificate()?.raw.toString('base64');
        if (!certificate) return fail(new Error('The server sent no certificate.'));
        clearTimeout(timer);
        resolve({ certificate, security: chosen === 2 ? 'nla' : 'tls' });
        socket.destroy();
      });
      tls.on('error', fail);
    });
  });
}

// Sessions through guacd, the part of Apache Guacamole that speaks RDP

export interface Screen {
  width: number;
  height: number;
}
const clamp = (value: unknown, low: number, high: number, usual: number) => Math.min(high, Math.max(low, Math.trunc(Number(value)) || usual)) & ~1;
export const clampScreen = (width: unknown, height: unknown): Screen => ({ width: clamp(width, 640, 3840, 1280), height: clamp(height, 480, 2160, 800) });

/** What a browser may send. Everything else is dropped: "argv", for one, could change the server or the account. */
const INPUT = new Set(['key', 'mouse', 'touch', 'size']);
const UPKEEP = new Set(['sync', 'nop', 'ack']);

/** Keeps the instructions that are allowed. Returns null when the text is not made of whole instructions. */
export function filterInput(text: string, locked: boolean): { keep: string; active: boolean; mouse: string } | null {
  let keep = '';
  let active = false;
  let mouse = '';
  let bad = false;
  try {
    const framer = new Framer(1024);
    const whole = framer.push(text, (elements) => {
      const [opcode, ...values] = elements;
      if (values.some((v) => !/^-?[\w.]{0,40}$/.test(v))) return void (bad = true);
      if (!UPKEEP.has(opcode) && (locked || !INPUT.has(opcode))) return;
      if (opcode === 'size') {
        const { width, height } = clampScreen(values[0], values[1]);
        keep += instruction('size', width, height);
        return;
      }
      const line = instruction(...elements);
      keep += line;
      if (opcode === 'mouse') mouse = instruction('mouse', values[0] ?? 0, values[1] ?? 0);
      if (INPUT.has(opcode)) active = true;
    });
    if (whole.length !== text.length) return null;
  } catch {
    return null;
  }
  return bad ? null : { keep, active, mouse };
}

const FAILURES: Record<string, string> = {
  514: 'The server did not answer in time',
  519: 'The server could not be reached, or it refused this username and password',
  520: 'The server is not available',
  521: 'Someone else signed in to this account',
  522: 'The server ended the session because of its own time limit',
  523: 'The server closed the session',
  769: 'The server refused this username and password',
  771: 'The server does not let this account sign in remotely',
};

export interface Desktop {
  /** guacd's name for this connection. Watchers join with it. */
  id: string;
  write(text: string): void;
  /** Sends a line to Windows Guard inside the session. */
  tell(line: string): void;
  pause(): void;
  resume(): void;
  close(): void;
}

interface Handlers {
  /** Whole instructions only. */
  onData: (text: string) => void;
  onClose: (reason: string) => void;
  /** A line from Windows Guard inside the session. */
  onGuard?: (line: string) => void;
}

/** Name of the channel through the RDP connection that Windows Guard uses. RDP allows 7 characters. */
const GUARD_CHANNEL = 'KRGUARD';
/** Number of our stream to the guard. Browsers may not open streams, so none of them is in the way. */
const TO_GUARD = '1';
const MAX_GUARD_DATA = 16 * 1024;

function talk(guacd: { host: string; port: number }, target: string, screen: Screen, values: (name: string) => string, handlers: Handlers): Promise<Desktop> {
  return new Promise((resolve, reject) => {
    const socket: Socket = tcpConnect(guacd);
    const decoder = new StringDecoder('utf8');
    const framer = new Framer();
    /** guacd's name for the connection, once it accepted the settings. */
    let id = '';
    /** True once the server let us in: only then does guacd know the size of the desktop. */
    let open = false;
    let failure = '';
    let timer = setTimeout(() => socket.destroy(new Error('no answer')), 15_000);
    const finish = (error?: Error) => {
      clearTimeout(timer);
      if (open) handlers.onClose(failure || 'The server closed the session');
      else if (id) reject(new Error(`${failure || 'The server did not open a desktop in time'}.`));
      else reject(new Error('The desktop gateway (guacd) does not answer.', { cause: error }));
    };
    let fromGuard = '';
    let told = false;
    const start = () => {
      open = true;
      clearTimeout(timer);
      resolve({
        id,
        write: (out) => void (socket.writable && socket.write(out)),
        tell: (line) => {
          if (!socket.writable) return;
          if (!told) socket.write(instruction('pipe', TO_GUARD, 'application/octet-stream', GUARD_CHANNEL));
          told = true;
          socket.write(instruction('blob', TO_GUARD, Buffer.from(line).toString('base64')));
        },
        pause: () => socket.pause(),
        resume: () => socket.resume(),
        close: () => {
          if (socket.writable) socket.end(instruction('disconnect'));
          setTimeout(() => socket.destroy(), 1000).unref();
        },
      });
    };
    let last: Error | undefined;
    socket.setNoDelay(true);
    socket.on('error', (error) => (last = error));
    socket.on('close', () => finish(last));
    socket.on('connect', () => socket.write(instruction('select', target)));
    socket.on('data', (chunk) => {
      let text: string;
      try {
        text = framer.push(decoder.write(chunk), (elements) => {
          if (elements[0] === 'error') {
            failure = FAILURES[elements[2]] ?? (open ? 'The connection to the server was lost' : 'The server refused or dropped the connection. The stored password may be wrong, or the account may not sign in remotely');
            // guacd waits for the browser to hang up first.
            socket.end();
          }
          if (id) {
            const [opcode, stream, , name] = elements;
            if (!open && (opcode === 'size' || opcode === 'img')) start();
            // The guard talks to Keyridian only: neither browsers nor the recording get to see it.
            if (opcode === 'pipe' && name === GUARD_CHANNEL) fromGuard = stream;
            else if (opcode === 'ack' && stream === TO_GUARD) return false;
            else if (!fromGuard || stream !== fromGuard || (opcode !== 'blob' && opcode !== 'end')) return;
            else if (opcode === 'end') fromGuard = '';
            else if (elements[2].length <= MAX_GUARD_DATA) {
              for (const line of Buffer.from(elements[2], 'base64').toString().split('\n')) if (line) handlers.onGuard?.(line);
            }
            return false;
          }
          if (elements[0] === 'args') {
            socket.write(
              instruction('size', screen.width, screen.height, 96) + instruction('audio') + instruction('video') +
                instruction('image', 'image/png', 'image/jpeg', 'image/webp') +
                // The first argument is the protocol version, which is sent back as it came.
                instruction('connect', ...elements.slice(1).map((name) => (name.startsWith('VERSION_') ? name : values(name)))),
            );
          } else if (elements[0] === 'ready') {
            id = elements[1];
            clearTimeout(timer);
            timer = setTimeout(() => socket.destroy(), 30_000);
          }
          return false;
        });
      } catch (error) {
        return void socket.destroy(error as Error);
      }
      if (text) handlers.onData(text);
    });
  });
}

export async function openDesktop(
  guacd: { host: string; port: number }, target: { address: string; port: number; host_key: string | null }, login: { username: string; secret: string }, screen: Screen,
  /** The folder, as guacd knows it, that the desktop sees as a drive. */
  drive: string | null, handlers: Handlers,
): Promise<Desktop> {
  if (!target.host_key) throw new HostKeyError('Confirm the certificate of this asset first.');
  const server = await scanRdp(target.address, target.port);
  if (server.certificate !== target.host_key) throw new HostKeyError('The certificate of this server changed. Nothing was sent. Check the server, then confirm the new certificate.');
  const at = login.username.indexOf('\\');
  const print = createHash('sha256').update(Buffer.from(target.host_key, 'base64')).digest('hex').replace(/..(?=.)/g, '$&:');
  const settings: Record<string, string | number> = {
    hostname: target.address,
    port: target.port,
    username: login.username.slice(at + 1),
    // ".\name" is the usual way to write a local account.
    domain: at > 0 && !login.username.startsWith('.\\') ? login.username.slice(0, at) : '',
    password: login.secret,
    // The kind the server just chose, never "any": that could fall back to encryption without a certificate.
    security: server.security,
    'cert-fingerprints': `sha256:${print}`,
    'client-name': 'Keyridian',
    'resize-method': 'display-update',
    'disable-audio': 'true',
    // Next to the picture, only the drive for files goes in and out: no clipboard and no printers.
    'disable-copy': 'true',
    'disable-paste': 'true',
    // Files go through Keyridian, which logs them, and never straight from guacd to a browser.
    ...(drive && { 'enable-drive': 'true', 'drive-name': 'Files', 'drive-path': drive }),
    'disable-download': 'true',
    'disable-upload': 'true',
    'enable-font-smoothing': 'true',
    'static-channels': GUARD_CHANNEL,
  };
  return talk(guacd, 'rdp', screen, (name) => String(settings[name] ?? ''), handlers);
}

/** The screen of a browser that runs next to Keyridian. */
export const openScreen = (guacd: { host: string; port: number }, at: { host: string; port: number; password: string }, screen: Screen, handlers: Handlers): Promise<Desktop> => {
  const settings: Record<string, string> = { hostname: at.host, port: String(at.port), password: at.password, 'disable-copy': 'true', 'disable-paste': 'true', 'disable-audio': 'true' };
  return talk(guacd, 'vnc', screen, (name) => settings[name] ?? '', handlers);
};

/** A second, read-only view of a session that is already open. */
export const joinDesktop = (guacd: { host: string; port: number }, id: string, handlers: Handlers): Promise<Desktop> =>
  talk(guacd, id, { width: 1280, height: 800 }, (name) => (name === 'read-only' ? 'true' : ''), handlers);

export function pingGuacd(guacd: { host: string; port: number }, timeoutMs = 5000): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = tcpConnect({ ...guacd, timeout: timeoutMs });
    socket.once('connect', () => (socket.destroy(), resolve()));
    socket.once('timeout', () => (socket.destroy(), reject(new Error('No reply'))));
    socket.once('error', reject);
  });
}
