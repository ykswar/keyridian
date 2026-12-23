import { execFile } from 'node:child_process';
import { lookup } from 'node:dns/promises';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { innerAddresses } from './proxy.ts';
import { CHROMIUM, SANDBOX, Session } from './session.ts';

// Opens browsers for Keyridian. Each connection is one session: closing it closes the browser.
// Like guacd, this service has no sign-in of its own, so only Keyridian may be able to reach it.

const at = new URL(`tcp://${process.env.KEYRIDIAN_BROWSER_LISTEN ?? '127.0.0.1:4823'}`);
const MOST = Number(process.env.KEYRIDIAN_BROWSER_MAX ?? 10);
const MAX_LINE = 256 * 1024;
const { address } = await lookup(at.hostname);
const inner = innerAddresses(address);
let open = 0;

/** Says in plain words why no browser can start, before someone needs one. */
async function tryChromium(): Promise<string> {
  const home = await mkdtemp(join(tmpdir(), 'keyridian-try-'));
  try {
    await promisify(execFile)(CHROMIUM, [...SANDBOX, '--headless', '--disable-gpu', '--no-first-run', `--user-data-dir=${home}`, '--dump-dom', 'about:blank'], { timeout: 30_000, env: { PATH: process.env.PATH, HOME: home } });
    return '';
  } catch (error) {
    const { stderr = '', message } = error as { stderr?: string; message: string };
    console.error(stderr || message);
    return /sandbox|namespace/i.test(stderr) ? 'Chromium cannot start its sandbox on this server. See "Web applications" in deploy/README.md.' : 'Chromium does not start. See the log of the browser container.';
  } finally {
    await rm(home, { recursive: true, force: true }).catch(() => {});
  }
}
const problem = tryChromium();

const server = createServer((socket) => {
  const send = (message: object) => void (socket.writable && socket.write(`${JSON.stringify(message)}\n`));
  let session: Session | undefined;
  const obey = async (m: any) => {
    if (m.t === 'ping') return send({ t: 'pong', problem: await problem, open, most: MOST });
    if (m.t === 'open' && !session) {
      if (await problem) return send({ t: 'error', message: await problem });
      if (open >= MOST) return send({ t: 'error', message: `There are ${MOST} browser sessions already, which is the most this server allows.` });
      open++;
      const mine = (session = new Session(m, (report) => {
        send(report);
        if (report.t === 'end') socket.end();
      }));
      socket.once('close', () => void mine.close().finally(() => open--));
      if (socket.destroyed) return;
      try {
        send({ t: 'ready', ...(await mine.open(address, inner)) });
      } catch (error) {
        console.error('a session did not start:', error);
        send({ t: 'error', message: 'The browser did not start.' });
        socket.end();
      }
    } else if (m.t === 'sign-in') void session?.signIn();
    else if (m.t === 'answer') session?.allow(m.id, m.ok === true);
    else if (m.t === 'leave') void session?.leave(m.url);
  };
  let rest = '';
  socket.setEncoding('utf8');
  socket.setKeepAlive(true, 15_000);
  socket.on('error', () => {});
  socket.on('data', (chunk: string) => {
    rest += chunk;
    if (rest.length > MAX_LINE) return void socket.destroy();
    const lines = rest.split('\n');
    rest = lines.pop()!;
    for (const line of lines) {
      try {
        void obey(JSON.parse(line));
      } catch {
        socket.destroy();
      }
    }
  });
});
server.listen(Number(at.port || 4823), address, () => console.log(`ready on ${address}:${at.port || 4823}`));

for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => process.exit(0));
