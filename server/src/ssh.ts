import { createHash } from 'node:crypto';
import ssh2 from 'ssh2';
import type { Client as SshClient, ClientChannel, ConnectConfig, PseudoTtyOptions, ServerHostKeyAlgorithm } from 'ssh2';

const { Client } = ssh2;

export interface SshTarget {
  address: string;
  port: number;
  host_key: string | null;
}
export interface Login {
  username: string;
  kind: 'password' | 'ssh_key';
  secret: string;
}

export class HostKeyError extends Error {}
export class AuthError extends Error {}

export function fingerprint(hostKey: string): string {
  return `SHA256:${createHash('sha256').update(Buffer.from(hostKey, 'base64')).digest('base64').replace(/=+$/, '')}`;
}

/** Windows and browsers show certificates as hexadecimal, ssh-keygen shows host keys as base64. */
export const fingerprintFor = (protocol: string, key: string) =>
  protocol === 'rdp' || protocol === 'web' ? createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex').toUpperCase().replace(/..(?=.)/g, '$&:') : fingerprint(key);

export function hostKeyType(hostKey: string): string {
  const blob = Buffer.from(hostKey, 'base64');
  return blob.subarray(4, 4 + blob.readUInt32BE(0)).toString();
}

/** Asks the server for its host key without logging in. */
export function scanHostKey(address: string, port: number, timeoutMs = 8000): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let found: string | undefined;
    const done = () => {
      client.destroy();
      found ? resolve(found) : reject(new Error('The server closed the connection before sending a host key.'));
    };
    client.on('error', (error) => (found ? done() : reject(error)));
    client.on('close', done);
    client.connect({
      host: address,
      port,
      username: 'keyridian-check',
      readyTimeout: timeoutMs,
      hostVerifier: (key: Buffer) => {
        found = key.toString('base64');
        return false;
      },
    });
  });
}

/** Logs in, and only to a server that shows the confirmed host key. */
export function connect(target: SshTarget, login: Login, timeoutMs = 12000): Promise<SshClient> {
  return new Promise((resolve, reject) => {
    if (!target.host_key) return reject(new HostKeyError('Confirm the host key of this asset first.'));
    const pinned = target.host_key;
    const type = hostKeyType(pinned);
    const client = new Client();
    let mismatch = false;

    const config: ConnectConfig = {
      host: target.address,
      port: target.port,
      username: login.username,
      readyTimeout: timeoutMs,
      keepaliveInterval: 15000,
      keepaliveCountMax: 3,
      // Ask for the key type that was confirmed, so a server with several keys shows the same one.
      algorithms: { serverHostKey: (type === 'ssh-rsa' ? ['rsa-sha2-512', 'rsa-sha2-256'] : [type]) as ServerHostKeyAlgorithm[] },
      hostVerifier: (key: Buffer) => {
        mismatch = key.toString('base64') !== pinned;
        return !mismatch;
      },
    };
    if (login.kind === 'ssh_key') {
      config.privateKey = login.secret;
    } else {
      config.password = login.secret;
      config.tryKeyboard = true;
      let answered = false;
      client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => {
        // Answer one password prompt. Anything else, such as an OTP, cannot be answered from the vault.
        const usable = !answered && prompts.length === 1 && !prompts[0].echo;
        answered = true;
        finish(usable ? [login.secret] : []);
      });
    }

    client.once('ready', () => resolve(client));
    client.on('error', (error: Error & { level?: string }) => {
      if (mismatch) reject(new HostKeyError('The host key changed. Nothing was sent. Check the server, then confirm the new key.'));
      else if (error.level === 'client-authentication') reject(new AuthError('The server refused this username and secret.'));
      else reject(error);
    });
    client.once('close', () => reject(new Error('The server closed the connection.')));
    try {
      client.connect(config);
    } catch (error) {
      reject(error);
    }
  });
}

export function shell(client: SshClient, size: PseudoTtyOptions): Promise<ClientChannel> {
  return new Promise((resolve, reject) => client.shell({ term: 'xterm-256color', ...size }, (error, channel) => (error ? reject(error) : resolve(channel))));
}

export interface ExecResult {
  code: number | null;
  output: string;
}

/** Runs one command. `answer` can reply to what the command prints. Input is never placed on the command line. */
export function exec(
  client: SshClient,
  command: string,
  options: { input?: string; pty?: boolean; answer?: (outputSoFar: string) => string | null; timeoutMs?: number } = {},
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    client.exec(command, { pty: options.pty ?? false }, (error, channel) => {
      if (error) return reject(error);
      let output = '';
      let code: number | null = null;
      const timer = setTimeout(() => {
        channel.close();
        reject(new Error('The command on the server took too long.'));
      }, options.timeoutMs ?? 20000);
      const onData = (chunk: Buffer) => {
        output = (output + chunk.toString()).slice(-8000);
        const reply = options.answer?.(output);
        if (reply != null) {
          output = '';
          channel.write(reply);
        }
      };
      channel.on('data', onData);
      channel.stderr.on('data', onData);
      channel.on('exit', (c: number | null) => (code = c));
      channel.on('close', () => {
        clearTimeout(timer);
        resolve({ code, output });
      });
      if (options.input !== undefined) channel.end(options.input);
    });
  });
}
