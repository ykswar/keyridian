import { constants } from 'node:fs';
import { lstat, mkdir, open, readdir, realpath, rm, stat } from 'node:fs/promises';
import { join, posix, sep } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import type { Client, SFTPWrapper, Stats } from 'ssh2';
import { badRequest, forbidden, HttpError, notFound } from './errors.ts';

export interface Entry {
  name: string;
  folder: boolean;
  size: number;
  at: Date | null;
}

/** The files that a session can reach. Paths use slashes, whatever the server runs. */
export interface Files {
  /** Lists a folder. An empty path means the folder where the account starts. */
  list(path: string): Promise<{ path: string; entries: Entry[]; more: boolean }>;
  read(path: string): Promise<{ path: string; name: string; size: number; stream: Readable }>;
  /** `undo` removes what was written, unless there was a file before. */
  write(folder: string, name: string, replace: boolean): Promise<{ path: string; stream: Writable; undo: () => Promise<void> }>;
}

const MAX_ENTRIES = 2000;
const exists = () => new HttpError(409, 'exists', 'There already is a file with this name.');

const inOrder = (entries: Entry[]) => ({
  entries: entries.sort((a, b) => Number(b.folder) - Number(a.folder) || a.name.localeCompare(b.name)).slice(0, MAX_ENTRIES),
  more: entries.length > MAX_ENTRIES,
});

function checkName(name: string): void {
  if (!name || name === '.' || name === '..' || /[/\0]/.test(name) || Buffer.byteLength(name) > 255) throw badRequest('This file name cannot be used.');
}

/** Turns what an SFTP server answers into something that tells people what to do. */
function explain(error: unknown): never {
  const code = (error as { code?: unknown }).code;
  if (error instanceof HttpError) throw error;
  if (code === 2) throw notFound('File or folder');
  if (code === 3) throw forbidden('The server does not let this account do that here. Choose another folder.');
  throw new HttpError(502, 'server_refused', 'The server refused this. Its disk may be full, or the connection was lost.');
}

/** Files of a server over the SSH connection of the session, so with the rights of the account. */
export class SftpFiles implements Files {
  #client: Client;
  #opened: Promise<SFTPWrapper> | null = null;

  constructor(client: Client) {
    this.#client = client;
  }

  #sftp(): Promise<SFTPWrapper> {
    return (this.#opened ??= new Promise<SFTPWrapper>((resolve, reject) => {
      const none = () => {
        this.#opened = null;
        reject(new HttpError(409, 'no_sftp', 'This server does not offer file transfer (SFTP).'));
      };
      this.#client.sftp((error, sftp) => {
        if (error) return none();
        sftp.on('close', () => (this.#opened = null));
        sftp.on('error', () => (this.#opened = null));
        resolve(sftp);
      });
    }));
  }

  /** Runs one request, and refuses the answer once it takes too long. */
  async #ask<T>(run: (sftp: SFTPWrapper, done: (error: Error | undefined | null, value?: T) => void) => void): Promise<T> {
    const sftp = await this.#sftp();
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('No answer')), 20_000);
      run(sftp, (error, value) => {
        clearTimeout(timer);
        if (error) reject(error);
        else resolve(value as T);
      });
    });
  }

  #stat = (path: string) => this.#ask<Stats>((sftp, done) => sftp.stat(path, done));
  /** Opened before anything is announced, so that a refusal reaches the person as such. */
  #open = (path: string, flags: 'r' | 'w' | 'wx') => this.#ask<Buffer>((sftp, done) => sftp.open(path, flags, done));
  #real = (path: string) => this.#ask<string>((sftp, done) => sftp.realpath(path || '.', done));

  async list(path: string) {
    try {
      const at = await this.#real(path);
      const found = await this.#ask<{ filename: string; attrs: Stats }[]>((sftp, done) => sftp.readdir(at, done));
      const entries = await Promise.all(
        found.filter((f) => f.filename !== '.' && f.filename !== '..').slice(0, MAX_ENTRIES + 1).map(async ({ filename: name, attrs }) => {
          const target = attrs.isSymbolicLink() ? await this.#stat(posix.join(at, name)).catch(() => attrs) : attrs;
          return { name, folder: target.isDirectory(), size: target.size, at: new Date(target.mtime * 1000) };
        }),
      );
      return { path: at, ...inOrder(entries) };
    } catch (error) {
      return explain(error);
    }
  }

  async read(path: string) {
    try {
      const at = await this.#real(path);
      const found = await this.#stat(at);
      if (!found.isFile()) throw badRequest('Only files can be downloaded, not folders.');
      const sftp = await this.#sftp();
      // A log that grows meanwhile must not end up longer than was announced.
      const handle = await this.#open(at, 'r');
      return { path: at, name: posix.basename(at), size: found.size, stream: sftp.createReadStream(at, { handle, ...(found.size && { end: found.size - 1 }) }) as Readable };
    } catch (error) {
      return explain(error);
    }
  }

  async write(folder: string, name: string, replace: boolean) {
    checkName(name);
    try {
      const path = posix.join(await this.#real(folder), name);
      const before = await this.#stat(path).catch((error) => (error.code === 2 ? null : Promise.reject(error)));
      if (before?.isDirectory()) throw badRequest('There already is a folder with this name.');
      if (before && !replace) throw exists();
      const sftp = await this.#sftp();
      const stream = sftp.createWriteStream(path, { handle: await this.#open(path, before ? 'w' : 'wx') }) as Writable;
      return { path, stream, undo: async () => void (before || (await this.#ask<void>((s, done) => s.unlink(path, done)))) };
    } catch (error) {
      return explain(error);
    }
  }
}

/** Where the app and guacd both keep the files of desktop sessions. They may know the place by another path. */
export interface Exchange {
  dir: string;
  guacd: string;
}

/** A folder that a Windows desktop sees as a drive. */
export class DriveFiles implements Files {
  #root: string;

  private constructor(root: string) {
    this.#root = root;
  }

  static async create(exchange: Exchange, id: string): Promise<DriveFiles> {
    await mkdir(join(exchange.dir, id), { mode: 0o700 });
    return new DriveFiles(await realpath(join(exchange.dir, id)));
  }

  /** Finds the real place, and makes sure that it is inside the folder of this session. */
  async #inside(path: string): Promise<{ real: string; shown: string }> {
    const shown = posix.normalize(`/${path}`);
    const real = await realpath(join(this.#root, ...shown.split('/'))).catch(() => {
      throw notFound('File or folder');
    });
    if (real !== this.#root && !real.startsWith(this.#root + sep)) throw notFound('File or folder');
    return { real, shown };
  }

  async list(path: string) {
    const { real, shown } = await this.#inside(path);
    const names = await readdir(real).catch(() => {
      throw notFound('Folder');
    });
    const entries = await Promise.all(names.slice(0, MAX_ENTRIES + 1).map(async (name) => {
      const found = await lstat(join(real, name)).catch(() => null);
      return found && (found.isFile() || found.isDirectory()) ? [{ name, folder: found.isDirectory(), size: found.size, at: found.mtime }] : [];
    }));
    return { path: shown, ...inOrder(entries.flat()) };
  }

  async read(path: string) {
    const { real, shown } = await this.#inside(path);
    const file = await open(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)).catch(() => {
      throw notFound('File');
    });
    const found = await file.stat();
    if (!found.isFile()) {
      await file.close();
      throw badRequest('Only files can be downloaded, not folders.');
    }
    return { path: shown, name: posix.basename(shown), size: found.size, stream: file.createReadStream(found.size ? { end: found.size - 1 } : {}) };
  }

  async write(folder: string, name: string, replace: boolean) {
    checkName(name);
    // Windows cannot open a file with one of these in its name.
    if (/[<>:"|?*\\\x00-\x1f]|[. ]$/.test(name)) throw badRequest('Windows does not accept this file name. Rename the file first.');
    const { real, shown } = await this.#inside(folder);
    const place = join(real, name);
    const before = await lstat(place).catch(() => null);
    if (before && !before.isFile()) throw badRequest('There already is a folder with this name.');
    if (before && !replace) throw exists();
    const { O_WRONLY, O_CREAT, O_EXCL, O_TRUNC, O_NOFOLLOW } = constants;
    const file = await open(place, O_WRONLY | O_CREAT | (O_NOFOLLOW ?? 0) | (before ? O_TRUNC : O_EXCL), 0o600).catch(() => {
      throw new HttpError(409, 'server_refused', 'The file is in use, or it cannot be written.');
    });
    return { path: posix.join(shown, name), stream: file.createWriteStream(), undo: async () => void (before || (await rm(place, { force: true }))) };
  }

  /** Bytes in the folder. Stops counting above `limit`. */
  async size(limit: number): Promise<number> {
    let total = 0;
    const walk = async (dir: string): Promise<void> => {
      for (const entry of await readdir(dir, { withFileTypes: true }).catch(() => [])) {
        if (total > limit) return;
        const place = join(dir, entry.name);
        if (entry.isDirectory()) await walk(place);
        else total += (await lstat(place).catch(() => null))?.size ?? 0;
      }
    };
    await walk(this.#root);
    return total;
  }

  remove = () => rm(this.#root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

/** Removes what sessions left behind when the process stopped. */
export async function clearExchange(exchange: Exchange): Promise<void> {
  if (!(await stat(exchange.dir).catch(() => null))) await mkdir(exchange.dir, { recursive: true, mode: 0o700 });
  for (const name of await readdir(exchange.dir)) if (/^[0-9a-f-]{36}$/.test(name)) await rm(join(exchange.dir, name), { recursive: true, force: true });
}
