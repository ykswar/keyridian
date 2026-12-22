import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { open as openFile, readFile, rm, stat } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { open, seal } from './crypto.ts';

/** [milliseconds since start, 'o' output or 'r' resize, data] */
export type Event = [number, 'o' | 'r', string];

const FLUSH_MS = 500;
const FLUSH_CHARS = 64 * 1024;

const context = (sessionId: string, index: number, last: boolean) => `recording:${sessionId}:${index}:${last ? 'last' : 'more'}`;

/**
 * Encrypted recording file: a row of frames, each a 4 byte length and one
 * AES-256-GCM box. The frame number and a last-frame mark are authenticated, so
 * frames cannot be moved or cut off without the reader noticing.
 */
export class Recorder {
  key = randomBytes(32);
  bytes = 0;
  #file: FileHandle;
  #sessionId: string;
  #hash = createHash('sha256');
  #events: Event[] = [];
  #chars = 0;
  #index = 0;
  #started = performance.now();
  #writing: Promise<void> = Promise.resolve();
  #timer: NodeJS.Timeout;
  #onError: (error: Error) => void;

  private constructor(file: FileHandle, sessionId: string, onError: (error: Error) => void) {
    this.#file = file;
    this.#sessionId = sessionId;
    this.#onError = onError;
    this.#timer = setInterval(() => this.#flush(false), FLUSH_MS);
  }

  static async start(path: string, sessionId: string, onError: (error: Error) => void): Promise<Recorder> {
    return new Recorder(await openFile(path, 'wx', 0o600), sessionId, onError);
  }

  get elapsed(): number {
    return Math.round(performance.now() - this.#started);
  }

  add(type: Event[1], data: string): void {
    this.#events.push([this.elapsed, type, data]);
    this.#chars += data.length;
    if (this.#chars > FLUSH_CHARS) this.#flush(false);
  }

  #flush(last: boolean): void {
    if (!this.#events.length && !last) return;
    const box = seal(this.key, Buffer.from(JSON.stringify(this.#events)), context(this.#sessionId, this.#index++, last));
    this.#events = [];
    this.#chars = 0;
    const length = Buffer.alloc(4);
    length.writeUInt32BE(box.length);
    const frame = Buffer.concat([length, box]);
    this.#writing = this.#writing.then(async () => {
      await this.#file.appendFile(frame);
      this.#hash.update(frame);
      this.bytes += frame.length;
    });
    this.#writing.catch(this.#onError);
  }

  async stop(): Promise<{ bytes: number; sha256: string; durationMs: number }> {
    clearInterval(this.#timer);
    const durationMs = this.elapsed;
    this.#flush(true);
    try {
      await this.#writing;
      await this.#file.sync();
    } finally {
      await this.#file.close();
    }
    return { bytes: this.bytes, sha256: this.#hash.digest('hex'), durationMs };
  }
}

export class RecordingStore {
  dir: string;

  constructor(dataDir: string) {
    this.dir = join(dataDir, 'recordings');
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
  }

  path = (sessionId: string) => join(this.dir, `${sessionId}.krec`);
  start = (sessionId: string, onError: (error: Error) => void) => Recorder.start(this.path(sessionId), sessionId, onError);
  remove = (sessionId: string) => rm(this.path(sessionId), { force: true });
  size = async (sessionId: string) => (await stat(this.path(sessionId))).size;

  /** `complete` is false when the file ends early or a frame does not authenticate; the events before that point are still returned. */
  async read(sessionId: string, key: Buffer): Promise<{ events: Event[]; complete: boolean }> {
    const data = await readFile(this.path(sessionId));
    const events: Event[] = [];
    let at = 0;
    for (let index = 0; at + 4 <= data.length; index++) {
      const end = at + 4 + data.readUInt32BE(at);
      if (end > data.length) break;
      const box = data.subarray(at + 4, end);
      const last = end === data.length;
      let frame: Buffer;
      let marked = last;
      try {
        frame = open(key, box, context(sessionId, index, last));
      } catch {
        if (!last) break;
        try {
          // The final frame of a file that was cut off is an ordinary one.
          frame = open(key, box, context(sessionId, index, false));
          marked = false;
        } catch {
          break;
        }
      }
      for (const event of JSON.parse(frame.toString()) as Event[]) events.push(event);
      if (last) return { events, complete: marked };
      at = end;
    }
    return { events, complete: false };
  }
}
