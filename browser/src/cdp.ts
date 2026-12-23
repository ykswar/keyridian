import type { Readable, Writable } from 'node:stream';

type Params = Record<string, any>;

/** Talks to Chromium through a pair of pipes. Unlike a debugging port, nothing else in the container can reach those. */
export class Cdp {
  #out: Writable;
  #next = 1;
  #waiting = new Map<number, { resolve: (value: any) => void; reject: (error: Error) => void }>();
  #closed = false;

  constructor(out: Writable, input: Readable, onEvent: (method: string, params: Params, session: string) => void) {
    this.#out = out;
    out.on('error', () => this.#close());
    input.on('close', () => this.#close());
    input.on('error', () => this.#close());
    let parts: Buffer[] = [];
    input.on('data', (chunk: Buffer) => {
      for (let end = chunk.indexOf(0); end >= 0; end = chunk.indexOf(0)) {
        const message = JSON.parse(Buffer.concat([...parts, chunk.subarray(0, end)]).toString());
        parts = [];
        chunk = chunk.subarray(end + 1);
        const call = message.id && this.#waiting.get(message.id);
        if (call) {
          this.#waiting.delete(message.id);
          if (message.error) call.reject(new Error(message.error.message));
          else call.resolve(message.result);
        } else if (message.method) onEvent(message.method, message.params ?? {}, message.sessionId ?? '');
      }
      if (chunk.length) parts.push(chunk);
    });
  }

  send(method: string, params: Params = {}, sessionId = ''): Promise<any> {
    return new Promise((resolve, reject) => {
      if (this.#closed) return reject(new Error('The browser has closed.'));
      const id = this.#next++;
      this.#waiting.set(id, { resolve, reject });
      this.#out.write(`${JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) })}\0`);
    });
  }

  #close(): void {
    this.#closed = true;
    for (const { reject } of this.#waiting.values()) reject(new Error('The browser has closed.'));
    this.#waiting.clear();
  }
}
