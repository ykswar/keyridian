import type { FastifyInstance } from 'fastify';
import { createHash } from 'node:crypto';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { z } from 'zod';
import type { Context } from '../context.ts';
import { HttpError, messageOf } from '../errors.ts';
import type { FileDesk } from '../gateway.ts';
import { idParam, parse } from './validate.ts';

const path = z.string().max(4096).refine((s) => !s.includes('\0'), 'cannot be used').default('');

/** Counts and fingerprints what passes, and stops above the limit. */
function meter(limit: number, onChunk: () => void) {
  const hash = createHash('sha256');
  const seen = {
    bytes: 0,
    sha256: () => hash.digest('hex'),
    stream: new Transform({
      transform(chunk: Buffer, _encoding, done) {
        seen.bytes += chunk.length;
        if (seen.bytes > limit) return done(tooLarge(limit));
        hash.update(chunk);
        onChunk();
        done(null, chunk);
      },
    }),
  };
  return seen;
}
const tooLarge = (limit: number) => new HttpError(413, 'too_large', `This file is larger than the ${Math.round(limit / 1024 / 1024)} MB that Configuration allows.`);

/** Files that people send to a server, or take from it, while their session is open. */
export async function fileRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, gateway, settings } = ctx;
  const access = ['requests.create', 'access.direct'] as const;
  const config = { access: [...access] };
  const limit = () => settings.current.maxFileMb * 1024 * 1024;

  // The body of an upload is never held in memory: the route reads it as a stream.
  app.addContentTypeParser('application/octet-stream', (_req, _payload, done) => done(null));

  /** Writes a transfer down before it starts, and again when it is over. */
  const record = async (desk: FileDesk, direction: 'upload' | 'download', where: string) => {
    const row = await db.one<{ id: number }>('INSERT INTO session_files (session_id, offset_ms, direction, path) VALUES ($1,$2,$3,$4) RETURNING id', [desk.session, desk.elapsed, direction, where]);
    return async (seen: { bytes: number; sha256: () => string }, error?: unknown) => {
      const why = error === undefined ? '' : error instanceof HttpError ? error.message : 'It was broken off';
      const sha256 = error === undefined ? seen.sha256() : null;
      await db.tx(async (client) => {
        await client.query('UPDATE session_files SET status = $2, bytes = $3, sha256 = $4, error = $5 WHERE id = $1', [row!.id, why ? 'failed' : 'done', seen.bytes, sha256, why]);
        await audit.logIn(client, desk.actor, why ? 'file.failed' : direction === 'upload' ? 'file.uploaded' : 'file.downloaded', desk.label, {
          session: desk.session, file: where, bytes: seen.bytes, ...(why ? { direction, why } : { sha256 }),
        });
      });
    };
  };

  app.get('/api/sessions/:id/files', { config }, async (req) => {
    const { id } = parse(idParam, req.params);
    const q = parse(z.object({ path }), req.query);
    return { ...(await gateway.files(id, req.user.id).files.list(q.path)), maxMb: settings.current.maxFileMb };
  });

  app.get('/api/sessions/:id/files/content', { config }, async (req, reply) => {
    const { id } = parse(idParam, req.params);
    const q = parse(z.object({ path: path.refine(Boolean, 'is required') }), req.query);
    const desk = gateway.files(id, req.user.id);
    const file = await desk.files.read(q.path);
    let work: ReturnType<FileDesk['transfer']>;
    let finish: Awaited<ReturnType<typeof record>>;
    try {
      if (file.size > limit()) throw tooLarge(limit());
      work = desk.transfer();
      finish = await record(desk, 'download', file.path);
    } catch (error) {
      file.stream.destroy();
      throw error;
    }
    const seen = meter(limit(), work.touch);
    void pipeline(file.stream, seen.stream, { signal: work.signal })
      .then(() => finish(seen), (error) => finish(seen, error))
      .catch((error) => req.log.error({ err: error, session: id }, 'the end of a download was not saved'))
      .finally(work.done);
    const plain = file.name.replace(/[^\x20-\x7e]|["\\%]/g, '_');
    reply
      .header('content-type', 'application/octet-stream')
      .header('cache-control', 'no-store')
      .header('content-disposition', `attachment; filename="${plain}"; filename*=UTF-8''${encodeURIComponent(file.name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}`);
    if (file.size) reply.header('content-length', file.size);
    return reply.send(seen.stream);
  });

  app.put('/api/sessions/:id/files/content', { config }, async (req) => {
    try {
      const { id } = parse(idParam, req.params);
      const q = parse(z.object({ folder: path, name: z.string().min(1).max(255), replace: z.enum(['0', '1']).default('0') }), req.query);
      if (req.headers['content-type'] !== 'application/octet-stream') throw new HttpError(415, 'error', 'Send the file as application/octet-stream.');
      const desk = gateway.files(id, req.user.id);
      if (Number(req.headers['content-length'] ?? 0) > limit()) throw tooLarge(limit());
      const work = desk.transfer();
      try {
        const target = await desk.files.write(q.folder, q.name, q.replace === '1');
        const seen = meter(limit(), work.touch);
        // The stream may fail while the transfer is being written down.
        target.stream.on('error', () => {});
        let finish: Awaited<ReturnType<typeof record>>;
        try {
          finish = await record(desk, 'upload', target.path);
        } catch (error) {
          target.stream.destroy();
          await target.undo().catch(() => {});
          throw error;
        }
        try {
          await pipeline(req.raw, seen.stream, target.stream, { signal: work.signal });
        } catch (error) {
          await target.undo().catch(() => {});
          await finish(seen, error);
          req.log.warn({ err: messageOf(error), session: id }, 'upload failed');
          throw error instanceof HttpError ? error : new HttpError(409, 'broken_off', 'The upload was broken off. The server may have refused the file, or its disk is full.');
        }
        await finish(seen);
        return { path: target.path, bytes: seen.bytes };
      } finally {
        work.done();
      }
    } catch (error) {
      // Reads the rest, because a browser only looks at the answer once it has sent everything.
      req.raw.resume();
      throw error;
    }
  });
}
