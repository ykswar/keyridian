import type { FastifyInstance } from 'fastify';
import { Readable } from 'node:stream';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import { instruction, Timeline } from '../desktop.ts';
import type { Context } from '../context.ts';
import { conflict, HttpError, notFound } from '../errors.ts';
import { clampSize, recordingKeyContext } from '../gateway.ts';
import { idParam, parse, uuid } from './validate.ts';

const LIST = `
  SELECT s.id, s.kind, s.user_id, s.started_at, s.ended_at, s.end_reason, s.duration_ms, s.recording_state, s.recording_bytes, s.recording_sha256, s.client_ip,
         s.request_id, r.expires_at, r.reason, r.ticket, u.display_name AS person, c.username AS account, a.name AS asset, a.type AS asset_type,
         (SELECT count(*) FROM session_commands x WHERE x.session_id = s.id) AS commands,
         (SELECT count(*) FROM session_commands x WHERE x.session_id = s.id AND x.outcome <> 'run') AS violations
  FROM sessions s JOIN requests r ON r.id = s.request_id JOIN users u ON u.id = s.user_id JOIN credentials c ON c.id = s.credential_id JOIN assets a ON a.id = c.asset_id`;

export async function recordRoutes(app: FastifyInstance, ctx: Context): Promise<void> {
  const { db, audit, vault, gateway, store } = ctx;

  const find = async (id: string) => {
    const row = await db.one('SELECT s.*, c.username || \' on \' || a.name AS label, u.display_name AS person FROM sessions s JOIN users u ON u.id = s.user_id JOIN credentials c ON c.id = s.credential_id JOIN assets a ON a.id = c.asset_id WHERE s.id = $1', [id]);
    if (!row) throw notFound('Session');
    return row;
  };

  app.get('/api/records', { config: { access: 'records.view' } }, async (req) => {
    const q = parse(z.object({ q: z.string().max(100).default('') }), req.query);
    const rows = await db.rows(
      `${LIST} WHERE strpos(lower(concat_ws(' ', u.display_name, c.username, a.name, r.ticket)), lower($1)) > 0
       ORDER BY (s.ended_at IS NULL) DESC, s.started_at DESC LIMIT 200`,
      [q.q.trim()],
    );
    return rows.map((row) => ({ ...row, live: gateway.state(row.id) }));
  });

  app.get('/api/records/:id/replay', { config: { access: 'records.view' } }, async (req, reply) => {
    const { id } = parse(idParam, req.params);
    const row = await find(id);
    if (row.kind !== 'terminal') throw conflict('This is a desktop recording.');
    if (!row.ended_at) throw conflict('This session is still live.');
    if (!row.recording_key) throw new HttpError(410, 'gone', 'This recording was removed by the retention rule or was never made.');
    const { events, complete } = await store.read(id, vault.decrypt(row.recording_key, recordingKeyContext(id)));
    await audit.log(req.user, 'session.replayed', row.label, { session: id, user: row.person, complete });
    reply.header('cache-control', 'no-store');
    return { events, complete };
  });

  /** A desktop recording as one stream of Guacamole instructions. It is checked from end to end before the first byte goes out. */
  app.get('/api/records/:id/desktop', { config: { access: 'records.view' } }, async (req, reply) => {
    const { id } = parse(idParam, req.params);
    const row = await find(id);
    if (row.kind !== 'desktop') throw conflict('This is a terminal recording.');
    if (!row.ended_at) throw conflict('This session is still live.');
    if (!row.recording_key) throw new HttpError(410, 'gone', 'This recording was removed by the retention rule or was never made.');
    const key = vault.decrypt(row.recording_key, recordingKeyContext(id));
    let complete = false;
    for await (const frame of store.frames(id, key)) complete = frame.complete;
    await audit.log(req.user, 'session.replayed', row.label, { session: id, user: row.person, complete });
    reply.header('content-type', 'application/octet-stream').header('cache-control', 'no-store').header('x-keyridian-complete', String(complete));
    return reply.send(Readable.from((async function* () {
      const timeline = new Timeline();
      yield Buffer.from(instruction('sync', 0));
      for await (const { events } of store.frames(id, key)) yield Buffer.from(events.map(([ms, , text]) => timeline.at(ms, text)).join(''));
      if (row.duration_ms !== null) yield Buffer.from(instruction('sync', row.duration_ms));
    })()));
  });

  app.get('/api/records/:id/commands', { config: { access: 'records.view' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    await find(id);
    return db.rows('SELECT id, at, offset_ms, command, outcome, rule FROM session_commands WHERE session_id = $1 ORDER BY id LIMIT 5000', [id]);
  });

  app.post('/api/records/:id/lock', { config: { access: 'records.control' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    const { locked } = parse(z.object({ locked: z.boolean() }), req.body);
    await gateway.setLocked(id, locked, req.user);
    return { locked };
  });

  app.post('/api/records/:id/end', { config: { access: 'records.control' } }, async (req) => {
    const { id } = parse(idParam, req.params);
    if (!gateway.state(id)) throw conflict('This session has already ended.');
    await gateway.end(id, `Ended by ${req.user.name}`, req.user);
    return { ok: true };
  });

  const refuse = (socket: WebSocket, error: unknown) => {
    const known = error instanceof HttpError || error instanceof Error;
    socket.send(JSON.stringify({ t: 'end', reason: known ? error.message : 'Something went wrong.' }));
    socket.close(1000);
  };

  app.get('/api/terminal', { websocket: true, config: { access: ['requests.create', 'access.direct'] } }, async (socket, req) => {
    try {
      const q = parse(z.object({ request: uuid, cols: z.string().optional(), rows: z.string().optional(), width: z.string().optional(), height: z.string().optional() }), req.query);
      await gateway.open(socket, q.request, req.user, clampSize(q.cols, q.rows, q.width, q.height));
    } catch (error) {
      refuse(socket, error);
    }
  });

  app.get('/api/records/:id/watch', { websocket: true, config: { access: 'records.view' } }, async (socket, req) => {
    try {
      const { id } = parse(idParam, req.params);
      const row = await find(id);
      await audit.log(req.user, 'session.watched', row.label, { session: id, user: row.person });
      await gateway.watch(id, socket, req.user.loginHash);
    } catch (error) {
      refuse(socket, error);
    }
  });
}
