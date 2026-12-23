import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { useCallback, useEffect, useImperativeHandle, useRef, useState } from 'react';
import type { Ref } from 'react';
import { api, socketUrl, useApi } from './api.ts';
import { duration, OUTCOME, plural } from './format.ts';
import { Problem } from './ui.tsx';

function createTerminal(box: HTMLElement, options: { input: boolean }): Terminal {
  const term = new Terminal({
    fontFamily: "'IBM Plex Mono', ui-monospace, monospace",
    fontSize: 14,
    lineHeight: 1.25,
    scrollback: 5000,
    disableStdin: !options.input,
    cursorBlink: options.input,
    theme: { background: '#0b0a10', foreground: '#dedee4', cursor: '#a68cf5', selectionBackground: '#5534b4' },
  });
  term.open(box);
  return term;
}

/** What the page around a session can do with its screen. */
export interface Screen {
  focus(): void;
  /** Ctrl+Alt+Del and the Windows key, which the browser or the computer keeps for itself. */
  secure?(): void;
  windows?(): void;
}

/** The person's own session. Leaving the page ends it. */
export function OwnTerminal({ requestId, onState, ref }: { requestId: string; onState: (s: { ended?: string; locked?: boolean; lockedBy?: string; id?: string; files?: 'server' | null }) => void; ref?: Ref<Screen> }) {
  const box = useRef<HTMLDivElement>(null);
  const own = useRef<Terminal>(undefined);
  useImperativeHandle(ref, () => ({ focus: () => own.current?.focus() }), []);
  const report = useRef(onState);
  report.current = onState;

  useEffect(() => {
    let socket: WebSocket | undefined;
    let term: Terminal | undefined;
    let observer: ResizeObserver | undefined;
    let ended = false;
    // Starts a tick later, so that React's double mount in development does not open two sessions.
    const start = setTimeout(async () => {
      await document.fonts.load("14px 'IBM Plex Mono'").catch(() => {});
      if (!box.current) return;
      term = own.current = createTerminal(box.current, { input: true });
      const fit = new FitAddon();
      term.loadAddon(fit);
      fit.fit();
      term.write('Connecting…\r\n');
      const ws = (socket = new WebSocket(socketUrl(`/terminal?request=${requestId}&cols=${term.cols}&rows=${term.rows}`)));
      const send = (message: object) => ws.readyState === WebSocket.OPEN && ws.send(JSON.stringify(message));
      ws.onmessage = (e) => {
        const m = JSON.parse(e.data);
        if (m.t === 'o') term!.write(m.d);
        else if (m.t === 'ready') {
          term!.reset();
          send({ t: 'r', c: term!.cols, r: term!.rows });
          term!.focus();
          report.current({ id: m.id, files: m.files });
        } else if (m.t === 'lock') report.current({ locked: m.v, lockedBy: m.by });
        else if (m.t === 'end') {
          ended = true;
          report.current({ ended: m.reason });
        }
      };
      ws.onclose = () => !ended && report.current({ ended: 'The connection to Keyridian was lost' });
      term.onData((d) => send({ t: 'i', d }));
      term.onResize(({ cols, rows }) => send({ t: 'r', c: cols, r: rows }));
      observer = new ResizeObserver(() => fit.fit());
      observer.observe(box.current);
    }, 0);
    return () => {
      ended = true;
      clearTimeout(start);
      observer?.disconnect();
      socket?.close();
      term?.dispose();
    };
  }, [requestId]);

  return <div className="term-box"><div ref={box} /></div>;
}

/** Live view of someone's session. It cannot type. */
export function WatchTerminal({ sessionId, onEnd }: { sessionId: string; onEnd?: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const end = useRef(onEnd);
  end.current = onEnd;
  const [note, setNote] = useState('');

  useEffect(() => {
    setNote('');
    let socket: WebSocket | undefined;
    let term: Terminal | undefined;
    const start = setTimeout(() => {
      if (!box.current) return;
      term = createTerminal(box.current, { input: false });
      const ws = (socket = new WebSocket(socketUrl(`/records/${sessionId}/watch`)));
      ws.onmessage = (e) => {
        const m = JSON.parse(e.data);
        if (m.t === 'r') term!.resize(m.c, m.r);
        else if (m.t === 'o') term!.write(m.d);
        else if (m.t === 'end') {
          setNote(m.reason);
          end.current?.();
        }
      };
      ws.onclose = (e) => e.code !== 1000 && setNote('The live view was disconnected.');
    }, 0);
    return () => {
      clearTimeout(start);
      socket?.close();
      term?.dispose();
    };
  }, [sessionId]);

  return (
    <>
      <div className="term-box"><div ref={box} /></div>
      {note && <div className="notice">{note}</div>}
    </>
  );
}

type Event = [number, 'o' | 'r', string];

/** What was typed in a session, or opened on a desktop. With `onPick`, a click jumps to that moment. */
export function CommandList({ sessionId, live, at, onPick }: { sessionId: string; live?: boolean; at?: number; onPick?: (ms: number) => void }) {
  const { data, error } = useApi<any[]>(`/records/${sessionId}/commands`, live ? 3000 : 0);
  if (error) return <Problem>{error}</Problem>;
  if (!data) return null;
  const current = at === undefined ? -1 : data.findLastIndex((c) => c.offset_ms <= at);
  return (
    <section className="col" style={{ gap: 8 }} aria-label="Commands and programs">
      <h3>{plural(data.length, 'entry in the activity log', 'entries in the activity log')}</h3>
      {data.length > 0 && (
        <ol className="commands">
          {data.map((c, i) => {
            const body = <><span className="muted mono">{duration(c.offset_ms)}</span><span className="mono">{c.command}</span>{c.outcome !== 'run' && <span className="bad small">{OUTCOME[c.outcome]}: {c.rule}</span>}</>;
            return <li key={c.id} aria-current={i === current || undefined}>{onPick ? <button type="button" onClick={() => onPick(c.offset_ms)}>{body}</button> : <div>{body}</div>}</li>;
          })}
        </ol>
      )}
    </section>
  );
}

/** Plays from the start, or from a few seconds before `from`. */
export function Replay({ sessionId, from = 0 }: { sessionId: string; from?: number }) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal>(null);
  const [recording, setRecording] = useState<{ events: Event[]; complete: boolean } | null>(null);
  const [error, setError] = useState('');
  const [at, setAt] = useState(Math.max(0, from - 3000));
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const shown = useRef(0); // How many events are on the screen.
  const loading = useRef(false);

  useEffect(() => {
    // Every load is written to the audit log, so load once.
    if (loading.current) return;
    loading.current = true;
    api('GET', `/records/${sessionId}/replay`).then((r) => { setRecording(r); setPlaying(true); }, (e) => setError(e.message));
  }, [sessionId]);

  const events = recording?.events ?? [];
  const total = events.at(-1)?.[0] ?? 0;

  useEffect(() => {
    if (!recording || !box.current) return;
    const t = (term.current = createTerminal(box.current, { input: false }));
    shown.current = 0;
    return () => t.dispose();
  }, [recording]);

  const show = useCallback((ms: number) => {
    const t = term.current;
    if (!t) return;
    if (shown.current && (events[shown.current - 1]?.[0] ?? 0) > ms) {
      t.reset();
      shown.current = 0;
    }
    let text = '';
    for (; shown.current < events.length && events[shown.current][0] <= ms; shown.current++) {
      const [, type, data] = events[shown.current];
      if (type === 'o') text += data;
      else {
        if (text) t.write(text);
        text = '';
        const [cols, rows] = data.split('x').map(Number);
        // Queued behind the text before it, because write() is not immediate.
        t.write('', () => t.resize(cols, rows));
      }
    }
    if (text) t.write(text);
  }, [events]);

  useEffect(() => show(at), [at, show]);

  useEffect(() => {
    if (!playing || !recording) return;
    let last = performance.now();
    const timer = setInterval(() => {
      const now = performance.now();
      const step = (now - last) * speed;
      last = now;
      setAt((v) => Math.min(total, v + step));
    }, 50);
    return () => clearInterval(timer);
  }, [playing, speed, recording, total]);

  useEffect(() => {
    if (playing && total && at >= total) setPlaying(false);
  }, [at, total, playing]);

  if (error) return <Problem>{error}</Problem>;
  if (!recording) return <p className="muted">Opening the recording…</p>;
  return (
    <div className="col">
      {!recording.complete && <div className="notice warn">This recording is incomplete. It was cut off or changed, and only the part that could be verified is shown.</div>}
      <div className="term-box"><div ref={box} /></div>
      <div className="row">
        <button className="btn primary" onClick={() => { if (!playing && at >= total) setAt(0); setPlaying(!playing); }}>{playing ? 'Pause' : at >= total ? 'Play again' : 'Play'}</button>
        <input type="range" aria-label="Position" min={0} max={Math.max(1, total)} value={at} onChange={(e) => setAt(Number(e.target.value))} style={{ flex: '1 1 200px', accentColor: 'var(--acc)' }} />
        <span className="small mono">{duration(at)} / {duration(total)}</span>
        <select className="input" aria-label="Speed" style={{ width: 90 }} value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
          {[1, 2, 4, 8].map((s) => <option key={s} value={s}>{s}x</option>)}
        </select>
      </div>
      <CommandList sessionId={sessionId} at={at} onPick={(ms) => setAt(Math.max(0, ms - 1500))} />
    </div>
  );
}
