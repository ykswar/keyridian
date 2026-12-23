import Guacamole from 'guacamole-common-js';
import { useEffect, useRef, useState } from 'react';
import { ApiError, socketUrl } from './api.ts';
import { duration } from './format.ts';
import { CommandList } from './terminal.tsx';
import { Problem } from './ui.tsx';

/** Carries Guacamole instructions over the same kind of socket that terminals use. */
function createTunnel(path: string, on: { message: (m: any) => void; close: (code: number) => void }) {
  const tunnel = new Guacamole.Tunnel();
  const parser = new Guacamole.Parser();
  let socket: WebSocket | undefined;
  parser.oninstruction = (opcode: string, args: string[]) => tunnel.oninstruction?.(opcode, args);
  tunnel.connect = () => {
    socket = new WebSocket(socketUrl(path));
    socket.onopen = () => tunnel.setState(Guacamole.Tunnel.State.OPEN);
    socket.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.t === 'o') parser.receive(m.d);
      else on.message(m);
    };
    socket.onclose = (e) => {
      tunnel.setState(Guacamole.Tunnel.State.CLOSED);
      on.close(e.code);
    };
  };
  tunnel.sendMessage = (...elements: unknown[]) => {
    if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ t: 'i', d: Guacamole.Parser.toInstruction(elements) }));
  };
  tunnel.disconnect = () => socket?.close();
  return tunnel;
}

/** Shows a remote screen in a box and keeps it as large as fits. Returns what undoes it. */
function mount(box: HTMLElement, display: any): () => void {
  box.replaceChildren(display.getElement());
  const fit = () => {
    const [w, h] = [display.getWidth(), display.getHeight()];
    if (w && h) display.scale(Math.min(1, box.clientWidth / w, box.clientHeight / h));
  };
  const observer = new ResizeObserver(fit);
  observer.observe(box);
  display.onresize = fit;
  return () => {
    observer.disconnect();
    display.onresize = null;
    box.replaceChildren();
  };
}

/** What a command rule closed on the desktop. */
export interface Stopped { action: string; rule: string; note: string; what: string }

const CTRL = 0xffe3;
const ALT = 0xffe9;
const DELETE = 0xffff;
const WINDOWS = 0xffeb;

export function OwnDesktop({ requestId, onState, browser }: { requestId: string; onState: (s: { ended?: string; locked?: boolean; lockedBy?: string; id?: string; stopped?: Stopped; login?: string }) => void; browser?: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const client = useRef<any>(null);
  const report = useRef(onState);
  report.current = onState;

  useEffect(() => {
    let stop = () => {};
    // Starts a tick later, so that React's double mount in development does not open two sessions.
    const start = setTimeout(() => {
      const el = box.current;
      if (!el) return;
      let ended = false;
      const end = (reason: string) => {
        if (!ended) report.current({ ended: reason });
        ended = true;
      };
      const c = (client.current = new Guacamole.Client(createTunnel(`/terminal?request=${requestId}&width=${el.clientWidth}&height=${el.clientHeight}`, {
        message: (m) => {
          if (m.t === 'ready') {
            report.current({ id: m.id });
            el.focus();
          } else if (m.t === 'lock') report.current({ locked: m.v, lockedBy: m.by });
          else if (m.t === 'rule') report.current({ stopped: m });
          else if (m.t === 'login') report.current({ login: m.state });
          else if (m.t === 'end') end(m.reason);
        },
        close: () => end('The connection to Keyridian was lost'),
      })));
      const display = c.getDisplay();
      const unmount = mount(el, display);
      const mouse = new Guacamole.Mouse(display.getElement());
      mouse.onEach(['mousedown', 'mouseup', 'mousemove'], (e: any) => {
        if (e.type === 'mousedown') el.focus();
        c.sendMouseState(e.state, true);
      });
      const touch = new Guacamole.Mouse.Touchscreen(display.getElement());
      touch.onEach(['mousedown', 'mouseup', 'mousemove'], (e: any) => c.sendMouseState(e.state, true));
      const keyboard = new Guacamole.Keyboard(el);
      keyboard.onkeydown = (key: number) => c.sendKeyEvent(1, key);
      keyboard.onkeyup = (key: number) => c.sendKeyEvent(0, key);
      // Otherwise a key that was down when the person left the window stays down on the server.
      const release = () => keyboard.reset();
      el.addEventListener('blur', release);
      let resizing: ReturnType<typeof setTimeout>;
      const observer = new ResizeObserver(() => {
        clearTimeout(resizing);
        resizing = setTimeout(() => c.sendSize(el.clientWidth, el.clientHeight), 400);
      });
      observer.observe(el);
      c.connect('');
      stop = () => {
        clearTimeout(resizing);
        observer.disconnect();
        el.removeEventListener('blur', release);
        keyboard.onkeydown = keyboard.onkeyup = null;
        ended = true;
        c.disconnect();
        unmount();
      };
    }, 0);
    return () => {
      clearTimeout(start);
      stop();
    };
  }, [requestId]);

  const press = (...keys: number[]) => {
    for (const key of keys) client.current?.sendKeyEvent(1, key);
    for (const key of [...keys].reverse()) client.current?.sendKeyEvent(0, key);
    box.current?.focus();
  };
  return (
    <>
      <div ref={box} className="desktop tall" tabIndex={0} aria-label={browser ? 'Web application' : 'Remote desktop'} />
      <div className="row">
        {!browser && <><button className="btn sm" onClick={() => press(CTRL, ALT, DELETE)}>Ctrl+Alt+Del</button>
        <button className="btn sm" onClick={() => press(WINDOWS)}>Windows key</button></>}
        <span className="tiny muted">{browser ? 'Downloads, uploads and the clipboard of your computer are off.' : 'The clipboard and files stay on the server.'}</span>
      </div>
    </>
  );
}

export function WatchDesktop({ sessionId, onEnd }: { sessionId: string; onEnd?: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const end = useRef(onEnd);
  end.current = onEnd;
  const [note, setNote] = useState('');
  useEffect(() => {
    setNote('');
    let stop = () => {};
    const start = setTimeout(() => {
      if (!box.current) return;
      let gone = false;
      const c = new Guacamole.Client(createTunnel(`/records/${sessionId}/watch`, {
        message: (m) => {
          if (m.t !== 'end') return;
          setNote(m.reason);
          end.current?.();
        },
        close: (code) => {
          if (gone) return;
          if (code !== 1000) setNote('The live view was disconnected.');
          end.current?.();
        },
      }));
      const unmount = mount(box.current, c.getDisplay());
      c.connect('');
      stop = () => {
        gone = true;
        c.disconnect();
        unmount();
      };
    }, 0);
    return () => {
      clearTimeout(start);
      stop();
    };
  }, [sessionId]);
  return (
    <>
      <div ref={box} className="desktop" />
      {note && <div className="notice">{note}</div>}
    </>
  );
}

/** While it plays, the player copies every layer now and then. Browsers refuse to copy one that has no size yet, which would stop the player. */
function allowEmptyLayers(display: any): void {
  const guard = (layer: any) => {
    const copy = layer.toCanvas;
    layer.toCanvas = () => (layer.width && layer.height ? copy() : document.createElement('canvas'));
    return layer;
  };
  guard(display.getDefaultLayer());
  for (const make of ['createLayer', 'createBuffer']) {
    const original = display[make];
    display[make] = () => guard(original());
  }
}

export function ReplayDesktop({ sessionId, from = 0 }: { sessionId: string; from?: number }) {
  const box = useRef<HTMLDivElement>(null);
  const [file, setFile] = useState<{ blob: Blob; complete: boolean } | null>(null);
  const recording = useRef<any>(null);
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [total, setTotal] = useState(0);
  const [at, setAt] = useState(0);
  const [playing, setPlaying] = useState(false);
  const loading = useRef(false);

  useEffect(() => {
    // Every load is written to the audit log, so load once.
    if (loading.current) return;
    loading.current = true;
    fetch(`/api/records/${sessionId}/desktop`)
      .then(async (res) => {
        if (!res.ok) throw new ApiError('error', (await res.json().catch(() => null))?.message ?? 'Something went wrong.');
        setFile({ blob: await res.blob(), complete: res.headers.get('x-keyridian-complete') === 'true' });
      })
      .catch((e) => setError(e.message));
  }, [sessionId]);

  useEffect(() => {
    if (!file || !box.current) return;
    const r = (recording.current = new Guacamole.SessionRecording(file.blob, 200));
    allowEmptyLayers(r.getDisplay());
    const unmount = mount(box.current, r.getDisplay());
    r.onprogress = (ms: number) => setTotal(ms);
    r.onload = () => {
      setTotal(r.getDuration());
      setLoaded(true);
      if (from > 3000) r.seek(Math.min(from - 3000, r.getDuration()), () => r.play());
      else r.play();
    };
    r.onerror = (message: string) => setError(message);
    r.onplay = () => setPlaying(true);
    r.onpause = () => setPlaying(false);
    r.onseek = (ms: number) => setAt(ms);
    r.connect();
    return () => {
      r.onplay = r.onpause = r.onseek = r.onprogress = r.onload = r.onerror = null;
      r.pause();
      r.abort();
      unmount();
    };
  }, [file]);

  if (error) return <Problem>{error}</Problem>;
  if (!file) return <p className="muted">Opening the recording…</p>;
  const toggle = () => {
    const r = recording.current;
    if (r.isPlaying()) r.pause();
    else if (at >= total) r.seek(0, () => r.play());
    else r.play();
  };
  const jump = (ms: number) => {
    setAt(ms);
    recording.current.seek(ms);
  };
  return (
    <div className="col">
      {!file.complete && <div className="notice warn">This recording is incomplete. It was cut off or changed, and only the part that could be verified is shown.</div>}
      <div ref={box} className="desktop" />
      <div className="row">
        <button className="btn primary" disabled={!loaded} onClick={toggle}>{playing ? 'Pause' : loaded && at >= total ? 'Play again' : 'Play'}</button>
        <input type="range" aria-label="Position" disabled={!loaded} min={0} max={Math.max(1, total)} value={at} onChange={(e) => jump(Number(e.target.value))} style={{ flex: '1 1 200px', accentColor: 'var(--acc)' }} />
        <span className="small mono">{duration(at)} / {duration(total)}</span>
      </div>
      <CommandList sessionId={sessionId} at={at} onPick={(ms) => loaded && jump(Math.min(total, Math.max(0, ms - 1500)))} />
    </div>
  );
}
