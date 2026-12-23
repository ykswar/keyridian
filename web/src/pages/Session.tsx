import { Suspense, useEffect, useRef, useState } from 'react';
import type { DragEvent } from 'react';
import { useParams } from 'react-router-dom';
import { useApi } from '../api.ts';
import type { Stopped } from '../desktop.tsx';
import { dropped, Files } from '../files.tsx';
import { timeLeft } from '../format.ts';
import { OwnDesktop } from '../session-view.tsx';
import { OwnTerminal } from '../terminal.tsx';
import type { Screen } from '../terminal.tsx';

const SHOW_FIRST_MS = 6000;
const HIDE_AFTER_MS = 700;

/** One session, in its own tab. The screen of the server fills the tab, and everything else floats on top of it. */
export function Session() {
  const { requestId = '' } = useParams();
  const { data: request, error } = useApi(`/requests/${requestId}`, 30_000);
  const [state, setState] = useState<{ ended?: string; left?: boolean; locked?: boolean; lockedBy?: string; id?: string; files?: 'drive' | 'server' | null; stopped?: Stopped; login?: string }>({});
  const update = (s: typeof state) => setState((old) => ({ ...old, ...s }));
  const stage = useRef<HTMLElement>(null);
  const screen = useRef<Screen>(null);
  const [bar, setBar] = useState(true);
  const hiding = useRef<ReturnType<typeof setTimeout>>(undefined);
  /** A mouse is on the bar. A finger never stays there. */
  const hovered = useRef(false);
  const [files, setFiles] = useState(false);
  const [drop, setDrop] = useState<{ files: File[]; folders: number } | null>(null);
  const [over, setOver] = useState(false);
  const [full, setFull] = useState(false);
  const web = request?.protocol === 'web';
  const rdp = request?.protocol === 'rdp';
  const live = !!state.id && !state.ended;

  useEffect(() => {
    if (request) document.title = `${request.account} on ${request.asset}`;
  }, [request]);
  useEffect(() => {
    if (!live) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener('beforeunload', warn);
    return () => removeEventListener('beforeunload', warn);
  }, [live]);
  useEffect(() => {
    const changed = () => setFull(!!document.fullscreenElement);
    document.addEventListener('fullscreenchange', changed);
    return () => document.removeEventListener('fullscreenchange', changed);
  }, []);

  const show = () => {
    clearTimeout(hiding.current);
    setBar(true);
  };
  const hide = (after: number) => {
    clearTimeout(hiding.current);
    hiding.current = setTimeout(() => setBar(false), after);
  };
  useEffect(() => {
    if (live && !hovered.current) hide(SHOW_FIRST_MS);
    return () => clearTimeout(hiding.current);
  }, [live]);

  const toggleFull = async () => {
    if (document.fullscreenElement) await document.exitFullscreen();
    else {
      await stage.current?.requestFullscreen();
      // Where the browser can, keys such as Esc and the Windows key go to the server too. Holding Esc still leaves full screen.
      await (navigator as any).keyboard?.lock?.().catch(() => {});
    }
    screen.current?.focus();
  };
  const closeFiles = () => {
    setFiles(false);
    screen.current?.focus();
  };
  const canDrop = live && !!state.files && !state.locked;
  // A file that is dropped where nobody expects it would replace the page, and so end the session.
  const drag = (e: DragEvent, inside: boolean) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = canDrop ? 'copy' : 'none';
    setOver(inside && canDrop);
  };
  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    if (!canDrop) return;
    const found = dropped(e);
    if (!found.files.length && !found.folders) return;
    setDrop(found);
    setFiles(true);
  };

  const left = request?.expires_at ? timeLeft(request.expires_at) : '';
  const soon = !!request?.expires_at && new Date(request.expires_at).getTime() - Date.now() < 10 * 60_000;
  const status = state.ended ? 'Ended' : !live ? 'Connecting' : state.locked ? 'Recording, input locked' : 'Recording';
  const opened = bar || !live || !!state.locked;
  return (
    <main ref={stage} className="stage" data-files={live && files} onDragEnter={(e) => drag(e, true)} onDragOver={(e) => drag(e, true)} onDragLeave={(e) => drag(e, e.currentTarget.contains(e.relatedTarget as Node))} onDrop={onDrop}>
      {request && !state.left && (rdp || web
        ? <Suspense><OwnDesktop ref={screen} requestId={requestId} onState={update} browser={web} /></Suspense>
        : <OwnTerminal ref={screen} requestId={requestId} onState={update} />)}

      {!state.ended && (
        <div className="stage-bar" data-open={opened} onFocus={show} onBlur={() => !hovered.current && hide(HIDE_AFTER_MS)}
          onPointerEnter={(e) => { hovered.current = e.pointerType === 'mouse'; show(); }}
          onPointerLeave={() => { if (hovered.current) hide(HIDE_AFTER_MS); hovered.current = false; }}>
          {!opened ? <button className="stage-pill" aria-label={`${status}. Show the session bar`} onClick={() => { show(); hide(SHOW_FIRST_MS); }}><span className="dot" />{soon && <span>{left}</span>}</button> : (
            <>
              <span className="key small"><span className={`dot ${live ? '' : 'off'}`} />{status}</span>
              <h1>{request ? `${request.account} on ${request.asset}` : 'Session'}</h1>
              {left && <span className={`small ${soon ? 'warn' : 'muted'}`}>{left}</span>}
              {live && <>
                {state.files && <button className="btn sm" aria-expanded={files} onClick={() => (files ? closeFiles() : setFiles(true))}>Files</button>}
                {rdp && <><button className="btn sm" disabled={state.locked} onClick={() => screen.current?.secure?.()}>Ctrl+Alt+Del</button><button className="btn sm" disabled={state.locked} onClick={() => screen.current?.windows?.()}>Windows key</button></>}
                <button className="btn sm" onClick={() => void toggleFull().catch(() => {})}>{full ? 'Leave full screen' : 'Full screen'}</button>
                <button className="btn sm danger" onClick={() => update({ ended: 'You ended this session', left: true })}>End session</button>
              </>}
            </>
          )}
        </div>
      )}

      <div className="stage-notes">
        {!request && <div className="notice">{error || 'Loading…'}</div>}
        {state.locked && live && <div className="notice warn">{state.lockedBy ? `The command rule "${state.lockedBy}" suspended this session. Someone who controls sessions has to unlock it in Records.` : 'An administrator locked your input.'} You can still see the session.</div>}
        {state.stopped && !state.ended && <div className="notice bad" role="alert">{web ? 'Stopped' : 'Closed'} by the rule "{state.stopped.rule}": {state.stopped.what}. {state.stopped.note} {state.stopped.action === 'block' && <button className="link" onClick={() => update({ stopped: undefined })}>OK</button>}</div>}
        {web && live && !state.login && <div className="notice" role="status">Keyridian is signing in for you. You can use the page as soon as that is done.</div>}
        {live && state.login === 'failed' && <div className="notice warn" role="alert">The application did not accept the sign-in. The password in the vault may be out of date, or the application wants something more. Tell the person who manages credentials. <button className="link" onClick={() => update({ login: 'seen' })}>OK</button></div>}
        {live && state.login === 'no-form' && <div className="notice warn" role="alert">Keyridian found no sign-in form on this page. An administrator can point it to the right fields under Assets. <button className="link" onClick={() => update({ login: 'seen' })}>OK</button></div>}
      </div>

      {live && state.files && <Files sessionId={state.id!} drive={state.files === 'drive'} open={files} locked={!!state.locked} add={drop} onClose={closeFiles} />}
      {over && <div className="stage-drop">Drop files to upload them</div>}
      {state.ended && (
        <div className="stage-end" role="alert">
          <h2>{state.ended.replace(/\.$/, '')}.</h2>
          {state.stopped && <p>Closed by the rule "{state.stopped.rule}": {state.stopped.what}. {state.stopped.note}</p>}
          <p className="soft">You can close this tab.</p>
          <a className="btn primary" href="/">Go to Keyridian</a>
        </div>
      )}
    </main>
  );
}
