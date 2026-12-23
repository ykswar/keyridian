import { Suspense, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { useApi } from '../api.ts';
import { Logo } from '../brand.tsx';
import { timeLeft } from '../format.ts';
import type { Stopped } from '../desktop.tsx';
import { OwnDesktop } from '../session-view.tsx';
import { OwnTerminal } from '../terminal.tsx';

/** One session, in its own tab. */
export function Session() {
  const { requestId = '' } = useParams();
  const { data } = useApi<any[]>('/requests', 30_000);
  const request = data?.find((r) => r.id === requestId);
  const [state, setState] = useState<{ ended?: string; locked?: boolean; lockedBy?: string; id?: string; stopped?: Stopped; login?: string }>({});
  const update = (s: typeof state) => setState((old) => ({ ...old, ...s }));
  const web = request?.protocol === 'web';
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

  return (
    <main className="main col">
      <div className="row">
        <Logo size={28} />
        <div style={{ marginRight: 'auto' }}>
          <h1 style={{ fontSize: 20 }}>{request ? `${request.account} on ${request.asset}` : 'Session'}</h1>
          <div className="small muted">{request?.expires_at && timeLeft(request.expires_at)}</div>
        </div>
        <span className="key small"><span className={`dot ${live ? '' : 'off'}`} />{state.ended ? 'Ended' : !live ? 'Connecting' : state.locked ? 'Recording, input locked' : 'Recording'}</span>
      </div>
      {state.locked && live && <div className="notice warn">{state.lockedBy ? `The command rule "${state.lockedBy}" suspended this session. Someone who controls sessions has to unlock it in Records.` : 'An administrator locked your input.'} You can still see the session.</div>}
      {state.stopped && !state.ended && <div className="notice bad" role="alert">{web ? 'Stopped' : 'Closed'} by the rule "{state.stopped.rule}": {state.stopped.what}. {state.stopped.note} {state.stopped.action === 'block' && <button className="link" onClick={() => update({ stopped: undefined })}>OK</button>}</div>}
      {web && live && !state.login && <div className="notice" role="status">Keyridian is signing in for you. You can use the page as soon as that is done.</div>}
      {live && state.login === 'failed' && <div className="notice warn" role="alert">The application did not accept the sign-in. The password in the vault may be out of date, or the application wants something more. Tell the person who manages credentials.</div>}
      {live && state.login === 'no-form' && <div className="notice warn" role="alert">Keyridian found no sign-in form on this page. An administrator can point it to the right fields under Assets.</div>}
      {state.ended && <div className="notice bad" role="alert">{state.ended.replace(/\.$/, '')}. You can close this tab.</div>}
      {!data ? <p className="muted">Loading…</p> : request?.protocol === 'rdp' || web
        ? <Suspense><OwnDesktop requestId={requestId} onState={update} browser={web} /></Suspense>
        : <OwnTerminal requestId={requestId} onState={update} />}
      <p className="tiny muted">{web ? 'The whole screen is recorded, and so is every page you open.' : request?.protocol === 'rdp' ? 'The whole screen is recorded, and so are the programs you open.' : 'Everything shown here and every command you type is recorded.'} Closing this tab ends the session.</p>
    </main>
  );
}
