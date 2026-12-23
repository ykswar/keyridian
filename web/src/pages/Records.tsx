import { useState } from 'react';
import { api, useApi } from '../api.ts';
import { duration, plural, timeLeft, when } from '../format.ts';
import { ReplayView, Watch } from '../session-view.tsx';
import { Dialog, Empty, Figures, PageHead, Problem, useAction, useMe } from '../ui.tsx';

const size = (bytes: number | null) => (!bytes ? '' : bytes < 1024 * 1024 ? `${Math.ceil(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`);

export function Records() {
  const me = useMe();
  const [q, setQ] = useState('');
  const { data, error, reload } = useApi<any[]>(`/records?q=${encodeURIComponent(q)}`, 5000);
  const [open, setOpen] = useState<{ row: any; view: 'watch' | 'replay' } | null>(null);
  const action = useAction();
  const rows = data ?? [];
  const live = rows.filter((r) => r.live);
  const past = rows.filter((r) => !r.live);
  const post = (path: string, body?: object) => action.run(async () => { await api('POST', path, body); await reload(); });

  return (
    <>
      <PageHead title="Records">
        <div className="search"><input className="input" type="search" aria-label="Filter by person, account, server or ticket" placeholder="Person, account, server or ticket" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      </PageHead>
      <div className="stack">
        <Figures items={[
          { value: live.length, label: 'live right now' },
          { value: past.length, label: 'recordings shown' },
          { value: duration(past.reduce((n, r) => n + (r.duration_ms ?? 0), 0)), label: 'recorded time' },
          { value: past.filter((r) => r.recording_state === 'partial').length, label: 'incomplete recordings' },
        ]} />
        <Problem>{error || action.error}</Problem>
        <section className="card col">
          <h2>Live sessions</h2>
          <div className="scroll">
            <table className="log" style={{ minWidth: 700 }}>
              {live.length > 0 && <thead><tr><th>Who</th><th>Access</th><th>Started</th><th>Status</th><th /></tr></thead>}
              <tbody>
                {live.map((r) => (
                  <tr key={r.id}>
                    <td className="name">{r.person}</td><td>{r.account} on {r.asset}</td><td>{when(r.started_at)}</td>
                    <td><span className="key"><span className="dot" />{r.live.lockedBy ? 'Suspended' : r.live.locked ? 'Input locked' : 'Recording'}</span>{r.live.lockedBy && <div className="bad tiny">Rule: {r.live.lockedBy}</div>}{r.live.guard === 'waiting' && <div className="muted tiny">Waiting for Windows Guard</div>}{r.live.guard === 'missing' && <div className="warn tiny">No Windows Guard, so no rules</div>}<div className="muted tiny">{timeLeft(r.live.expiresAt)}</div></td>
                    <td className="actions">
                      {me.can('records.view') && <button className="link" onClick={() => setOpen({ row: r, view: 'watch' })}>Watch</button>}
                      {me.can('records.control') && <button className="link" disabled={action.busy} onClick={() => post(`/records/${r.id}/lock`, { locked: !r.live.locked })}>{r.live.locked ? 'Unlock' : 'Lock'}</button>}
                      {(me.can('records.control') || r.user_id === me.id) && <button className="link danger" disabled={action.busy} onClick={() => post(`/records/${r.id}/end`)}>End</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data && !live.length && <Empty>No session is open right now.</Empty>}
          </div>
        </section>
        <section className="card col">
          <h2>Recordings</h2>
          <div className="scroll">
            <table className="log" style={{ minWidth: 820 }}>
              {past.length > 0 && <thead><tr><th>Who</th><th>Access</th><th>Started</th><th>Length</th><th>Activity</th><th>How it ended</th><th>Reason</th><th /></tr></thead>}
              <tbody>
                {past.map((r) => (
                  <tr key={r.id}>
                    <td className="name">{r.person}</td><td>{r.account} on {r.asset}</td><td>{when(r.started_at)}</td>
                    <td>{duration(r.duration_ms)}<div className="muted tiny">{size(r.recording_bytes)}</div></td>
                    <td>{r.asset_type === 'web' ? plural(r.commands, 'page') : r.kind === 'desktop' ? <span className="muted">Desktop</span> : r.commands}{r.violations > 0 && <div className="bad tiny">{plural(r.violations, 'stopped', 'stopped')}</div>}</td>
                    <td>{r.end_reason}{r.recording_state === 'partial' && <div className="warn tiny">Incomplete recording</div>}</td>
                    <td style={{ maxWidth: 220 }}>{r.reason}{r.ticket && <div className="muted tiny">{r.ticket}</div>}</td>
                    <td className="actions">{r.recording_state === 'purged' ? <span className="muted">Removed</span> : <button className="link" onClick={() => setOpen({ row: r, view: 'replay' })}>Replay</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data && !past.length && <Empty>{q ? 'No recording matches this filter.' : 'Recordings appear here after the first session.'}</Empty>}
          </div>
        </section>
      </div>
      {open && (
        <Dialog wide title={`${open.row.person}: ${open.row.account} on ${open.row.asset}`} onClose={() => setOpen(null)}>
          {open.view === 'watch' ? <Watch session={open.row} commands onEnd={reload} /> : <ReplayView session={open.row} />}
          {open.view === 'replay' && open.row.recording_sha256 && <p className="tiny muted">SHA-256 of the encrypted file: <span className="mono">{open.row.recording_sha256}</span></p>}
        </Dialog>
      )}
    </>
  );
}
