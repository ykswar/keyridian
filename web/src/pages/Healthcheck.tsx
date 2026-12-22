import { useState } from 'react';
import { api, useApi } from '../api.ts';
import { when } from '../format.ts';
import { Figures, PageHead, Problem, useAction } from '../ui.tsx';

type Status = 'ok' | 'slow' | 'down' | 'off';
const LOOK: Record<Status, { label: string; tone: '' | 'warn' | 'bad' | 'muted'; color: string; dash: string }> = {
  ok: { label: 'Working', tone: '', color: 'var(--bar)', dash: '' },
  slow: { label: 'Needs attention', tone: 'warn', color: 'var(--due)', dash: '10 4' },
  down: { label: 'Problem', tone: 'bad', color: 'var(--fail)', dash: '4 4' },
  off: { label: 'Not available yet', tone: 'muted', color: 'var(--line)', dash: '2 6' },
};

// Positions from the approved design, in a 790 by 332 drawing.
const BOXES: [string, number, number][] = [['Requests', 20, 20], ['Policies', 220, 20], ['Credentials', 420, 20], ['Assets', 620, 20], ['Directory', 20, 140], ['Users & Roles', 220, 140], ['Records', 420, 140], ['Storage', 420, 260], ['Reporting', 620, 260]];
const LINES: Record<string, string> = {
  'requests-policies': 'M170 46H220', 'users-policies': 'M295 140V72', 'directory-users': 'M170 166H220', 'policies-credentials': 'M370 46H420', 'credentials-assets': 'M570 46H620',
  'credentials-records': 'M495 72V140', 'records-assets': 'M570 156H695V72', 'records-storage': 'M495 192V260', 'records-reporting': 'M570 176H595V286H620',
};

export function Healthcheck() {
  const { data, error, reload } = useApi<any[]>('/health', 30_000);
  const [picked, setPicked] = useState<string | null>(null);
  const action = useAction();
  const links = data ?? [];
  const worst = ['down', 'slow', 'ok'].map((s) => links.find((l) => l.status === s)).find(Boolean);
  const current = links.find((l) => l.id === picked) ?? worst;
  const count = (s: Status) => links.filter((l) => l.status === s).length;

  return (
    <>
      <PageHead title="Healthcheck" />
      <Problem>{error || action.error}</Problem>
      {current && (
        <div className="stack">
          <Figures items={[
            { value: links.length - count('off'), label: 'connections checked' },
            { value: count('ok'), label: 'working normally' },
            { value: count('slow'), label: count('slow') === 1 ? 'needs attention' : 'need attention', tone: count('slow') ? 'warn' : '' },
            { value: count('down'), label: 'with a problem', tone: count('down') ? 'bad' : '' },
          ]} />
          <div className="split">
            <section className="card col" style={{ flex: '2 1 520px' }}>
              <div className="row between">
                <h2>How modules connect</h2>
                <div className="row small soft" style={{ gap: '6px 18px' }}>
                  {(Object.keys(LOOK) as Status[]).map((s) => <span className="key" key={s}><svg aria-hidden="true" width="24" height="6"><path d="M0 3h24" stroke={LOOK[s].color} strokeWidth="3" strokeDasharray={LOOK[s].dash} /></svg>{LOOK[s].label}</span>)}
                </div>
              </div>
              <div className="scroll">
                <div className="map" role="group" aria-label="Map of the connections between modules, also listed in the table below">
                  <svg viewBox="0 0 790 332" fill="none" aria-hidden="true">
                    {links.map((l) => {
                      const look = LOOK[l.status as Status];
                      const on = l.id === current.id;
                      return (
                        <g key={l.id} onClick={() => setPicked(l.id)}>
                          <path d={LINES[l.id]} stroke="transparent" strokeWidth="22" />
                          <path d={LINES[l.id]} stroke={on && l.status === 'ok' ? 'var(--acc)' : look.color} strokeWidth={on ? 5 : 3} strokeDasharray={look.dash} />
                        </g>
                      );
                    })}
                  </svg>
                  {BOXES.map(([name, x, y]) => <div key={name} style={{ left: `${(x / 790) * 100}%`, top: `${(y / 332) * 100}%` }}>{name}</div>)}
                </div>
              </div>
            </section>
            <section className="card col" style={{ flex: '1 1 300px' }} aria-live="polite">
              <div><h2>{current.from} to {current.to}</h2><div className={`strong ${LOOK[current.status as Status].tone}`}>{LOOK[current.status as Status].label}</div></div>
              <p className="soft">{current.job}</p>
              <p className="soft">{current.detail}</p>
              <dl className="facts">
                <dt>Check took</dt><dd>{current.status === 'off' ? 'Not checked' : `${current.ms} ms`}</dd>
                <dt>Last problem</dt><dd>{when(current.lastProblemAt, 'None in 30 days')}</dd>
                <dt>Checked</dt><dd>{when(current.checkedAt)}</dd>
              </dl>
              <button className="btn primary" style={{ marginTop: 'auto' }} disabled={action.busy} onClick={() => action.run(async () => { await api('POST', '/health/run'); await reload(); })}>{action.busy ? 'Checking…' : 'Run check now'}</button>
            </section>
          </div>
          <section className="card">
            <h2 style={{ marginBottom: 8 }}>All connections</h2>
            <div className="scroll">
              <table className="log" style={{ minWidth: 760 }}>
                <thead><tr><th>Connection</th><th>Status</th><th>Check took</th><th>Last 24 hours</th><th>Details</th></tr></thead>
                <tbody>
                  {links.map((l) => (
                    <tr key={l.id}>
                      <td className="name">{l.from} to {l.to}</td>
                      <td className={LOOK[l.status as Status].tone}>{LOOK[l.status as Status].label}</td>
                      <td>{l.status === 'off' ? '' : `${l.ms} ms`}</td>
                      <td><div className="hours" role="img" aria-label={`${l.history.filter((h: Status) => h === 'slow' || h === 'down').length} of the last 24 hours had a problem`}>{l.history.map((h: Status | null, i: number) => <span key={i} style={{ background: h ? LOOK[h].color : 'var(--line)' }} />)}</div></td>
                      <td><button className="link" style={{ padding: 0 }} onClick={() => { setPicked(l.id); scrollTo({ top: 0, behavior: 'smooth' }); }}>{l.id === current.id ? 'Shown above' : 'Show'}</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </>
  );
}
