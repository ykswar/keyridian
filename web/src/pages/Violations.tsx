import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { OUTCOME, when } from '../format.ts';
import { useLog } from '../log.tsx';
import { ReplayView } from '../session-view.tsx';
import { Chips, Dialog, Empty, Figures, PageHead, Problem, useMe } from '../ui.tsx';

/** Only the commands that a command rule stopped. */
export function Violations() {
  const me = useMe();
  const [outcome, setOutcome] = useState('');
  const [open, setOpen] = useState<any>(null);
  const { data: counts, reload: recount } = useApi('/violations/summary', 10_000);
  const { rows, filter, action, reload, error, empty, search, dates, more } = useLog('/violations', 'id', { outcome }, 10_000);
  const unlock = (id: string) => action.run(async () => {
    await api('POST', `/records/${id}/lock`, { locked: false });
    await Promise.all([reload(), recount()]);
  });
  return (
    <>
      <PageHead title="Violation Center"><a className="btn" href={`/api/violations/export.csv?${filter}`} download>Export CSV</a></PageHead>
      <div className="stack">
        <Figures items={[
          { value: counts?.block ?? 0, label: 'blocked, last 30 days' },
          { value: counts?.suspend ?? 0, label: 'sessions suspended' },
          { value: counts?.terminate ?? 0, label: 'sessions ended' },
          { value: counts?.people ?? 0, label: 'people involved' },
        ]} />
        <Problem>{error}</Problem>
        <section className="card col">
          <p className="soft small">Commands on Linux that a rule stopped before they ran, and programs or windows on Windows that a rule closed right after they opened, and pages of web applications that a rule kept shut.{me.can('assets.view') && <> The rules are in <Link to="/policies?tab=commands">Policies</Link>.</>}</p>
          <div className="row" style={{ alignItems: 'flex-end' }}>
            {search('Command, person, server, rule')}
            {dates}
            <Chips label="What happened" value={outcome} options={[['', 'All'], ['block', 'Blocked'], ['suspend', 'Suspended'], ['terminate', 'Terminated']]} onChange={setOutcome} />
          </div>
          <div className="scroll">
            <table className="log" style={{ minWidth: 980 }}>
              {rows.length > 0 && <thead><tr><th>Time</th><th>Who</th><th>Access</th><th>Enclave</th><th>Command, program or page</th><th>Rule</th><th>What happened</th><th /></tr></thead>}
              <tbody>
                {rows.map((v) => (
                  <tr key={v.id}>
                    <td className="nowrap">{when(v.at)}</td><td className="name">{v.person}</td><td>{v.account} on {v.asset}<div className="muted tiny">{v.archetype}</div></td><td>{v.enclave ?? <span className="muted">None</span>}</td>
                    <td className="mono" style={{ maxWidth: 340 }}>{v.command}</td><td>{v.rule}</td>
                    <td className="bad">{OUTCOME[v.outcome]}{v.suspended && <div><span className="key tiny"><span className="dot" />Still suspended</span></div>}</td>
                    <td className="actions">
                      {v.suspended && me.can('records.control') && <button className="link" disabled={action.busy} onClick={() => unlock(v.session_id)}>Unlock</button>}
                      {v.ended ? <button className="link" onClick={() => setOpen(v)}>Replay</button> : <Link className="link" to="/records">Live session</Link>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {empty && <Empty>No violations here.</Empty>}
          </div>
          {more}
        </section>
      </div>
      {open && <Dialog wide title={`${open.person}: ${open.account} on ${open.asset}`} onClose={() => setOpen(null)}><ReplayView session={{ id: open.session_id, kind: open.kind }} from={open.offset_ms} /></Dialog>}
    </>
  );
}
