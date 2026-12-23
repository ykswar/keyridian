import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { actionLabel, clock, isBadAction, minutes, plural, timeLeft, TYPE } from '../format.ts';
import { Watch } from '../session-view.tsx';
import { Empty, Figures, PageHead, Problem, useAction, useMe } from '../ui.tsx';

function Search() {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setQuery(q.trim()), 200);
    return () => clearTimeout(timer);
  }, [q]);
  const { data } = useApi<{ kind: string; label: string; hint: string }[]>(query ? `/search?q=${encodeURIComponent(query)}` : null);
  const page: Record<string, string> = { asset: '/assets', account: '/credentials', person: '/users' };
  return (
    <div className="search">
      <input className="input" type="search" aria-label="Search accounts, servers or people" placeholder="Search accounts, servers or people" value={q} onChange={(e) => setQ(e.target.value)} />
      {query && data && (
        <ul className="found">
          {data.map((r) => (
            <li key={r.kind + r.label}>
              <Link to={`${page[r.kind]}?q=${encodeURIComponent(r.kind === 'account' ? r.label.split(' on ')[0] : r.label)}`}><span>{r.label}</span><span className="muted small">{r.hint}</span></Link>
            </li>
          ))}
          {!data.length && <li className="none muted">Nothing found.</li>}
        </ul>
      )}
    </div>
  );
}

function LiveSessions() {
  const me = useMe();
  const { data, reload } = useApi<any[]>('/records', 5000);
  const [picked, setPicked] = useState<string | null>(null);
  const { error, run, busy } = useAction();
  const live = (data ?? []).filter((r) => r.live);
  const current = live.find((r) => r.id === picked) ?? live[0];

  return (
    <section className="col" style={{ flex: '2.2 1 520px' }}>
      <h2>Live sessions</h2>
      {!current ? (
        <div className="card"><Empty>{data ? 'No session is open right now.' : 'Loading…'}</Empty></div>
      ) : (
        <>
          <div className="card flush">
            <div className="row between" style={{ padding: '12px 16px' }}>
              <div>
                <div className="strong">{current.person} on {current.asset}</div>
                <div className="small muted">{current.kind === 'desktop' ? 'RDP' : 'SSH'} as {current.account}, started {clock(current.started_at)}</div>
              </div>
              <span className="key small"><span className="dot" />{current.live.lockedBy ? 'Suspended by a rule' : current.live.locked ? 'Recording, input locked' : 'Recording'}</span>
            </div>
            <Watch key={current.id} session={current} onEnd={reload} />
            <div className="row" style={{ padding: '12px 16px' }}>
              <span className="small soft" style={{ flex: '1 1 180px' }}>Access ends at {clock(current.live.expiresAt)}, {timeLeft(current.live.expiresAt)}</span>
              {me.can('records.control') && (
                <button className="btn" disabled={busy} onClick={() => run(async () => { await api('POST', `/records/${current.id}/lock`, { locked: !current.live.locked }); await reload(); })}>
                  {current.live.locked ? 'Unlock input' : 'Lock input'}
                </button>
              )}
              {me.can('records.control') && (
                <button className="btn danger" disabled={busy} onClick={() => run(async () => { await api('POST', `/records/${current.id}/end`); await reload(); })}>End session</button>
              )}
            </div>
          </div>
          <Problem>{error}</Problem>
          <div className="session-cards">
            {live.map((s) => (
              <button key={s.id} className="session-card" aria-pressed={s.id === current.id} onClick={() => setPicked(s.id)}>
                <span className="strong">{s.asset}</span>
                <span className="small soft">{s.person}</span>
                <span className="tiny muted">{s.kind === 'desktop' ? 'RDP' : 'SSH'}, {timeLeft(s.live.expiresAt)}</span>
              </button>
            ))}
          </div>
        </>
      )}
    </section>
  );
}

function Approvals({ onDecided }: { onDecided: () => void }) {
  const me = useMe();
  const { data, reload } = useApi<any[]>('/requests', 10_000);
  const { busy, error, run } = useAction();
  const waiting = (data ?? []).filter((r) => r.status === 'pending' && r.requester_id !== me.id && !r.approvals.some((a: any) => a.userId === me.id));
  const decide = (id: string, decision: string) => run(async () => { await api('POST', `/requests/${id}/decision`, { decision }); await reload(); onDecided(); });
  return (
    <section className="col" style={{ flex: '1 1 320px' }}>
      <h2>Waiting for approval</h2>
      <div className="card" style={{ padding: '4px 16px', flex: 1 }}>
        <Problem>{error}</Problem>
        {waiting.slice(0, 5).map((r) => (
          <div className="ask" key={r.id}>
            <div>
              <div className="row between"><span className="strong">{r.requester}</span><span className="tiny muted">{clock(r.created_at)}</span></div>
              <div className="small soft">{r.account} on {r.asset} for {minutes(r.minutes)}{r.mode === 'reveal' && ', to see the password'}</div>
              <div className="small muted">{r.reason}{r.ticket && `, ${r.ticket}`}</div>
              {r.approvals_required > 1 && <div className="small muted">{r.approvals.length} of {r.approvals_required} approvals so far</div>}
            </div>
            <div className="row" style={{ gap: 8 }}>
              <button className="btn primary" disabled={busy} onClick={() => decide(r.id, 'approve')}>Approve</button>
              <button className="btn" disabled={busy} onClick={() => decide(r.id, 'deny')}>Deny</button>
            </div>
          </div>
        ))}
        {waiting.length > 5 && <p style={{ padding: '12px 0' }}><Link to="/requests">{plural(waiting.length - 5, 'more request')}</Link></p>}
        {data && !waiting.length && <Empty>Nothing is waiting for you.</Empty>}
      </div>
    </section>
  );
}

function MyAccess() {
  const { data } = useApi<any[]>('/requests', 10_000);
  const mine = (data ?? []).filter((r) => ['pending', 'approved'].includes(r.status));
  return (
    <section className="col" style={{ flex: '1 1 320px' }}>
      <h2>My access</h2>
      <div className="card" style={{ padding: '4px 16px', flex: 1 }}>
        {mine.map((r) => (
          <div className="ask" key={r.id}>
            <div className="strong">{r.account} on {r.asset}</div>
            <div className="small soft">{r.status === 'approved' ? timeLeft(r.expires_at) : 'Waiting for approval'}</div>
            {r.status === 'approved' && r.mode === 'session' && (r.live_session ? <div className="small muted">Session open</div> : <div><a className="btn primary sm" href={`/session/${r.id}`} target="_blank" rel="noreferrer">Connect</a></div>)}
          </div>
        ))}
        <p style={{ padding: '13px 0' }}><Link to="/requests">{mine.length ? 'Open my requests' : 'Ask for access'}</Link></p>
      </div>
    </section>
  );
}

function Rotation({ rows, onRetry }: { rows: any[]; onRetry: () => void }) {
  const me = useMe();
  const { busy, error, run } = useAction();
  const sum = (key: string) => rows.reduce((n, r) => n + r[key], 0);
  const parts = [['ok', 'On schedule', 'var(--bar)'], ['due', 'Due within a day', 'var(--due)'], ['failed', 'Failed', 'var(--fail)'], ['manual', 'Changed by hand', 'var(--line)']] as const;
  return (
    <section className="card col" style={{ flex: '1 1 360px' }}>
      <div className="row between">
        <h2>Password rotation</h2>
        {me.can('credentials.manage') && sum('failed') > 0 && (
          <button className="btn" disabled={busy} onClick={() => run(async () => { await api('POST', '/credentials/retry-failed'); onRetry(); })}>Retry failed</button>
        )}
      </div>
      <Problem>{error}</Problem>
      <div className="row small soft" style={{ gap: '6px 18px' }}>
        {parts.map(([key, label, color]) => <span className="key" key={key}><i style={{ background: color }} />{label} {sum(key)}</span>)}
      </div>
      {rows.map((r) => (
        <div key={r.type} className="col" style={{ gap: 6 }}>
          <div className="row between small"><span>{TYPE[r.type]}</span><span className="muted">{r.due} due, {r.failed} failed</span></div>
          <div className="bars">{parts.map(([key, label, color]) => r[key] > 0 && <div key={key} title={`${label}: ${r[key]}`} style={{ flex: r[key], background: color }} />)}</div>
        </div>
      ))}
      {!rows.length && <Empty>No accounts in the vault yet.</Empty>}
    </section>
  );
}

function FirstSteps() {
  return (
    <section className="card col">
      <h2>Get started</h2>
      <ol className="soft" style={{ margin: 0, paddingLeft: 20, display: 'grid', gap: 6 }}>
        <li><Link to="/assets">Onboard a server</Link> and confirm its host key.</li>
        <li><Link to="/credentials">Add an account</Link> on that server to the vault.</li>
        <li>Press Connect next to the account to open a recorded session.</li>
        <li><Link to="/users">Add the people</Link> who will ask for access. You approve their requests here.</li>
      </ol>
    </section>
  );
}

export function Dashboard() {
  const me = useMe();
  const { data, error, reload } = useApi('/dashboard', 10_000);
  const c = data?.counts;
  const approver = me.can('requests.approve');
  return (
    <>
      <PageHead title="Dashboard">{me.can('assets.view') && <Search />}</PageHead>
      <Problem>{error}</Problem>
      {c && (
        <div className="stack">
          <Figures items={[
            { value: c.live, label: me.can('records.view') ? `${c.live === 1 ? 'session' : 'sessions'} live, all recorded` : 'of your sessions open' },
            { value: c.pending, label: approver ? 'requests waiting for you' : 'of your requests waiting' },
            ...(c.accounts !== undefined ? [{ value: c.accounts.toLocaleString(), label: 'accounts in the vault' }, { value: c.failed, label: 'password rotations failed', tone: c.failed ? 'bad' as const : '' as const }] : []),
          ]} />
          {c.accounts === 0 && me.can('credentials.manage') && <FirstSteps />}
          <div className="split">
            {me.can('records.view') && <LiveSessions />}
            {approver ? <Approvals onDecided={reload} /> : me.can('requests.create') && <MyAccess />}
          </div>
          <div className="split">
            {data.rotation && <Rotation rows={data.rotation} onRetry={reload} />}
            {data.audit && (
              <section className="card" style={{ flex: '1.7 1 480px' }}>
                <div className="row between"><h2>Audit log</h2><Link to="/reporting">See all</Link></div>
                <div className="scroll">
                  <table className="log" style={{ minWidth: 520 }}>
                    <thead><tr><th>Time</th><th>Who</th><th>What happened</th><th>Account</th></tr></thead>
                    <tbody>
                      {data.audit.map((e: any) => (
                        <tr key={e.seq}><td>{clock(e.at)}</td><td>{e.actor_name}</td><td className={isBadAction(e.action) ? 'bad' : ''}>{actionLabel(e.action)}</td><td>{e.target}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        </div>
      )}
    </>
  );
}
