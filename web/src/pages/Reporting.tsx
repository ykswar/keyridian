import { useEffect, useState } from 'react';
import { api, useApi } from '../api.ts';
import { actionLabel, duration, isBadAction, plural, when } from '../format.ts';
import { Chips, Empty, Field, Figures, PageHead, Problem, useAction } from '../ui.tsx';

const GROUPS: [string, string][] = [['', 'Everything'], ['login', 'Sign-ins'], ['request', 'Requests'], ['session', 'Sessions'], ['credential', 'Credentials'], ['asset', 'Assets'], ['policy', 'Policies'], ['user', 'People'], ['role', 'Roles'], ['settings', 'Settings']];

const describe = (detail: Record<string, unknown>) =>
  Object.entries(detail).filter(([k, v]) => v !== '' && v !== null && !['request', 'session'].includes(k)).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ');

function AuditLog() {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [group, setGroup] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [older, setOlder] = useState<any[]>([]);
  const [verdict, setVerdict] = useState<{ ok: boolean; checked: number; brokenAt: number | null } | null>(null);
  const action = useAction();
  useEffect(() => {
    const timer = setTimeout(() => setQuery(q.trim()), 250);
    return () => clearTimeout(timer);
  }, [q]);
  const params = new URLSearchParams({ q: query, group });
  if (from) params.set('from', new Date(`${from}T00:00`).toISOString());
  if (to) {
    const end = new Date(`${to}T00:00`);
    end.setDate(end.getDate() + 1);
    params.set('to', end.toISOString());
  }
  const filter = params.toString();
  const { data, error } = useApi<any[]>(`/audit?${filter}`);
  useEffect(() => setOlder([]), [filter]);
  const rows = [...(data ?? []), ...older];
  const lastPage = older.length ? older.length % 100 !== 0 : (data?.length ?? 0) < 100;

  return (
    <section className="card col">
      <div className="row">
        <h2 style={{ marginRight: 'auto' }}>Audit log</h2>
        <button className="btn" disabled={action.busy} onClick={() => action.run(async () => setVerdict(await api('GET', '/audit/verify')))}>Check for tampering</button>
        <a className="btn" href={`/api/audit/export.csv?${filter}`} download>Export CSV</a>
      </div>
      {verdict && <div role="status" className={`notice ${verdict.ok ? '' : 'bad'}`}>{verdict.ok ? `All ${verdict.checked.toLocaleString()} entries are intact.` : `Entry ${verdict.brokenAt} was changed or removed outside Keyridian. The ${verdict.checked.toLocaleString()} entries before it are intact.`}</div>}
      <Problem>{error || action.error}</Problem>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <div className="search"><Field label="Contains"><input className="input" type="search" placeholder="Person, account, address" value={q} onChange={(e) => setQ(e.target.value)} /></Field></div>
        <Field label="About"><select className="input" value={group} onChange={(e) => setGroup(e.target.value)}>{GROUPS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select></Field>
        <Field label="From"><input className="input" type="date" value={from} onChange={(e) => setFrom(e.target.value)} /></Field>
        <Field label="Until"><input className="input" type="date" value={to} onChange={(e) => setTo(e.target.value)} /></Field>
      </div>
      <div className="scroll">
        <table className="log" style={{ minWidth: 860 }}>
          <thead><tr><th>No.</th><th>Time</th><th>Who</th><th>What happened</th><th>On</th><th>Details</th><th>From address</th></tr></thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.seq}>
                <td className="muted">{e.seq}</td><td className="nowrap">{when(e.at)}</td><td>{e.actor_name}</td><td className={isBadAction(e.action) ? 'bad' : ''}>{actionLabel(e.action)}</td><td>{e.target}</td>
                <td className="muted tiny" style={{ maxWidth: 320, overflowWrap: 'anywhere' }}>{describe(e.detail)}</td><td>{e.ip}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && !rows.length && <Empty>Nothing matches this filter.</Empty>}
      </div>
      {!lastPage && <button className="btn" disabled={action.busy} onClick={() => action.run(async () => { const next = await api('GET', `/audit?${filter}&before=${rows.at(-1).seq}`); setOlder([...older, ...next]); })}>Show older entries</button>}
    </section>
  );
}

function Table({ title, head, rows, empty }: { title: string; head: string[]; rows: (string | number)[][]; empty: string }) {
  return (
    <section className="card col">
      <h2>{title}</h2>
      {rows.length ? (
        <div className="scroll">
          <table className="log"><thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className={j ? '' : 'name'}>{c}</td>)}</tr>)}</tbody></table>
        </div>
      ) : <Empty>{empty}</Empty>}
    </section>
  );
}

function Reports() {
  const [days, setDays] = useState('30');
  const { data, error } = useApi(`/reports?days=${days}`);
  const count = (status: string) => data?.requests.find((r: any) => r.status === status)?.n ?? 0;
  return (
    <div className="stack">
      <Chips label="Period" value={days} options={[['7', '7 days'], ['30', '30 days'], ['90', '90 days'], ['365', '1 year']]} onChange={setDays} />
      <Problem>{error}</Problem>
      {data && (
        <>
          <Figures items={[
            { value: data.requests.reduce((n: number, r: any) => n + r.n, 0), label: 'requests' },
            { value: count('denied'), label: 'denied' },
            { value: data.sessions.n, label: 'sessions recorded' },
            { value: duration(data.sessions.ms), label: 'time in sessions' },
          ]} />
          <Table title="Who used access" head={['Person', 'Role', 'Requests', 'Denied', 'Sessions']} empty="Nobody asked for access in this period." rows={data.people.map((p: any) => [p.name, p.role, p.requests, p.denied, p.sessions])} />
          <Table title="Accounts asked for most" head={['Account', 'Policy', 'Requests', 'People']} empty="No account was asked for in this period." rows={data.accounts.map((a: any) => [a.name, a.policy, a.requests, a.people])} />
          <Table title="Are passwords rotated on time" head={['Policy', 'Schedule', 'Accounts', 'On time', 'Overdue', 'By hand']} empty="No accounts in the vault yet." rows={data.rotation.map((r: any) => [r.policy, r.rotation_days ? `Every ${plural(r.rotation_days, 'day')}` : 'None', r.accounts, r.on_time, r.overdue, r.manual])} />
          <Table title="Accounts nobody asked for" head={['Account', 'Last request']} empty="Every account that is older than this period was asked for at least once." rows={data.unused.map((u: any) => [u.name, when(u.last_request)])} />
        </>
      )}
    </div>
  );
}

export function Reporting() {
  const [tab, setTab] = useState<'log' | 'reports'>('log');
  return (
    <>
      <PageHead title="Reporting"><Chips label="View" value={tab} options={[['log', 'Audit log'], ['reports', 'Reports']]} onChange={setTab} /></PageHead>
      {tab === 'log' ? <AuditLog /> : <Reports />}
    </>
  );
}
