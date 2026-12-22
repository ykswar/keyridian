import { useEffect, useState } from 'react';
import { api, useApi } from '../api.ts';
import { actionLabel, duration, isBadAction, OUTCOME, plural, when } from '../format.ts';
import { Replay } from '../terminal.tsx';
import { Chips, Dialog, Empty, Field, Figures, PageHead, Problem, useAction, useMe } from '../ui.tsx';

const GROUPS: [string, string][] = [['', 'Everything'], ['login', 'Sign-ins'], ['request', 'Requests'], ['session', 'Sessions'], ['credential', 'Credentials'], ['asset', 'Assets'], ['command', 'Stopped commands'], ['rule', 'Command rules'], ['enclave', 'Enclaves'], ['archetype', 'Archetypes'], ['policy', 'Policies'], ['user', 'People'], ['role', 'Roles'], ['settings', 'Settings']];

const describe = (detail: Record<string, unknown>) =>
  Object.entries(detail).filter(([k, v]) => v !== '' && v !== null && !['request', 'session'].includes(k)).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ');

/** Search words and dates, and the pages of a list that is read newest first. */
function useLog(path: string, key: string, extra: Record<string, string>) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [older, setOlder] = useState<any[]>([]);
  const action = useAction();
  useEffect(() => {
    const timer = setTimeout(() => setQuery(q.trim()), 250);
    return () => clearTimeout(timer);
  }, [q]);
  const params = new URLSearchParams({ q: query, ...extra });
  if (from) params.set('from', new Date(`${from}T00:00`).toISOString());
  if (to) {
    const end = new Date(`${to}T00:00`);
    end.setDate(end.getDate() + 1);
    params.set('to', end.toISOString());
  }
  const filter = params.toString();
  const { data, error } = useApi<any[]>(`${path}?${filter}`);
  useEffect(() => setOlder([]), [filter]);
  const rows = [...(data ?? []), ...older];
  const lastPage = older.length ? older.length % 100 !== 0 : (data?.length ?? 0) < 100;
  return {
    rows, filter, action, error: error || action.error, empty: !!data && !rows.length,
    search: (placeholder: string) => <div className="search"><Field label="Contains"><input className="input" type="search" placeholder={placeholder} value={q} onChange={(e) => setQ(e.target.value)} /></Field></div>,
    dates: (
      <>
        <Field label="From"><input className="input" type="date" value={from} onChange={(e) => setFrom(e.target.value)} /></Field>
        <Field label="Until"><input className="input" type="date" value={to} onChange={(e) => setTo(e.target.value)} /></Field>
      </>
    ),
    more: !lastPage && <button className="btn" disabled={action.busy} onClick={() => action.run(async () => { const next = await api('GET', `${path}?${filter}&before=${rows.at(-1)[key]}`); setOlder([...older, ...next]); })}>Show older entries</button>,
  };
}

function AuditLog() {
  const [group, setGroup] = useState('');
  const [verdict, setVerdict] = useState<{ ok: boolean; checked: number; brokenAt: number | null } | null>(null);
  const { rows, filter, action, error, empty, search, dates, more } = useLog('/audit', 'seq', { group });

  return (
    <section className="card col">
      <div className="row">
        <h2 style={{ marginRight: 'auto' }}>Audit log</h2>
        <button className="btn" disabled={action.busy} onClick={() => action.run(async () => setVerdict(await api('GET', '/audit/verify')))}>Check for tampering</button>
        <a className="btn" href={`/api/audit/export.csv?${filter}`} download>Export CSV</a>
      </div>
      {verdict && <div role="status" className={`notice ${verdict.ok ? '' : 'bad'}`}>{verdict.ok ? `All ${verdict.checked.toLocaleString()} entries are intact.` : `Entry ${verdict.brokenAt} was changed or removed outside Keyridian. The ${verdict.checked.toLocaleString()} entries before it are intact.`}</div>}
      <Problem>{error}</Problem>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        {search('Person, account, address')}
        <Field label="About"><select className="input" value={group} onChange={(e) => setGroup(e.target.value)}>{GROUPS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select></Field>
        {dates}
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
        {empty && <Empty>Nothing matches this filter.</Empty>}
      </div>
      {more}
    </section>
  );
}

function CommandLog() {
  const me = useMe();
  const [outcome, setOutcome] = useState('');
  const [open, setOpen] = useState<any>(null);
  const { rows, filter, error, empty, search, dates, more } = useLog('/commands', 'id', { outcome });
  return (
    <section className="card col">
      <div className="row"><h2 style={{ marginRight: 'auto' }}>Commands</h2><a className="btn" href={`/api/commands/export.csv?${filter}`} download>Export CSV</a></div>
      <p className="soft small">Every command that people ran, or tried to run, in SSH sessions. Input the server hides, such as a password, shows as (hidden input).</p>
      <Problem>{error}</Problem>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        {search('Command, person, server, enclave')}
        <Field label="Show"><select className="input" value={outcome} onChange={(e) => setOutcome(e.target.value)}><option value="">Everything</option><option value="stopped">Stopped by a rule</option><option value="run">Ran</option></select></Field>
        {dates}
      </div>
      <div className="scroll">
        <table className="log" style={{ minWidth: 960 }}>
          <thead><tr><th>Time</th><th>Who</th><th>Access</th><th>Enclave</th><th>Command</th><th>Result</th><th /></tr></thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.id}>
                <td className="nowrap">{when(c.at)}</td><td>{c.person}</td><td>{c.account} on {c.asset}<div className="muted tiny">{c.archetype}</div></td><td>{c.enclave ?? <span className="muted">None</span>}</td>
                <td className="mono" style={{ maxWidth: 380 }}>{c.command}</td>
                <td className={c.outcome === 'run' ? '' : 'bad'}>{OUTCOME[c.outcome]}{c.rule && <div className="tiny">{c.rule}</div>}</td>
                <td className="actions">{me.can('records.view') && <button className="link" onClick={() => setOpen(c)}>Replay</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {empty && <Empty>No command matches this filter.</Empty>}
      </div>
      {more}
      {open && <Dialog wide title={`${open.person}: ${open.account} on ${open.asset}`} onClose={() => setOpen(null)}><Replay sessionId={open.session_id} /></Dialog>}
    </section>
  );
}

function PersonAccess({ person, onClose }: { person: any; onClose: () => void }) {
  const { data, error } = useApi<any[]>(`/matrix/${person.id}`);
  return (
    <Dialog wide title={`What ${person.name} can ask for`} onClose={onClose}>
      <Problem>{error}</Problem>
      <div className="scroll">
        <table className="log" style={{ minWidth: 760 }}>
          <thead><tr><th>Asset</th><th>Account</th><th>Enclave</th><th>Archetype</th><th>Policy</th><th>Last session</th></tr></thead>
          <tbody>
            {data?.map((r) => (
              <tr key={`${r.asset} ${r.account}`}>
                <td className="name">{r.asset}</td><td>{r.account}{r.open_now && <div><span className="key tiny"><span className="dot" />Access is open now</span></div>}</td><td>{r.enclave || <span className="muted">None</span>}</td><td>{r.archetype}</td>
                <td>{r.policy}<div className="muted tiny">{r.approvals ? plural(r.approvals, 'approval') : 'No approval needed'}</div></td><td>{when(r.last_session)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Dialog>
  );
}

function Matrix() {
  const [by, setBy] = useState<'enclave' | 'archetype'>('enclave');
  const { data, error } = useApi(`/matrix?by=${by}`);
  const [person, setPerson] = useState<any>(null);
  const cells = new Map<string, any>(data?.cells.map((c: any) => [`${c.person} ${c.group}`, c]));
  return (
    <section className="card col">
      <div className="row">
        <h2 style={{ marginRight: 'auto' }}>User matrix</h2>
        <Chips label="Columns" value={by} options={[['enclave', 'By enclave'], ['archetype', 'By archetype']]} onChange={setBy} />
        <a className="btn" href="/api/matrix/export.csv" download>Export CSV</a>
      </div>
      <p className="soft small">Who may ask for which accounts, from the role of the person and the policy of the account. Each cell counts the accounts; select it for the list.</p>
      <Problem>{error}</Problem>
      {data && (data.groups.length ? (
        <div className="scroll">
          <table className="log matrix">
            <thead><tr><th>Person</th>{data.groups.map((g: any) => <th key={g.id ?? 'none'}>{g.name ?? 'No enclave'}<div>{plural(g.assets, 'asset')}, {plural(g.accounts, 'account')}</div></th>)}</tr></thead>
            <tbody>
              {data.people.map((p: any) => (
                <tr key={p.id}>
                  <td className="name">{p.name}<div className="muted tiny" style={{ fontWeight: 400 }}>{p.role}</div></td>
                  {data.groups.map((g: any) => {
                    const cell = cells.get(`${p.id} ${g.id}`);
                    return <td key={g.id ?? 'none'}>{cell ? <button type="button" onClick={() => setPerson(p)}>{plural(cell.accounts, 'account')}{cell.open_now > 0 && <div><span className="key tiny"><span className="dot" />{cell.open_now} open now</span></div>}</button> : <span className="muted">None</span>}</td>;
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <Empty>The matrix fills up once assets have accounts.</Empty>)}
      {person && <PersonAccess person={person} onClose={() => setPerson(null)} />}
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
          <Table title="Commands stopped by a rule" head={['Person', 'Rule', 'Result', 'Times', 'Last']} empty="No rule stopped a command in this period." rows={data.stopped.map((x: any) => [x.name, x.rule, OUTCOME[x.outcome], x.n, when(x.last)])} />
          <Table title="Accounts asked for most" head={['Account', 'Policy', 'Requests', 'People']} empty="No account was asked for in this period." rows={data.accounts.map((a: any) => [a.name, a.policy, a.requests, a.people])} />
          <Table title="Are passwords rotated on time" head={['Policy', 'Schedule', 'Accounts', 'On time', 'Overdue', 'By hand']} empty="No accounts in the vault yet." rows={data.rotation.map((r: any) => [r.policy, r.rotation_days ? `Every ${plural(r.rotation_days, 'day')}` : 'None', r.accounts, r.on_time, r.overdue, r.manual])} />
          <Table title="Accounts nobody asked for" head={['Account', 'Last request']} empty="Every account that is older than this period was asked for at least once." rows={data.unused.map((u: any) => [u.name, when(u.last_request)])} />
        </>
      )}
    </div>
  );
}

export function Reporting() {
  const [tab, setTab] = useState<'log' | 'commands' | 'matrix' | 'reports'>('log');
  return (
    <>
      <PageHead title="Reporting"><Chips label="View" value={tab} options={[['log', 'Audit log'], ['commands', 'Commands'], ['matrix', 'User matrix'], ['reports', 'Reports']]} onChange={setTab} /></PageHead>
      {tab === 'log' ? <AuditLog /> : tab === 'commands' ? <CommandLog /> : tab === 'matrix' ? <Matrix /> : <Reports />}
    </>
  );
}
