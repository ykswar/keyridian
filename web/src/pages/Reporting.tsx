import { useState } from 'react';
import type { ReactNode } from 'react';
import { api, useApi } from '../api.ts';
import { actionLabel, bytes, duration, isBadAction, isoDay, OUTCOME, plural, startOf, when } from '../format.ts';
import { useLog } from '../log.tsx';
import { ReplayView } from '../session-view.tsx';
import { Chips, Dialog, Empty, Field, Figures, PageHead, Problem, useAction, useMe } from '../ui.tsx';

const GROUPS: [string, string][] = [['', 'Everything'], ['login', 'Sign-ins'], ['request', 'Requests'], ['session', 'Sessions'], ['file', 'Files'], ['credential', 'Credentials'], ['asset', 'Assets'], ['command', 'Stopped commands'], ['rule', 'Command rules'], ['enclave', 'Enclaves'], ['archetype', 'Archetypes'], ['policy', 'Policies'], ['user', 'People'], ['role', 'Roles'], ['settings', 'Settings']];

const describe = (detail: Record<string, unknown>) =>
  Object.entries(detail).filter(([k, v]) => v !== '' && v !== null && !['request', 'session'].includes(k)).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ');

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
      <div className="row"><h2 style={{ marginRight: 'auto' }}>Activity</h2><a className="btn" href={`/api/commands/export.csv?${filter}`} download>Export CSV</a></div>
      <p className="soft small">Every command that people ran or tried to run over SSH, the programs they opened on Windows, and the pages they opened in web applications. Input the server hides, such as a password, shows as (hidden input).</p>
      <Problem>{error}</Problem>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        {search('Command, person, server, enclave')}
        <Field label="Show"><select className="input" value={outcome} onChange={(e) => setOutcome(e.target.value)}><option value="">Everything</option><option value="stopped">Stopped by a rule</option><option value="run">Ran</option></select></Field>
        {dates}
      </div>
      <div className="scroll">
        <table className="log" style={{ minWidth: 960 }}>
          <thead><tr><th>Time</th><th>Who</th><th>Access</th><th>Enclave</th><th>Command, program or page</th><th>Result</th><th /></tr></thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.id}>
                <td className="nowrap">{when(c.at)}</td><td>{c.person}</td><td>{c.account} on {c.asset}<div className="muted tiny">{c.archetype}</div></td><td>{c.enclave ?? <span className="muted">None</span>}</td>
                <td className="mono" style={{ maxWidth: 380 }}>{c.command}</td>
                <td className={c.outcome === 'run' ? '' : 'bad'}>{OUTCOME[c.outcome]}{c.rule && <div className="tiny">{c.rule}</div>}</td>
                <td className="actions">{me.can('records.view') && c.ended && <button className="link" onClick={() => setOpen(c)}>Replay</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {empty && <Empty>No command matches this filter.</Empty>}
      </div>
      {more}
      {open && <Dialog wide title={`${open.person}: ${open.account} on ${open.asset}`} onClose={() => setOpen(null)}><ReplayView session={{ id: open.session_id, kind: open.kind }} from={open.offset_ms} /></Dialog>}
    </section>
  );
}

function PersonAccess({ person, onClose }: { person: any; onClose: () => void }) {
  const { data, error } = useApi<any[]>(`/matrix/${person.id}`);
  return (
    <Dialog wide title={`What ${person.name} can reach`} onClose={onClose}>
      <Problem>{error}</Problem>
      <div className="scroll">
        <table className="log" style={{ minWidth: 760 }}>
          <thead><tr><th>Asset</th><th>Account</th><th>Enclave</th><th>Archetype</th><th>Policy</th><th>Last session</th></tr></thead>
          <tbody>
            {data?.map((r) => (
              <tr key={`${r.asset} ${r.account}`}>
                <td className="name">{r.asset}</td><td>{r.account}{r.open_now && <div><span className="key tiny"><span className="dot" />Access is open now</span></div>}</td><td>{r.enclave || <span className="muted">None</span>}</td><td>{r.archetype}</td>
                <td>{r.policy}<div className="muted tiny">{r.access === 'direct' ? 'Directly, without a request' : r.approvals ? plural(r.approvals, 'approval') : 'No approval needed'}</div></td><td>{when(r.last_session)}</td>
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
      <p className="soft small">Who can reach which accounts, from the role of the person and the policy of the account. Administrators open them directly, everyone else asks first. Each cell counts the accounts; select it for the list.</p>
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

const RANGES = [['today', 'Today'], ['7', '7 days'], ['30', '30 days'], ['90', '90 days'], ['custom', 'Custom']] as const;
type Range = (typeof RANGES)[number][0];
export interface Period { range: Range; from: string; until: string; enclave: string }

const daysAgo = (n: number) => {
  const day = new Date();
  day.setDate(day.getDate() - n);
  return isoDay(day);
};
const newPeriod = (): Period => ({ range: '30', from: daysAgo(29), until: daysAgo(0), enclave: '' });

/** The query for a period of whole days, in the time zone of the reader. */
function query({ from, until, enclave }: Period): string {
  return new URLSearchParams({ from: startOf(from).toISOString(), to: startOf(until, 1).toISOString(), enclave }).toString();
}

function PeriodBar({ value, onChange }: { value: Period; onChange: (p: Period) => void }) {
  const { data: enclaves } = useApi<any[]>('/enclaves');
  const pick = (range: Range) => onChange({ ...value, range, ...(range !== 'custom' && { from: daysAgo(range === 'today' ? 0 : Number(range) - 1), until: daysAgo(0) }) });
  // A cleared date field would leave no period at all, so the last one stays.
  const day = (change: Partial<Period>) => (change.from ?? change.until) && onChange({ ...value, range: 'custom', ...change });
  return (
    <div className="row no-print" style={{ alignItems: 'flex-end' }}>
      <Chips label="Period" value={value.range} options={RANGES.map(([id, label]) => [id, label])} onChange={pick} />
      <Field label="From"><input className="input" type="date" max={value.until} value={value.from} onChange={(e) => day({ from: e.target.value })} /></Field>
      <Field label="Until"><input className="input" type="date" min={value.from} value={value.until} onChange={(e) => day({ until: e.target.value })} /></Field>
      <Field label="Enclave">
        <select className="input" value={value.enclave} onChange={(e) => onChange({ ...value, enclave: e.target.value })}>
          <option value="">All enclaves</option>{enclaves?.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}<option value="none">No enclave</option>
        </select>
      </Field>
    </div>
  );
}

/** Title, period and the ways to take a report along. */
function ReportHead({ title, name, period, children }: { title: string; name?: string; period: Period; children: ReactNode }) {
  return (
    <>
      <div className="row">
        <h2 style={{ marginRight: 'auto' }}>{title}</h2>
        <button className="btn no-print" onClick={() => print()}>Print or save as PDF</button>
        {name && <a className="btn no-print" href={`/api/reports/${name}.csv?${query(period)}`} download={`keyridian-${name}-${period.from}-to-${period.until}.csv`}>Export CSV</a>}
      </div>
      <p className="print-only small">Keyridian report from {period.from} until {period.until}, made {new Date().toLocaleString()}</p>
      <p className="soft small">{children}</p>
    </>
  );
}

const ROTATION: Record<string, { label: string; tone?: string }> = {
  rotated: { label: 'Rotated' }, failed: { label: 'Failed', tone: 'bad' }, overdue: { label: 'Overdue', tone: 'bad' }, waiting: { label: 'Not due yet' }, manual: { label: 'Not automatic', tone: 'warn' },
};

function Compliance({ period }: { period: Period }) {
  const { data, error } = useApi<any[]>(`/reports/compliance?${query(period)}`);
  const [show, setShow] = useState('');
  const count = (...states: string[]) => data?.filter((r) => states.includes(r.status)).length ?? 0;
  const scheduled = data?.filter((r) => r.withinPolicy !== 'no schedule') ?? [];
  const shown = data?.filter((r) => !show || (show === 'not' ? r.status !== 'rotated' : r.status === show)) ?? [];
  return (
    <>
      <Figures items={[
        { value: count('rotated'), label: 'rotated in this period' },
        { value: count('failed'), label: 'failed', tone: count('failed') ? 'bad' : '' },
        { value: count('overdue', 'waiting', 'manual'), label: 'not rotated', tone: count('overdue') ? 'bad' : '' },
        { value: scheduled.length ? `${Math.floor((scheduled.filter((r) => r.withinPolicy === 'yes').length / scheduled.length) * 100)}%` : 'None', label: scheduled.length ? 'of scheduled accounts within policy' : 'on a schedule' },
      ]} />
      <section className="card col">
        <ReportHead title="Password rotation" name="compliance" period={period}>Every account in the vault: whether its password was rotated in this period, and if not, why not. An account is within policy when its password is no older than the schedule of its policy allows. A password that was never rotated counts from the day it was added.</ReportHead>
        <div className="no-print"><Chips label="Show" value={show} options={[['', 'All'], ['rotated', 'Rotated'], ['not', 'Not rotated'], ['failed', 'Failed'], ['overdue', 'Overdue']]} onChange={setShow} /></div>
        <Problem>{error}</Problem>
        <div className="scroll">
          <table className="log" style={{ minWidth: 960 }}>
            {shown.length > 0 && <thead><tr><th>Account</th><th>Platform</th><th>Enclave</th><th>Policy</th><th>Result</th><th>Why not</th><th>Last rotated</th><th>Within policy</th></tr></thead>}
            <tbody>
              {shown.map((r) => (
                <tr key={r.id}>
                  <td className="name">{r.account}<div className="muted tiny" style={{ fontWeight: 400 }}>{r.asset}</div></td><td>{r.platform}</td><td>{r.enclave ?? <span className="muted">None</span>}</td>
                  <td>{r.policy}<div className="muted tiny">{r.rotation_days ? `Every ${plural(r.rotation_days, 'day')}` : 'No schedule'}</div></td>
                  <td><span className={ROTATION[r.status].tone}>{ROTATION[r.status].label}</span>{(r.rotations > 1 || r.failures > 0) && <div className="muted tiny">{[r.rotations && `${r.rotations} worked`, r.failures && `${r.failures} failed`].filter(Boolean).join(', ')}</div>}</td>
                  <td style={{ maxWidth: 300, overflowWrap: 'anywhere' }}>{r.reason}</td><td>{when(r.rotated_at)}</td>
                  <td className={r.withinPolicy === 'no' ? 'bad' : ''}>{{ yes: 'Yes', no: 'No' }[r.withinPolicy as string] ?? <span className="muted">No schedule</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data && !shown.length && <Empty>{data.length ? 'No account has this result.' : 'No accounts were in the vault in this period.'}</Empty>}
        </div>
      </section>
    </>
  );
}

function People({ period }: { period: Period }) {
  const { data, error } = useApi<any[]>(`/reports/people?${query(period)}`);
  const [person, setPerson] = useState<any>(null);
  return (
    <>
      <section className="card col">
        <ReportHead title="All users" name="people" period={period}>Everyone who can sign in to Keyridian, the enclaves and accounts they can reach now, directly or with a request, and what they did in this period. Select a number of accounts for the list.</ReportHead>
        <Problem>{error}</Problem>
        <div className="scroll">
          <table className="log" style={{ minWidth: 960 }}>
            <thead><tr><th>Person</th><th>Role</th><th>Enclaves</th><th>Can reach</th><th>Requests</th><th>Sessions</th><th>Violations</th><th>Last sign-in</th></tr></thead>
            <tbody>
              {data?.map((p) => (
                <tr key={p.id}>
                  <td className="name">{p.person}<div className="muted tiny" style={{ fontWeight: 400 }}>{p.username}{p.status === 'off' && ', turned off'}</div></td><td>{p.role}<div className={`tiny ${p.two_step ? 'muted' : 'warn'}`}>{p.two_step ? 'Two-step sign-in' : 'No two-step sign-in'}</div></td>
                  <td style={{ maxWidth: 260 }}>{p.enclaves.join(', ') || <span className="muted">None</span>}</td>
                  <td>{p.accounts ? <button className="link" style={{ padding: 0 }} onClick={() => setPerson({ id: p.id, name: p.person })}>{plural(p.accounts, 'account')}</button> : <span className="muted">Nothing</span>}{p.accounts > 0 && <div className="muted tiny">on {plural(p.assets, 'asset')}</div>}</td>
                  <td>{p.requests}</td><td>{p.sessions}</td><td className={p.violations ? 'bad' : ''}>{p.violations}</td><td>{when(p.last_sign_in)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <Matrix />
      {person && <PersonAccess person={person} onClose={() => setPerson(null)} />}
    </>
  );
}

const Cut = ({ rows }: { rows?: any[] }) => (rows && rows.length >= 1000 ? <p className="small warn">Only the newest 1,000 are shown here. The CSV file has all of them.</p> : null);

function TargetAccess({ period }: { period: Period }) {
  const me = useMe();
  const { data, error } = useApi<any[]>(`/reports/access?${query(period)}`);
  const [open, setOpen] = useState<any>(null);
  return (
    <section className="card col">
      <ReportHead title="Access to targets" name="access" period={period}>Every session on a server or web application, and every password that was shown, with who approved it. What people did inside a session is under Activity.</ReportHead>
      <Problem>{error}</Problem>
      <Cut rows={data} />
      <div className="scroll">
        <table className="log" style={{ minWidth: 1000 }}>
          {!!data?.length && <thead><tr><th>Started</th><th>Who</th><th>Target</th><th>Enclave</th><th>Length</th><th>Reason</th><th>Approved by</th><th>Activity</th><th>How it ended</th><th /></tr></thead>}
          <tbody>
            {data?.map((r, i) => (
              <tr key={r.session_id ?? `reveal ${i}`}>
                <td className="nowrap">{when(r.started)}</td><td className="name">{r.person}<div className="muted tiny" style={{ fontWeight: 400 }}>{r.from_address}</div></td><td>{r.account} on {r.asset}<div className="muted tiny">{r.platform}</div></td><td>{r.enclave ?? <span className="muted">None</span>}</td>
                <td>{r.kind === 'reveal' ? <span className="muted">Password shown</span> : r.ended ? duration(r.duration_ms) : 'Still open'}</td>
                <td style={{ maxWidth: 200 }}>{r.reason}{r.ticket && <div className="muted tiny">{r.ticket}</div>}</td><td>{r.approved_by || <span className="muted">{r.direct ? 'Direct access' : 'No approval needed'}</span>}</td>
                <td>{r.kind === 'reveal' ? '' : r.actions}{r.violations > 0 && <div className="bad tiny">{plural(r.violations, 'stopped', 'stopped')}</div>}</td><td>{r.how_it_ended}</td>
                <td className="actions no-print">{me.can('records.view') && r.ended && r.recording_state !== 'purged' && <button className="link" onClick={() => setOpen(r)}>Replay</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && !data.length && <Empty>Nobody used a target in this period.</Empty>}
      </div>
      {open && <Dialog wide title={`${open.person}: ${open.account} on ${open.asset}`} onClose={() => setOpen(null)}><ReplayView session={{ id: open.session_id, kind: open.kind }} /></Dialog>}
    </section>
  );
}

function FileReport({ period }: { period: Period }) {
  const { data, error } = useApi<any[]>(`/reports/files?${query(period)}`);
  const done = (direction: string) => data?.filter((f) => f.direction === direction && f.status === 'done').length ?? 0;
  return (
    <>
      <Figures items={[
        { value: done('upload'), label: 'uploaded' }, { value: done('download'), label: 'downloaded' },
        { value: bytes(data?.reduce((n, f) => n + Number(f.bytes), 0) ?? 0), label: 'moved' }, { value: new Set(data?.map((f) => f.person)).size, label: 'people involved' },
      ]} />
      <section className="card col">
        <ReportHead title="Files" name="files" period={period}>Every file that someone uploaded or downloaded during a session. The CSV file also has the SHA-256 of each file, to recognize it later.</ReportHead>
        <Problem>{error}</Problem>
        <Cut rows={data} />
        <div className="scroll">
          <table className="log" style={{ minWidth: 900 }}>
            {!!data?.length && <thead><tr><th>Time</th><th>Who</th><th>Target</th><th>Enclave</th><th>Direction</th><th>File</th><th>Size</th><th>Result</th></tr></thead>}
            <tbody>
              {data?.map((f) => (
                <tr key={f.id}><td className="nowrap">{when(f.at)}</td><td className="name">{f.person}</td><td>{f.account} on {f.asset}<div className="muted tiny">{f.platform}</div></td><td>{f.enclave ?? <span className="muted">None</span>}</td><td>{f.direction === 'upload' ? 'Upload' : 'Download'}</td><td className="mono" style={{ maxWidth: 340, overflowWrap: 'anywhere' }}>{f.path}</td><td className="nowrap">{bytes(Number(f.bytes))}</td><td className={f.status === 'failed' ? 'bad' : ''}>{f.status === 'done' ? 'Complete' : f.status === 'started' ? 'Busy' : f.error}</td></tr>
              ))}
            </tbody>
          </table>
          {data && !data.length && <Empty>Nobody moved a file in this period.</Empty>}
        </div>
      </section>
    </>
  );
}

function ViolationReport({ period }: { period: Period }) {
  const { data, error } = useApi<any[]>(`/reports/violations?${query(period)}`);
  const count = (outcome: string) => data?.filter((v) => v.outcome === outcome).length ?? 0;
  const top = new Map<string, any>();
  for (const v of data ?? []) {
    const key = `${v.person}\n${v.rule}`;
    const seen = top.get(key);
    // The newest comes first.
    top.set(key, seen ? { ...seen, n: seen.n + 1 } : { person: v.person, rule: v.rule, n: 1, last: v.at });
  }
  return (
    <>
      <Figures items={[
        { value: count('block'), label: 'blocked' }, { value: count('suspend'), label: 'sessions suspended' }, { value: count('terminate'), label: 'sessions ended' },
        { value: new Set(data?.map((v) => v.person)).size, label: 'people involved' },
      ]} />
      <section className="card col">
        <ReportHead title="Violations" name="violations" period={period}>Commands, programs and pages that a command rule stopped in this period. To replay a session or unlock it, use Violation Center.</ReportHead>
        <Problem>{error}</Problem>
        <Cut rows={data} />
        <div className="scroll">
          <table className="log" style={{ minWidth: 900 }}>
            {!!data?.length && <thead><tr><th>Time</th><th>Who</th><th>Target</th><th>Enclave</th><th>Command, program or page</th><th>Rule</th><th>What happened</th></tr></thead>}
            <tbody>
              {data?.map((v) => (
                <tr key={v.id}><td className="nowrap">{when(v.at)}</td><td className="name">{v.person}</td><td>{v.account} on {v.asset}<div className="muted tiny">{v.archetype}</div></td><td>{v.enclave ?? <span className="muted">None</span>}</td><td className="mono" style={{ maxWidth: 340 }}>{v.command}</td><td>{v.rule}</td><td className="bad">{OUTCOME[v.outcome]}</td></tr>
              ))}
            </tbody>
          </table>
          {data && !data.length && <Empty>No rule was broken in this period.</Empty>}
        </div>
      </section>
      {top.size > 0 && <Table title="Per person and rule" head={['Person', 'Rule', 'Times', 'Last']} empty="" rows={[...top.values()].sort((a, b) => b.n - a.n).map((t) => [t.person, t.rule, t.n, when(t.last)])} />}
    </>
  );
}

function Usage({ period }: { period: Period }) {
  const { data, error } = useApi(`/reports/usage?${query(period)}`);
  const count = (status: string) => data?.requests.find((r: any) => r.status === status)?.n ?? 0;
  return (
    <>
      <Problem>{error}</Problem>
      {data && (
        <>
          <Figures items={[
            { value: data.requests.reduce((n: number, r: any) => n + r.n, 0), label: 'requests' },
            { value: count('denied'), label: 'denied' },
            { value: data.sessions.n, label: 'sessions recorded' },
            { value: duration(data.sessions.ms), label: 'time in sessions' },
          ]} />
          <Table title="Accounts asked for most" head={['Account', 'Policy', 'Requests', 'People']} empty="No account was asked for in this period." rows={data.accounts.map((a: any) => [a.name, a.policy, a.requests, a.people])} />
          <Table title="Accounts nobody asked for" head={['Account', 'Last request']} empty="Every account that is older than this period was asked for at least once." rows={data.unused.map((u: any) => [u.name, when(u.last_request)])} />
        </>
      )}
    </>
  );
}

const REPORTS = { compliance: Compliance, people: People, access: TargetAccess, files: FileReport, violations: ViolationReport, usage: Usage };

export function Reporting() {
  const [tab, setTab] = useState<keyof typeof REPORTS | 'commands' | 'log'>('compliance');
  const [period, setPeriod] = useState(newPeriod);
  const Report = tab === 'log' || tab === 'commands' ? null : REPORTS[tab];
  return (
    <>
      <PageHead title="Reporting">
        <Chips label="View" value={tab} options={[['compliance', 'Rotation'], ['people', 'Users'], ['access', 'Access'], ['files', 'Files'], ['violations', 'Violations'], ['usage', 'Usage'], ['commands', 'Activity'], ['log', 'Audit log']]} onChange={setTab} />
      </PageHead>
      {Report ? <div className="stack"><PeriodBar value={period} onChange={setPeriod} /><Report period={period} /></div> : tab === 'log' ? <AuditLog /> : <CommandLog />}
    </>
  );
}
