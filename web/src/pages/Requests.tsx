import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { minutes, plural, timeLeft, when } from '../format.ts';
import { Chips, Dialog, Empty, Field, Figures, FormDialog, PageHead, Problem, Secret, useAction, useMe } from '../ui.tsx';

const STATUS: Record<string, string> = {
  pending: 'Waiting', approved: 'Active', denied: 'Denied', cancelled: 'Cancelled', revoked: 'Revoked', finished: 'Handed back', expired: 'Ran out',
};

const SESSION: Record<string, string> = { ssh: 'Recorded SSH session', rdp: 'Recorded desktop session', web: 'Recorded browser session' };

function NewRequest({ onClose, onDone }: { onClose: () => void; onDone: (status: string) => void }) {
  const { data: options, error } = useApi<any[]>('/requests/options');
  const [form, setForm] = useState({ credentialId: '', mode: 'session', reason: '', ticket: '', minutes: 60 });
  const [filter, setFilter] = useState('');
  const list = useMemo(() => (options ?? []).filter((o) => `${o.account} ${o.asset}`.toLowerCase().includes(filter.trim().toLowerCase())), [options, filter]);
  const picked = options?.find((o) => o.id === form.credentialId);
  const modes: [string, string][] = picked ? [...(SESSION[picked.protocol] ? [['session', SESSION[picked.protocol]] as [string, string]] : []), ...(picked.allow_reveal ? [['reveal', picked.kind === 'ssh_key' ? 'See the private key' : 'See the password'] as [string, string]] : [])] : [];
  const mode = modes.some(([id]) => id === form.mode) ? form.mode : (modes[0]?.[0] ?? '');
  const times = [15, 30, 60, 120, 240, 480, 1440].filter((m) => picked && m <= picked.max_minutes);
  if (picked && !times.includes(picked.max_minutes)) times.push(picked.max_minutes);
  const length = times.includes(form.minutes) ? form.minutes : times.at(-1);

  return (
    <FormDialog title="Ask for access" submit="Send request" onClose={onClose} onSubmit={async () => {
      const made = await api('POST', '/requests', { ...form, mode, minutes: length });
      onDone(made.status);
    }}>
      <Problem>{error}</Problem>
      {(options?.length ?? 0) > 8 && <input className="input" type="search" aria-label="Filter accounts" placeholder="Filter accounts" value={filter} onChange={(e) => setFilter(e.target.value)} />}
      <Field label="Account" hint={options && !options.length ? 'No policy lets your role ask for an account yet.' : undefined}>
        <select className="input" required value={form.credentialId} onChange={(e) => setForm({ ...form, credentialId: e.target.value })}>
          <option value="">Choose an account</option>
          {list.map((o) => <option key={o.id} value={o.id}>{o.account} on {o.asset}</option>)}
        </select>
      </Field>
      {picked && !modes.length && <div className="notice warn">Sessions open on SSH, RDP and web assets only, and the {picked.policy} policy does not allow showing the password.</div>}
      {picked && modes.length > 0 && (
        <>
          <div className="notice">{picked.policy} policy: {picked.approvals_required ? `${plural(picked.approvals_required, 'approval')} needed` : 'no approval needed'}, at most {minutes(picked.max_minutes)}.</div>
          {modes.length > 1 && <Chips label="Kind of access" value={mode} options={modes} onChange={(m) => setForm({ ...form, mode: m })} />}
          <Field label="For how long">
            <select className="input" value={length} onChange={(e) => setForm({ ...form, minutes: Number(e.target.value) })}>
              {times.map((m) => <option key={m} value={m}>{minutes(m)}</option>)}
            </select>
          </Field>
          <Field label="Why do you need it"><textarea className="input" required maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} /></Field>
          <Field label={picked.ticket_required ? 'Ticket number' : 'Ticket number, if you have one'}>
            <input className="input" required={picked.ticket_required} maxLength={80} value={form.ticket} onChange={(e) => setForm({ ...form, ticket: e.target.value })} />
          </Field>
        </>
      )}
    </FormDialog>
  );
}

export function Reveal({ request, onClose }: { request: any; onClose: () => void }) {
  const [secret, setSecret] = useState('');
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`${request.account} on ${request.asset}`} onClose={onClose}>
      <p className="soft">Showing it is written to the audit log with your name.</p>
      <Problem>{error}</Problem>
      {secret ? <Secret value={secret} /> : <button className="btn primary" disabled={busy} onClick={() => run(async () => setSecret((await api('POST', `/requests/${request.id}/reveal`)).secret))}>Show it now</button>}
    </Dialog>
  );
}

export function Requests() {
  const me = useMe();
  const { data, error, reload } = useApi<any[]>('/requests', 5000);
  const [filter, setFilter] = useState<'open' | 'mine' | 'closed'>('open');
  const [asking, setAsking] = useState(false);
  const [sent, setSent] = useState('');
  const [revealing, setRevealing] = useState<any>(null);
  const [denying, setDenying] = useState<any>(null);
  const [note, setNote] = useState('');
  const action = useAction();
  const all = data ?? [];
  const approver = me.can('requests.approve');
  const decidable = (r: any) => approver && r.status === 'pending' && r.requester_id !== me.id && !r.approvals.some((a: any) => a.userId === me.id);
  const isOpen = (r: any) => ['pending', 'approved'].includes(r.status);
  const shown = all.filter((r) => (filter === 'mine' ? r.requester_id === me.id : filter === 'open' ? isOpen(r) : !isOpen(r)));
  const post = (path: string, body?: object) => action.run(async () => { await api('POST', path, body); await reload(); });

  return (
    <>
      <PageHead title="Requests">{me.can('access.direct') ? <Link className="btn" to="/credentials">Open an account directly</Link> : me.can('requests.create') && <button className="btn primary" onClick={() => { setAsking(true); setSent(''); }}>Ask for access</button>}</PageHead>
      <div className="stack">
        <Figures items={[
          { value: all.filter(decidable).length, label: 'waiting for you' },
          { value: all.filter((r) => r.status === 'pending').length, label: 'waiting in total' },
          { value: all.filter((r) => r.status === 'approved').length, label: 'active right now' },
          { value: all.filter((r) => r.status === 'denied').length, label: 'denied recently' },
        ]} />
        {sent && <div className="notice" role="status">{sent}</div>}
        <Problem>{error || action.error}</Problem>
        <section className="card col">
          <Chips label="Show" value={filter} options={[['open', 'Open'], ['mine', 'Mine'], ['closed', 'Closed']]} onChange={setFilter} />
          <div className="scroll">
            <table className="log" style={{ minWidth: 860 }}>
              <thead><tr><th>Who</th><th>Access</th><th>Why</th><th>Asked</th><th>Status</th><th /></tr></thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.id}>
                    <td className="name">{r.requester}</td>
                    <td>{r.account} on {r.asset}<div className="muted tiny">{r.mode === 'reveal' ? 'See the password' : r.protocol === 'web' ? 'Browser session' : r.protocol === 'rdp' ? 'Desktop session' : 'SSH session'}, {minutes(r.minutes)}</div></td>
                    <td style={{ maxWidth: 280 }}>{r.reason}{r.ticket && <div className="muted tiny">{r.ticket}</div>}</td>
                    <td className="nowrap">{when(r.created_at)}</td>
                    <td>
                      <span className={r.status === 'denied' || r.status === 'revoked' ? 'bad' : r.status === 'pending' ? 'warn' : ''}>{STATUS[r.status]}</span>
                      <div className="muted tiny">
                        {r.status === 'approved' && timeLeft(r.expires_at)}
                        {r.status === 'pending' && `${r.approvals.length} of ${r.approvals_required} approvals`}
                      </div>
                      {r.approvals.map((a: any) => <div key={a.userId} className="muted tiny">{a.decision === 'approve' ? 'Approved' : 'Denied'} by {a.name}{a.note && `: ${a.note}`}</div>)}
                    </td>
                    <td className="actions">
                      {decidable(r) && (
                        <span className="row" style={{ justifyContent: 'flex-end', flexWrap: 'nowrap' }}>
                          <button className="btn primary sm" disabled={action.busy} onClick={() => post(`/requests/${r.id}/decision`, { decision: 'approve' })}>Approve</button>
                          <button className="btn sm" onClick={() => { setDenying(r); setNote(''); }}>Deny</button>
                        </span>
                      )}
                      {r.requester_id === me.id && r.status === 'approved' && (
                        <>
                          {r.mode === 'reveal'
                            ? <button className="btn primary sm" onClick={() => setRevealing(r)}>Show</button>
                            : r.live_session ? <span className="muted">Session open</span> : <a className="btn primary sm" href={`/session/${r.id}`} target="_blank" rel="noreferrer">Connect</a>}
                          <button className="link" disabled={action.busy} onClick={() => post(`/requests/${r.id}/close`)}>Hand back</button>
                        </>
                      )}
                      {r.requester_id === me.id && r.status === 'pending' && <button className="link" disabled={action.busy} onClick={() => post(`/requests/${r.id}/close`)}>Cancel</button>}
                      {approver && r.requester_id !== me.id && r.status === 'approved' && <button className="link danger" disabled={action.busy} onClick={() => post(`/requests/${r.id}/close`)}>Revoke</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data && !shown.length && <Empty>No requests here.</Empty>}
          </div>
        </section>
      </div>
      {asking && <NewRequest onClose={() => setAsking(false)} onDone={(status) => { setSent(status === 'approved' ? 'Access is active. Press Connect or Show in the list.' : 'Request sent. It shows up here once someone approves it.'); void reload(); }} />}
      {revealing && <Reveal request={revealing} onClose={() => setRevealing(null)} />}
      {denying && (
        <FormDialog title={`Deny ${denying.requester}`} submit="Deny" onClose={() => setDenying(null)} onSubmit={async () => { await api('POST', `/requests/${denying.id}/decision`, { decision: 'deny', note }); await reload(); }}>
          <Field label="Reason, shown to the person who asked"><input className="input" maxLength={300} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
        </FormDialog>
      )}
    </>
  );
}
