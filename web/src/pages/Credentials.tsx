import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { when } from '../format.ts';
import { Reveal } from './Requests.tsx';
import { Check, Chips, Confirm, Empty, Field, Figures, FormDialog, PageHead, Problem, useAction, useMe } from '../ui.tsx';

const managerHint = (type: string) => `Manager account: Keyridian uses it to change the passwords of the other accounts on this asset. It must be ${type === 'windows' ? 'a local administrator' : 'root or have sudo rights for chpasswd'}.`;
const hasManager = (type: string, protocol: string) => protocol === 'ssh' || type === 'windows';

function SecretField({ kind, value, onChange, required = true }: { kind: string; value: string; onChange: (v: string) => void; required?: boolean }) {
  return kind === 'ssh_key' ? (
    <Field label="Private key" hint="OpenSSH or PEM, without a passphrase."><textarea className="input mono" required={required} spellCheck={false} value={value} onChange={(e) => onChange(e.target.value)} /></Field>
  ) : (
    <Field label="Password"><input className="input" type="password" autoComplete="off" required={required} value={value} onChange={(e) => onChange(e.target.value)} /></Field>
  );
}

function AddAccount({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { data: assets } = useApi<any[]>('/assets');
  const { data: policies } = useApi<any[]>('/policies');
  const [form, setForm] = useState({ assetId: '', username: '', kind: 'password', secret: '', policyId: '', isManager: false });
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change });
  const asset = assets?.find((a) => a.id === form.assetId);
  return (
    <FormDialog title="Add account to the vault" submit="Add account" onClose={onClose} onSubmit={() => api('POST', '/credentials', form)} onDone={onDone}>
      <Field label="Asset" hint={assets && !assets.length ? 'Onboard an asset first.' : undefined}>
        <select className="input" required value={form.assetId} onChange={(e) => set({ assetId: e.target.value, isManager: false, kind: 'password', secret: '' })}>
          <option value="">Choose an asset</option>
          {assets?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </select>
      </Field>
      <Field label="Username on the asset" hint={asset?.type === 'windows' ? 'A local account by its name, a domain account as DOMAIN\\name.' : asset?.type === 'web' ? 'What goes into the username field of the sign-in page. Keyridian changes these passwords only when you do it by hand.' : undefined}><input className="input" required autoComplete="off" value={form.username} onChange={(e) => set({ username: e.target.value })} /></Field>
      {asset?.protocol === 'ssh' && <Chips label="Signs in with" value={form.kind} options={[['password', 'Password'], ['ssh_key', 'SSH key']]} onChange={(kind) => set({ kind, secret: '' })} />}
      <SecretField kind={form.kind} value={form.secret} onChange={(secret) => set({ secret })} />
      <Field label="Policy">
        <select className="input" required value={form.policyId} onChange={(e) => set({ policyId: e.target.value })}>
          <option value="">Choose a policy</option>
          {policies?.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </Field>
      {asset && hasManager(asset.type, asset.protocol) && <Check label={managerHint(asset.type)} checked={form.isManager} onChange={(isManager) => set({ isManager })} />}
    </FormDialog>
  );
}

function ChangeAccount({ account, onClose, onDone }: { account: any; onClose: () => void; onDone: () => void }) {
  const { data: policies } = useApi<any[]>('/policies');
  const [policyId, setPolicyId] = useState(account.policy_id);
  const [isManager, setManager] = useState(account.is_manager);
  const [replace, setReplace] = useState(false);
  const [secret, setSecret] = useState('');
  return (
    <FormDialog title={`${account.username} on ${account.asset}`} submit="Save" onClose={onClose} onDone={onDone} onSubmit={() => api('PUT', `/credentials/${account.id}`, { policyId, isManager, ...(replace && { secret }) })}>
      <Field label="Policy">
        <select className="input" value={policyId} onChange={(e) => setPolicyId(e.target.value)}>{policies?.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
      </Field>
      {hasManager(account.asset_type, account.protocol) && <Check label={managerHint(account.asset_type)} checked={isManager} onChange={setManager} />}
      <Check label="Replace what is stored in the vault, because it was changed on the server by hand" checked={replace} onChange={setReplace} />
      {replace && <SecretField kind={account.kind} value={secret} onChange={setSecret} />}
    </FormDialog>
  );
}

function RotationState({ c }: { c: any }) {
  if (c.rotating) return <span className="warn">Rotating now</span>;
  if (!c.rotatable) return <><span className="muted">By hand</span>{c.asset_type === 'windows' && <div className="muted tiny">{c.protocol === 'rdp' && !c.rotation_port ? 'Rotation is off for this asset' : 'Domain account'}</div>}{c.asset_type === 'web' && <div className="muted tiny">Web application</div>}</>;
  if (c.rotation_state === 'failed') return <><span className="bad">Failed, nothing was changed</span><div className="muted tiny">{c.rotation_error}</div></>;
  if (c.rotation_state === 'uncertain') return <><span className="bad">Failed, needs a look</span><div className="muted tiny">{c.rotation_error}. Both the old and the new password are kept.</div></>;
  return <>{when(c.last_rotated_at, 'Not yet')}</>;
}

const OPENS = ['ssh', 'rdp', 'web'];

export function Credentials() {
  const me = useMe();
  const manage = me.can('credentials.manage');
  const { data, error, reload } = useApi<any[]>('/credentials', 10_000);
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const [show, setShow] = useState<'all' | 'failed' | 'due'>('all');
  const [dialog, setDialog] = useState<{ kind: 'add' | 'change' | 'remove'; account?: any } | null>(null);
  const [message, setMessage] = useState('');
  const [revealing, setRevealing] = useState<any>(null);
  const action = useAction();
  const all = data ?? [];
  const failed = (c: any) => ['failed', 'uncertain'].includes(c.rotation_state);
  const due = (c: any) => c.rotatable && c.next_rotation_at && new Date(c.next_rotation_at).getTime() < Date.now() + 86_400_000 && !failed(c);
  const shown = all.filter((c) => (show === 'all' || (show === 'failed' ? failed(c) : due(c))) && `${c.username} ${c.asset} ${c.policy}`.toLowerCase().includes(q.trim().toLowerCase()));
  const close = () => setDialog(null);
  const done = () => { close(); void reload(); };
  const act = (work: () => Promise<string>) => { setMessage(''); return action.run(async () => { try { setMessage(await work()); } finally { await reload(); } }); };

  const connect = (c: any) => {
    // The tab has to open during the click, or the browser blocks it.
    const tab = window.open('about:blank', '_blank');
    if (tab) tab.opener = null;
    void act(async () => {
      try {
        const { id } = await api('POST', '/requests/direct', { credentialId: c.id, mode: 'session' });
        if (!tab) throw new Error('The browser blocked the new tab. Allow pop-ups for this address, then press Connect again.');
        tab.location.href = `/session/${id}`;
      } catch (e) {
        tab?.close();
        throw e;
      }
      return `${c.username} on ${c.asset} opened in a new tab. The session is recorded.`;
    });
  };
  const reveal = (c: any) => action.run(async () => setRevealing({ ...c, id: (await api('POST', '/requests/direct', { credentialId: c.id, mode: 'reveal' })).id, account: c.username }));

  return (
    <>
      <PageHead title="Credentials">{manage && <button className="btn primary" onClick={() => setDialog({ kind: 'add' })}>Add account</button>}</PageHead>
      <div className="stack">
        <Figures items={[
          { value: all.length, label: 'accounts in the vault' },
          { value: all.filter((c) => c.rotatable).length, label: 'rotated by Keyridian' },
          { value: all.filter(due).length, label: 'due within a day' },
          { value: all.filter(failed).length, label: 'rotations failed', tone: all.some(failed) ? 'bad' : '' },
        ]} />
        <Problem>{error || action.error}</Problem>
        {message && <div className="notice" role="status">{message}</div>}
        <section className="card col">
          <div className="row">
            <div className="search"><input className="input" type="search" aria-label="Filter accounts" placeholder="Filter by account, asset or policy" value={q} onChange={(e) => setQ(e.target.value)} /></div>
            <Chips label="Show" value={show} onChange={setShow} options={[['all', 'All'], ['due', 'Due'], ['failed', 'Failed']]} />
          </div>
          <div className="scroll">
            <table className="log" style={{ minWidth: 1080 }}>
              <thead><tr><th>Account</th><th>Asset</th><th>Kind</th><th>Policy</th><th>Last rotation</th><th>Next rotation</th><th /></tr></thead>
              <tbody>
                {shown.map((c) => (
                  <tr key={c.id}>
                    <td className="name">{c.username}{c.is_manager && <div className="muted tiny" style={{ fontWeight: 400 }}>Manager account</div>}</td>
                    <td>{c.asset}</td><td>{c.kind === 'ssh_key' ? 'SSH key' : 'Password'}</td><td>{c.policy}</td>
                    <td style={{ maxWidth: 280 }}><RotationState c={c} /></td>
                    <td>{c.rotatable ? when(c.next_rotation_at, 'No schedule') : ''}</td>
                    <td className="actions">
                      {me.can('access.direct') && <>
                        {OPENS.includes(c.protocol) && <button className="btn primary sm" disabled={action.busy} onClick={() => connect(c)}>Connect</button>}
                        {c.allow_reveal && <button className="link" disabled={action.busy} onClick={() => reveal(c)}>Show {c.kind === 'ssh_key' ? 'key' : 'password'}</button>}
                      </>}
                      {manage && <>
                        {c.protocol !== 'web' && <button className="link" disabled={action.busy} onClick={() => act(async () => {
                          const r = await api('POST', `/credentials/${c.id}/test`);
                          if (r.state !== 'ok') throw new Error(`${c.username} on ${c.asset}: ${r.message}`);
                          return `${c.username} on ${c.asset}: the stored ${c.kind === 'ssh_key' ? 'key' : 'password'} works.`;
                        })}>Test</button>}
                        {c.rotatable && <button className="link" disabled={action.busy || c.rotating} onClick={() => act(async () => {
                          const r = await api('POST', `/credentials/${c.id}/rotate`);
                          if (!r.ok) throw new Error(`${c.username} on ${c.asset}: ${r.error}`);
                          return `${c.username} on ${c.asset} has a new password, and a sign-in with it worked.`;
                        })}>Rotate</button>}
                        <button className="link" onClick={() => setDialog({ kind: 'change', account: c })}>Change</button>
                        <button className="link danger" onClick={() => setDialog({ kind: 'remove', account: c })}>Remove</button>
                      </>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data && !shown.length && <Empty>{all.length ? 'No account matches this filter.' : 'The vault is empty. Add the first account.'}</Empty>}
          </div>
        </section>
      </div>
      {revealing && <Reveal request={revealing} onClose={() => setRevealing(null)} />}
      {dialog?.kind === 'add' && <AddAccount onClose={close} onDone={done} />}
      {dialog?.kind === 'change' && <ChangeAccount account={dialog.account} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.account.username} on ${dialog.account.asset}`} text="This deletes the stored secret for good. If Keyridian rotated it, nobody else knows the password, so set a new one on the server first." action="Delete from the vault" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/credentials/${dialog.account.id}`)} />}
    </>
  );
}
