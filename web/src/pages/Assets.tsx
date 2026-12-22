import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { PROTOCOL, TYPE, when } from '../format.ts';
import { Chips, Confirm, Dialog, Empty, Field, Figures, FormDialog, PageHead, Problem, useAction, useMe } from '../ui.tsx';

const PORTS: Record<string, number> = { ssh: 22, postgres: 5432, rdp: 3389 };
const DEFAULT_PROTOCOL: Record<string, string> = { linux: 'ssh', network: 'ssh', database: 'postgres', windows: 'rdp' };

function AssetForm({ asset, onClose, onDone }: { asset?: any; onClose: () => void; onDone: (id?: string) => void }) {
  const [form, setForm] = useState({
    name: asset?.name ?? '', type: asset?.type ?? 'linux', address: asset?.address ?? '', port: asset?.port ?? 22,
    protocol: asset?.protocol ?? 'ssh', tlsMode: asset?.tls_mode ?? 'verify', notes: asset?.notes ?? '',
  });
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change });
  return (
    <FormDialog
      title={asset ? `Change ${asset.name}` : 'Onboard asset'}
      submit={asset ? 'Save' : 'Onboard'}
      onClose={onClose}
      onSubmit={async () => {
        const made = await api(asset ? 'PUT' : 'POST', asset ? `/assets/${asset.id}` : '/assets', form);
        onDone(made.id);
      }}
    >
      <Chips label="Type" value={form.type} options={Object.entries(TYPE)} onChange={(type) => set({ type, protocol: DEFAULT_PROTOCOL[type], port: PORTS[DEFAULT_PROTOCOL[type]] })} />
      <Field label="Name"><input className="input" required placeholder="app-web-04" value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      <div className="grid2">
        <Field label="Address"><input className="input" required placeholder="10.10.3.44" value={form.address} onChange={(e) => set({ address: e.target.value })} /></Field>
        <Field label="Port"><input className="input" required type="number" min={1} max={65535} value={form.port} onChange={(e) => set({ port: Number(e.target.value) })} /></Field>
      </div>
      <Field label="Opens with">
        <select className="input" value={form.protocol} onChange={(e) => set({ protocol: e.target.value, port: PORTS[e.target.value] })}>
          {Object.entries(PROTOCOL).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select>
      </Field>
      {form.protocol === 'rdp' && <div className="notice warn">This version watches whether RDP servers answer and stores their passwords. It cannot open RDP sessions or rotate Windows passwords yet.</div>}
      {form.protocol === 'postgres' && (
        <Field label="Encryption to the database">
          <select className="input" value={form.tlsMode} onChange={(e) => set({ tlsMode: e.target.value })}>
            <option value="verify">TLS, and check the certificate</option>
            <option value="require">TLS, without checking the certificate</option>
            <option value="off">None</option>
          </select>
        </Field>
      )}
      <Field label="Notes"><input className="input" value={form.notes} onChange={(e) => set({ notes: e.target.value })} /></Field>
      {asset && <p className="small muted">Changing the address, port or protocol clears the confirmed host key.</p>}
    </FormDialog>
  );
}

function HostKey({ asset, onClose, onDone }: { asset: any; onClose: () => void; onDone: () => void }) {
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`Host key of ${asset.name}`} onClose={onClose}>
      {asset.hostKeyState === 'changed' && <div className="notice bad">The server now shows another key than the one that was confirmed. This happens after a reinstall, and also when someone sits between Keyridian and the server. Sessions and rotation stay blocked until you confirm it.</div>}
      {asset.hostKey && <div className="small">Confirmed key<div className="mono">{asset.hostKey}</div></div>}
      <div className="small">Key the server shows now<div className="mono">{asset.seenHostKey}</div></div>
      <p className="soft small">Compare it with the output of this command on the server itself:<br /><code className="mono">for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done</code></p>
      <Problem>{error}</Problem>
      <div className="row"><button className="btn primary" disabled={busy} onClick={async () => { if (await run(() => api('POST', `/assets/${asset.id}/confirm-host-key`, { fingerprint: asset.seenHostKey }))) onDone(); }}>It matches, confirm</button></div>
    </Dialog>
  );
}

export function Assets() {
  const me = useMe();
  const manage = me.can('assets.manage');
  const { data, error, reload } = useApi<any[]>('/assets', 15_000);
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const [type, setType] = useState('all');
  const [dialog, setDialog] = useState<{ kind: 'add' | 'edit' | 'key' | 'remove'; asset?: any } | null>(null);
  const action = useAction();
  const all = data ?? [];
  const shown = all.filter((a) => (type === 'all' || a.type === type) && `${a.name} ${a.address}`.toLowerCase().includes(q.trim().toLowerCase()));
  const close = () => setDialog(null);
  const done = () => { close(); void reload(); };

  return (
    <>
      <PageHead title="Assets">{manage && <button className="btn primary" onClick={() => setDialog({ kind: 'add' })}>Onboard asset</button>}</PageHead>
      <div className="stack">
        <Figures items={[
          { value: all.length, label: 'assets onboarded' },
          { value: all.reduce((n, a) => n + a.accounts, 0), label: 'accounts on them' },
          { value: all.filter((a) => a.reach_state === 'unreachable').length, label: 'unreachable', tone: all.some((a) => a.reach_state === 'unreachable') ? 'bad' : '' },
          { value: all.filter((a) => ['confirm', 'changed'].includes(a.hostKeyState)).length, label: 'host keys to confirm', tone: all.some((a) => a.hostKeyState === 'changed') ? 'bad' : '' },
        ]} />
        <Problem>{error || action.error}</Problem>
        <section className="card col">
          <div className="row">
            <div className="search"><input className="input" type="search" aria-label="Filter by name or address" placeholder="Filter by name or address" value={q} onChange={(e) => setQ(e.target.value)} /></div>
            <Chips label="Asset type" value={type} onChange={setType} options={[['all', `All ${all.length}`], ...Object.entries(TYPE).map(([id, label]): [string, string] => [id, `${label} ${all.filter((a) => a.type === id).length}`])]} />
          </div>
          <div className="scroll">
            <table className="log" style={{ minWidth: 900 }}>
              <thead><tr><th>Asset</th><th>Type</th><th>Address</th><th>Opens with</th><th>Accounts</th><th>Last rotation</th><th>Connection</th><th /></tr></thead>
              <tbody>
                {shown.map((a) => (
                  <tr key={a.id}>
                    <td className="name">{a.name}{a.notes && <div className="muted tiny" style={{ fontWeight: 400 }}>{a.notes}</div>}</td>
                    <td>{TYPE[a.type]}</td><td>{a.address}:{a.port}</td><td>{PROTOCOL[a.protocol]}</td>
                    <td>{a.accounts ? <Link to={`/credentials?q=${encodeURIComponent(a.name)}`}>{a.accounts}</Link> : 0}</td>
                    <td className={a.rotation_failed ? 'bad' : ''}>{a.rotation_failed ? 'Failed' : when(a.last_rotated_at, 'Not yet')}</td>
                    <td>
                      <span className={a.reach_state === 'unreachable' ? 'bad' : ''} title={a.reach_error}>{a.reach_state === 'reachable' ? 'Reachable' : a.reach_state === 'unreachable' ? 'Unreachable' : 'Checking'}</span>
                      {['confirm', 'changed'].includes(a.hostKeyState) && (
                        <div>{manage
                          ? <button className={`link small ${a.hostKeyState === 'changed' ? 'danger' : ''}`} style={{ padding: 0 }} onClick={() => setDialog({ kind: 'key', asset: a })}>{a.hostKeyState === 'changed' ? 'Host key changed' : 'Confirm host key'}</button>
                          : <span className="warn small">{a.hostKeyState === 'changed' ? 'Host key changed' : 'Host key not confirmed'}</span>}</div>
                      )}
                    </td>
                    <td className="actions">
                      {manage && <>
                        <button className="link" disabled={action.busy} onClick={() => action.run(async () => { await api('POST', `/assets/${a.id}/check`); await reload(); })}>Check</button>
                        <button className="link" onClick={() => setDialog({ kind: 'edit', asset: a })}>Change</button>
                        <button className="link danger" onClick={() => setDialog({ kind: 'remove', asset: a })}>Remove</button>
                      </>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data && !shown.length && <Empty>{all.length ? 'No asset matches this filter.' : 'No assets yet. Onboard the first server to start.'}</Empty>}
          </div>
        </section>
      </div>
      {(dialog?.kind === 'add' || dialog?.kind === 'edit') && <AssetForm asset={dialog.asset} onClose={close} onDone={() => void reload()} />}
      {dialog?.kind === 'key' && <HostKey asset={dialog.asset} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.asset.name}`} text="Keyridian forgets this asset. Nothing changes on the server itself." action="Remove asset" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/assets/${dialog.asset.id}`)} />}
    </>
  );
}
