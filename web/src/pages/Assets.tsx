import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { plural, PROTOCOL, TYPE, when } from '../format.ts';
import { Check, Chips, Confirm, Dialog, Empty, Field, Figures, FormDialog, PageHead, Problem, useAction, useMe } from '../ui.tsx';

const PORTS: Record<string, number> = { ssh: 22, postgres: 5432, rdp: 3389, web: 443 };

interface WebForm { webUrl: string; webHosts: string; webUserField: string; webPasswordField: string; webSubmitButton: string }

function WebFields({ form, set, refused, onAllow }: { form: WebForm; set: (change: Partial<WebForm>) => void; refused: string[]; onAllow: (host: string) => void }) {
  return (
    <>
      <Field label="Sign-in page" hint="The full address of the page where people type their username and password."><input className="input" required type="url" maxLength={500} placeholder="https://finance.example.com/login" value={form.webUrl} onChange={(e) => set({ webUrl: e.target.value })} /></Field>
      {/^http:/i.test(form.webUrl) && <div className="notice warn">This address is not encrypted, so the password crosses the network in plain text. Use https if the application has it.</div>}
      <Field label="Other hosts its pages need, one per line" hint="A session can only open the host above and the ones listed here. Add the host of a company sign-in (SSO), or one that serves scripts and pictures. *.example.com stands for every host below it.">
        <textarea className="input mono" rows={3} placeholder="cdn.example.com" value={form.webHosts} onChange={(e) => set({ webHosts: e.target.value })} />
      </Field>
      {refused.length > 0 && <div className="row" role="group" aria-label="Hosts that sessions asked for"><span className="small muted">Refused in earlier sessions. Allow:</span>{refused.map((host) => <button key={host} type="button" className="btn sm" onClick={() => onAllow(host)}>{host}</button>)}</div>}
      <details>
        <summary className="small">Keyridian does not find the sign-in form</summary>
        <div className="col" style={{ marginTop: 12 }}>
          <p className="soft small">Usually it finds the fields by itself. If not, give their CSS selectors.</p>
          <div className="grid2">
            <Field label="Username field"><input className="input mono" maxLength={200} placeholder="#username" value={form.webUserField} onChange={(e) => set({ webUserField: e.target.value })} /></Field>
            <Field label="Password field"><input className="input mono" maxLength={200} placeholder="#password" value={form.webPasswordField} onChange={(e) => set({ webPasswordField: e.target.value })} /></Field>
            <Field label="Sign-in button"><input className="input mono" maxLength={200} placeholder="button.login" value={form.webSubmitButton} onChange={(e) => set({ webSubmitButton: e.target.value })} /></Field>
          </div>
        </div>
      </details>
    </>
  );
}

function AssetForm({ asset, enclaves, archetypes, onClose, onDone }: { asset?: any; enclaves: any[]; archetypes: any[]; onClose: () => void; onDone: (id?: string) => void }) {
  const [form, setForm] = useState({
    name: asset?.name ?? '', enclaveId: (asset?.enclave_id ?? null) as string | null, archetypeId: (asset?.archetype_id ?? '') as string, address: asset?.address ?? '', port: asset?.port ?? 22,
    tlsMode: asset?.tls_mode ?? 'verify', notes: asset?.notes ?? '', rotationPort: (asset?.rotation_port ?? null) as number | null,
    webUrl: asset?.web_url ?? '', webHosts: (asset?.web_hosts.join('\n') ?? '') as string, webUserField: asset?.web_user_field ?? '', webPasswordField: asset?.web_password_field ?? '', webSubmitButton: asset?.web_submit_button ?? '',
  });
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change });
  const archetype = archetypes.find((t) => t.id === form.archetypeId);
  const web = archetype?.protocol === 'web';
  const hosts = form.webHosts.split('\n').map((h) => h.trim()).filter(Boolean);
  const refused = ((asset?.web_refused ?? []) as string[]).filter((h) => !hosts.includes(h));
  return (
    <FormDialog
      title={asset ? `Change ${asset.name}` : 'Onboard asset'}
      submit={asset ? 'Save' : 'Onboard'}
      onClose={onClose}
      onSubmit={async () => {
        const made = await api(asset ? 'PUT' : 'POST', asset ? `/assets/${asset.id}` : '/assets', web ? { ...form, address: undefined, port: undefined, webHosts: hosts } : { ...form, webUrl: undefined, webHosts: undefined });
        onDone(made.id);
      }}
    >
      <div className="grid2">
        <Field label="Archetype" hint={archetype ? `${TYPE[archetype.type]}, opens with ${PROTOCOL[archetype.protocol]}` : 'What kind of system it is'}>
          <select className="input" required value={form.archetypeId} onChange={(e) => set({ archetypeId: e.target.value, port: archetypes.find((t) => t.id === e.target.value)?.port ?? form.port })}>
            <option value="" disabled>Choose one</option>
            {archetypes.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
        </Field>
        <Field label="Enclave" hint="The group of servers it belongs to">
          <select className="input" value={form.enclaveId ?? ''} onChange={(e) => set({ enclaveId: e.target.value || null })}>
            <option value="">No enclave</option>
            {enclaves.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
          </select>
        </Field>
      </div>
      <Field label="Name"><input className="input" required placeholder={web ? 'finance-portal' : 'app-web-04'} value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      {web && <WebFields form={form} set={set} refused={refused} onAllow={(host) => set({ webHosts: [...hosts, host].join('\n') })} />}
      {!web && <div className="grid2">
        <Field label="Address"><input className="input" required placeholder="10.10.3.44" value={form.address} onChange={(e) => set({ address: e.target.value })} /></Field>
        <Field label="Port"><input className="input" required type="number" min={1} max={65535} value={form.port} onChange={(e) => set({ port: Number(e.target.value) })} /></Field>
      </div>}
      {archetype?.protocol === 'rdp' && <div className="notice warn">The server needs Network Level Authentication or TLS.  For a domain account, use DOMAIN\name as the username.</div>}
      {archetype?.protocol === 'rdp' && archetype.type === 'windows' && <>
        <Check label="Rotate the passwords of local accounts, over the SSH server of Windows" checked={form.rotationPort !== null} onChange={(on) => set({ rotationPort: on ? 22 : null })} />
        {form.rotationPort !== null && <Field label="SSH port on the Windows server" hint="Prepare the server first: Rotation setup, in the list of assets. A service, scheduled task or program that uses a rotated account needs the new password too."><input className="input" required type="number" min={1} max={65535} value={form.rotationPort} onChange={(e) => set({ rotationPort: Number(e.target.value) })} /></Field>}
      </>}
      {archetype?.protocol === 'postgres' && (
        <Field label="Encryption to the database">
          <select className="input" value={form.tlsMode} onChange={(e) => set({ tlsMode: e.target.value })}>
            <option value="verify">TLS, and check the certificate</option>
            <option value="require">TLS, without checking the certificate</option>
            <option value="off">None</option>
          </select>
        </Field>
      )}
      <Field label="Notes"><input className="input" value={form.notes} onChange={(e) => set({ notes: e.target.value })} /></Field>
      {asset && <p className="small muted">Changing the address, port or protocol clears the confirmed host key or certificate.</p>}
    </FormDialog>
  );
}

const keyName = (asset: any) => (['rdp', 'web'].includes(asset.protocol) ? 'certificate' : 'host key');

function HostKey({ asset, onClose, onDone }: { asset: any; onClose: () => void; onDone: () => void }) {
  const rdp = asset.protocol === 'rdp';
  const web = asset.protocol === 'web';
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`${rdp || web ? 'Certificate' : 'Host key'} of ${asset.name}`} onClose={onClose}>
      {asset.hostKeyState === 'changed' && <div className="notice bad">The server now shows another {keyName(asset)} than the one that was confirmed. This happens after a reinstall{rdp && ', when Windows renews its certificate (about every six months)'}{web && ', when the certificate is renewed'}, and also when someone sits between Keyridian and the server. Sessions and rotation stay blocked until you confirm it.</div>}
      {asset.hostKey && <div className="small">Confirmed {keyName(asset)}<div className="mono">{asset.hostKey}</div></div>}
      <div className="small">{rdp || web ? 'Certificate' : 'Key'} the server shows now<div className="mono">{asset.seenHostKey}</div></div>
      {web ? <p className="soft small">No public authority vouches for this certificate, which is usual inside a company. Compare it with the certificate on the server itself. If you have the file:<br /><code className="mono">openssl x509 -noout -fingerprint -sha256 -in certificate.pem</code></p> : <p className="soft small">Compare it with the output of this {rdp ? 'PowerShell command, run as administrator' : 'command'} on the server itself:<br /><code className="mono">{rdp ? "Get-ChildItem 'Cert:\\LocalMachine\\Remote Desktop' | % { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)) -replace '-',':' }" : 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done'}</code></p>}
      <Problem>{error}</Problem>
      <div className="row"><button className="btn primary" disabled={busy} onClick={async () => { if (await run(() => api('POST', `/assets/${asset.id}/confirm-host-key`, { fingerprint: asset.seenHostKey }))) onDone(); }}>It matches, confirm</button></div>
    </Dialog>
  );
}

function Guard({ asset, manage, onClose, onDone }: { asset: any; manage: boolean; onClose: () => void; onDone: () => void }) {
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`Windows Guard on ${asset.name}`} onClose={onClose}>
      <p className="soft">RDP only shows Keyridian a picture. Windows Guard is a small script on the server that reports which programs and windows open, and closes the ones a command rule forbids. It talks through the RDP connection itself, so no port has to open.</p>
      <div className={`notice ${asset.guard_seen_at ? '' : 'warn'}`}>{asset.guard_seen_at ? `It last started in a session ${when(asset.guard_seen_at)}. A session where it stops answering is ended.` : 'It was never seen in a session on this server, so command rules do not work here yet. Sessions are still recorded.'}</div>
      {manage && <>
        <h3>Install</h3>
        <ol className="soft" style={{ margin: 0, paddingLeft: 20 }}>
          <li><a href="/api/windows-guard" download>Download keyridian-guard.ps1</a> and copy it to the server.</li>
          <li>Open PowerShell as administrator in that folder, and run:<br /><code className="mono">powershell -ExecutionPolicy Bypass -File .\keyridian-guard.ps1 -Install</code></li>
          <li>Sign out of open sessions on the server. The next session through Keyridian shows up here.</li>
        </ol>
      </>}
      <p className="soft small">Someone with administrator rights on the server can tamper with it. To shut Control Panel completely, also turn on the Group Policy "Prohibit access to Control Panel and PC settings".</p>
      {manage && asset.guard_seen_at && <div className="row"><button className="btn sm" disabled={busy} onClick={async () => { if (await run(() => api('POST', `/assets/${asset.id}/forget-guard`))) onDone(); }}>I removed it, stop expecting it</button></div>}
      <Problem>{error}</Problem>
    </Dialog>
  );
}

function Rotation({ asset, manage, onClose, onDone }: { asset: any; manage: boolean; onClose: () => void; onDone: () => void }) {
  const { busy, error, run } = useAction();
  const state = asset.rotationKeyState;
  return (
    <Dialog title={`Password rotation on ${asset.name}`} onClose={onClose}>
      <p className="soft">Keyridian changes the passwords of local Windows accounts over the OpenSSH server that Microsoft ships with Windows Server 2019 and newer. Sessions keep using RDP.</p>
      {state === 'confirmed' && <div className="notice">Rotation is on, over port {asset.rotation_port}.</div>}
      {asset.rotation_link_error && <div className="notice bad">Port {asset.rotation_port} did not answer at the last check: {asset.rotation_link_error}</div>}
      {state === 'changed' && <div className="notice bad">The server now shows another SSH key than the one that was confirmed. This happens after a reinstall, and also when someone sits between Keyridian and the server. Rotation stays blocked until you confirm it.</div>}
      {manage && ['confirm', 'changed'].includes(state) && <>
        <div className="small">SSH key the server shows now<div className="mono">{asset.seenRotationKey}</div></div>
        <p className="soft small">Compare it with what the script printed on the server.</p>
        <div className="row"><button className="btn primary" disabled={busy} onClick={async () => { if (await run(() => api('POST', `/assets/${asset.id}/confirm-rotation-key`, { fingerprint: asset.seenRotationKey }))) onDone(); }}>It matches, confirm</button></div>
      </>}
      {manage && <>
        <h3>Prepare the server</h3>
        <ol className="soft" style={{ margin: 0, paddingLeft: 20 }}>
          <li><a href="/api/windows-rotation" download>Download keyridian-rotation.ps1</a> and copy it to the server.</li>
          <li>Open PowerShell as administrator in that folder, and run it with the address of the Keyridian server:<br /><code className="mono">powershell -ExecutionPolicy Bypass -File .\keyridian-rotation.ps1 -KeyridianAddress 10.10.0.5</code><br />It installs the SSH server if needed, and opens port 22 for that address only.</li>
          <li>{asset.rotation_port ? 'Choose Check in the list of assets, and confirm the key here.' : 'Under Change, turn on rotation for this asset. Then confirm the key here.'}</li>
          <li>Under Credentials, make one local administrator the manager account. It sets the passwords of the others. Without it, each account changes its own.</li>
        </ol>
      </>}
      <p className="soft small">Domain accounts do not rotate yet. A service, scheduled task or program that uses a rotated account needs the new password too, so rotate such accounts by hand.</p>
      <Problem>{error}</Problem>
    </Dialog>
  );
}

function EnclaveForm({ item, onClose, onDone }: { item?: any; onClose: () => void; onDone: () => void }) {
  const [form, setForm] = useState({ name: item?.name ?? '', description: item?.description ?? '' });
  return (
    <FormDialog title={item ? `Change ${item.name}` : 'Add enclave'} submit="Save enclave" onClose={onClose} onDone={onDone} onSubmit={() => api(item ? 'PUT' : 'POST', item ? `/enclaves/${item.id}` : '/enclaves', form)}>
      <Field label="Name"><input className="input" required maxLength={60} placeholder="Production Jakarta" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
      <Field label="Description"><input className="input" maxLength={300} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
    </FormDialog>
  );
}

function ArchetypeForm({ item, onClose, onDone }: { item?: any; onClose: () => void; onDone: () => void }) {
  const [form, setForm] = useState({ name: item?.name ?? '', description: item?.description ?? '', type: item?.type ?? 'network', protocol: item?.protocol ?? 'ssh', port: item?.port ?? 22 });
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change });
  const fixed = item?.assets > 0;
  return (
    <FormDialog title={item ? `Change ${item.name}` : 'Add archetype'} submit="Save archetype" onClose={onClose} onDone={onDone} onSubmit={() => api(item ? 'PUT' : 'POST', item ? `/archetypes/${item.id}` : '/archetypes', form)}>
      <Field label="Name"><input className="input" required maxLength={60} placeholder="FortiGate" value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      <Field label="Description"><input className="input" maxLength={300} value={form.description} onChange={(e) => set({ description: e.target.value })} /></Field>
      <div className="grid2">
        <Field label="System" hint="Decides how passwords rotate and how commands are read">
          <select className="input" disabled={fixed} value={form.type} onChange={(e) => set({ type: e.target.value, ...((e.target.value === 'web') !== (form.protocol === 'web') && { protocol: e.target.value === 'web' ? 'web' : 'ssh', port: PORTS[e.target.value === 'web' ? 'web' : 'ssh'] }) })}>{Object.entries(TYPE).map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select>
        </Field>
        <Field label="Opens with">
          <select className="input" disabled={fixed} value={form.protocol} onChange={(e) => set({ protocol: e.target.value, port: PORTS[e.target.value] })}>{Object.entries(PROTOCOL).filter(([id]) => (id === 'web') === (form.type === 'web')).map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select>
        </Field>
      </div>
      {form.type !== 'web' && <Field label="Usual port"><input className="input" required type="number" min={1} max={65535} value={form.port} onChange={(e) => set({ port: Number(e.target.value) })} /></Field>}
      {fixed && <p className="small muted">{plural(item.assets, 'asset')} use this archetype, so its system and protocol stay as they are.</p>}
    </FormDialog>
  );
}

const GROUPS = {
  enclaves: { title: 'Enclaves', one: 'enclave', add: 'Add enclave', about: 'An enclave is a group of servers, such as Production or Branch Bandung. Command rules and the user matrix can work per enclave.' },
  archetypes: { title: 'Archetypes', one: 'archetype', add: 'Add archetype', about: 'An archetype is the platform of a server, such as Linux, Windows, Palo Alto or a web application. It decides how Keyridian connects.' },
};

function Groups({ kind, list, manage, onChange, onOpen }: { kind: keyof typeof GROUPS; list: { data?: any[]; error: string }; manage: boolean; onChange: () => void; onOpen: (id: string) => void }) {
  const [dialog, setDialog] = useState<{ kind: 'edit' | 'remove'; item?: any } | null>(null);
  const text = GROUPS[kind];
  const close = () => setDialog(null);
  const done = () => { close(); onChange(); };
  const Form = kind === 'enclaves' ? EnclaveForm : ArchetypeForm;
  return (
    <section className="card col">
      <div className="row between"><h2>{text.title}</h2>{manage && <button className="btn primary" onClick={() => setDialog({ kind: 'edit' })}>{text.add}</button>}</div>
      <p className="soft small">{text.about}</p>
      <Problem>{list.error}</Problem>
      <div className="scroll">
        <table className="log" style={{ minWidth: 560 }}>
          {!!list.data?.length && <thead><tr><th>Name</th><th>Description</th>{kind === 'archetypes' && <><th>System</th><th>Opens with</th></>}<th>Assets</th><th /></tr></thead>}
          <tbody>
            {list.data?.map((g) => (
              <tr key={g.id}>
                <td className="name">{g.name}</td><td>{g.description}</td>
                {kind === 'archetypes' && <><td>{TYPE[g.type]}</td><td>{PROTOCOL[g.protocol]}{g.protocol !== 'web' && `, port ${g.port}`}</td></>}
                <td>{g.assets ? <button className="link" style={{ padding: 0 }} onClick={() => onOpen(g.id)}>{g.assets}</button> : 0}</td>
                <td className="actions">{manage && <><button className="link" onClick={() => setDialog({ kind: 'edit', item: g })}>Change</button><button className="link danger" onClick={() => setDialog({ kind: 'remove', item: g })}>Remove</button></>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.data && !list.data.length && <Empty>No {kind} yet.</Empty>}
      </div>
      {dialog?.kind === 'edit' && <Form item={dialog.item} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.item.name}`} text={`Assets and command rules that use this ${text.one} have to change first.`} action={`Remove ${text.one}`} onClose={close} onDone={done} onConfirm={() => api('DELETE', `/${kind}/${dialog.item.id}`)} />}
    </section>
  );
}

export function Assets() {
  const me = useMe();
  const manage = me.can('assets.manage');
  const enclaves = useApi<any[]>('/enclaves');
  const archetypes = useApi<any[]>('/archetypes');
  const [tab, setTab] = useState<'assets' | 'enclaves' | 'archetypes'>('assets');
  const { data, error, reload } = useApi<any[]>('/assets', 15_000);
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const [enclave, setEnclave] = useState('');
  const [archetype, setArchetype] = useState('');
  const [dialog, setDialog] = useState<{ kind: 'add' | 'edit' | 'key' | 'guard' | 'rotation' | 'remove'; asset?: any } | null>(null);
  const action = useAction();
  const all = data ?? [];
  const shown = all.filter((a) => (!enclave || (a.enclave_id ?? 'none') === enclave) && (!archetype || a.archetype_id === archetype) && `${a.name} ${a.address}`.toLowerCase().includes(q.trim().toLowerCase()));
  const close = () => setDialog(null);
  const refresh = () => { void reload(); void enclaves.reload(); void archetypes.reload(); };
  const done = () => { close(); refresh(); };

  return (
    <>
      <PageHead title="Assets">
        <Chips label="View" value={tab} options={[['assets', 'Assets'], ['enclaves', 'Enclaves'], ['archetypes', 'Archetypes']]} onChange={setTab} />
        {tab === 'assets' && manage && <button className="btn primary" onClick={() => setDialog({ kind: 'add' })}>Onboard asset</button>}
      </PageHead>
      {tab === 'enclaves' && <Groups key="enclaves" kind="enclaves" list={enclaves} manage={manage} onChange={refresh} onOpen={(id) => { setEnclave(id); setArchetype(''); setTab('assets'); }} />}
      {tab === 'archetypes' && <Groups key="archetypes" kind="archetypes" list={archetypes} manage={manage} onChange={refresh} onOpen={(id) => { setArchetype(id); setEnclave(''); setTab('assets'); }} />}
      {tab === 'assets' && <div className="stack">
        <Figures items={[
          { value: all.length, label: 'assets onboarded' },
          { value: all.reduce((n, a) => n + a.accounts, 0), label: 'accounts on them' },
          { value: all.filter((a) => a.reach_state === 'unreachable').length, label: 'unreachable', tone: all.some((a) => a.reach_state === 'unreachable') ? 'bad' : '' },
          { value: all.filter((a) => ['confirm', 'changed'].includes(a.hostKeyState)).length, label: 'server keys to confirm', tone: all.some((a) => a.hostKeyState === 'changed') ? 'bad' : '' },
        ]} />
        <Problem>{error || action.error}</Problem>
        <section className="card col">
          <div className="row">
            <div className="search"><input className="input" type="search" aria-label="Filter by name or address" placeholder="Filter by name or address" value={q} onChange={(e) => setQ(e.target.value)} /></div>
            <select className="input" style={{ width: 'auto', maxWidth: '100%' }} aria-label="Enclave" value={enclave} onChange={(e) => setEnclave(e.target.value)}>
              <option value="">All enclaves</option>{enclaves.data?.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}<option value="none">No enclave</option>
            </select>
            <select className="input" style={{ width: 'auto', maxWidth: '100%' }} aria-label="Archetype" value={archetype} onChange={(e) => setArchetype(e.target.value)}>
              <option value="">All archetypes</option>{archetypes.data?.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
          </div>
          <div className="scroll">
            <table className="log" style={{ minWidth: 900 }}>
              <thead><tr><th>Asset</th><th>Enclave</th><th>Archetype</th><th>Address</th><th>Accounts</th><th>Last rotation</th><th>Connection</th><th /></tr></thead>
              <tbody>
                {shown.map((a) => (
                  <tr key={a.id}>
                    <td className="name">{a.name}{a.notes && <div className="muted tiny" style={{ fontWeight: 400 }}>{a.notes}</div>}</td>
                    <td>{a.enclave ?? <span className="muted">None</span>}</td><td>{a.archetype}</td><td style={{ maxWidth: 260, overflowWrap: 'anywhere' }}>{a.web_url ?? `${a.address}:${a.port}`}<div className="muted tiny">{PROTOCOL[a.protocol]}</div></td>
                    <td>{a.accounts ? <Link to={`/credentials?q=${encodeURIComponent(a.name)}`}>{a.accounts}</Link> : 0}</td>
                    <td className={a.rotation_failed ? 'bad' : ''}>{a.rotation_failed ? 'Failed' : when(a.last_rotated_at, 'Not yet')}</td>
                    <td>
                      <span className={a.reach_state === 'unreachable' ? 'bad' : ''} title={a.reach_error}>{a.reach_state === 'reachable' ? 'Reachable' : a.reach_state === 'unreachable' ? 'Unreachable' : 'Checking'}</span>
                      {['confirm', 'changed'].includes(a.hostKeyState) && (
                        <div>{manage
                          ? <button className={`link small ${a.hostKeyState === 'changed' ? 'danger' : ''}`} style={{ padding: 0 }} onClick={() => setDialog({ kind: 'key', asset: a })}>{a.hostKeyState === 'changed' ? `${keyName(a) === 'certificate' ? 'Certificate' : 'Host key'} changed` : `Confirm ${keyName(a)}`}</button>
                          : <span className="warn small">{`${keyName(a) === 'certificate' ? 'Certificate' : 'Host key'} ${a.hostKeyState === 'changed' ? 'changed' : 'not confirmed'}`}</span>}</div>
                      )}
                    </td>
                    <td className="actions">
                      {me.can('access.direct') && a.accounts > 0 && a.protocol !== 'postgres' && <Link className="link" to={`/credentials?q=${encodeURIComponent(a.name)}`}>Connect</Link>}
                      {manage && a.web_refused.length > 0 && <button className="link warn" onClick={() => setDialog({ kind: 'edit', asset: a })}>Refused hosts</button>}
                      {a.type === 'windows' && a.protocol === 'rdp' && <button className={`link ${a.guard_seen_at ? '' : 'warn'}`} onClick={() => setDialog({ kind: 'guard', asset: a })}>{a.guard_seen_at ? 'Guard' : 'Install Guard'}</button>}
                      {a.type === 'windows' && a.protocol === 'rdp' && <button className={`link ${a.rotationKeyState === 'changed' ? 'danger' : ''}`} onClick={() => setDialog({ kind: 'rotation', asset: a })}>{{ confirm: 'Confirm rotation key', changed: 'Rotation key changed', confirmed: 'Rotation' }[a.rotationKeyState as string] ?? 'Rotation setup'}</button>}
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
      </div>}
      {(dialog?.kind === 'add' || dialog?.kind === 'edit') && <AssetForm asset={dialog.asset} enclaves={enclaves.data ?? []} archetypes={archetypes.data ?? []} onClose={close} onDone={refresh} />}
      {dialog?.kind === 'key' && <HostKey asset={dialog.asset} onClose={close} onDone={done} />}
      {dialog?.kind === 'rotation' && <Rotation asset={dialog.asset} manage={manage} onClose={close} onDone={done} />}
      {dialog?.kind === 'guard' && <Guard asset={dialog.asset} manage={manage} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.asset.name}`} text="Keyridian forgets this asset. Nothing changes on the server itself." action="Remove asset" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/assets/${dialog.asset.id}`)} />}
    </>
  );
}
