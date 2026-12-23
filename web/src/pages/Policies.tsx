import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { minutes, plural, TYPE } from '../format.ts';
import { Check, Chips, Confirm, Empty, Field, FormDialog, PageHead, Problem, useAction, useMe } from '../ui.tsx';

function PolicyForm({ policy, onClose, onDone }: { policy?: any; onClose: () => void; onDone: () => void }) {
  const { data } = useApi<{ roles: any[] }>('/roles');
  const [form, setForm] = useState({
    name: policy?.name ?? '', description: policy?.description ?? '', approvalsRequired: policy?.approvals_required ?? 1, maxMinutes: policy?.max_minutes ?? 120,
    ticketRequired: policy?.ticket_required ?? false, allowReveal: policy?.allow_reveal ?? false, allowFiles: policy?.allow_files ?? false, rotationDays: policy ? policy.rotation_days : 30,
    rotateAfterUse: policy?.rotate_after_use ?? false, passwordLength: policy?.password_length ?? 24, requesterRoles: (policy?.requester_roles ?? []) as string[],
  });
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change });
  const askers = data?.roles.filter((r) => r.permissions.includes('requests.create') || form.requesterRoles.includes(r.id)) ?? [];
  return (
    <FormDialog title={policy ? `Change ${policy.name}` : 'Add policy'} submit="Save policy" onClose={onClose} onDone={onDone} onSubmit={() => api(policy ? 'PUT' : 'POST', policy ? `/policies/${policy.id}` : '/policies', form)}>
      <Field label="Name"><input className="input" required value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      <Field label="Description"><input className="input" value={form.description} onChange={(e) => set({ description: e.target.value })} /></Field>
      <h3>Access</h3>
      <div className="grid2">
        <Field label="Approvals needed">
          <select className="input" value={form.approvalsRequired} onChange={(e) => set({ approvalsRequired: Number(e.target.value) })}>
            <option value={0}>None</option><option value={1}>One person</option><option value={2}>Two people</option><option value={3}>Three people</option>
          </select>
        </Field>
        <Field label="Longest access, in minutes"><input className="input" type="number" min={5} max={1440} required value={form.maxMinutes} onChange={(e) => set({ maxMinutes: Number(e.target.value) })} /></Field>
      </div>
      {form.approvalsRequired === 0 && <div className="notice warn">Everyone with a role ticked below gets access at once. It is still recorded.</div>}
      <Check label="A ticket number is required" checked={form.ticketRequired} onChange={(ticketRequired) => set({ ticketRequired })} />
      <Check label="People may see the password after approval. Without this, they can only open recorded sessions" checked={form.allowReveal} onChange={(allowReveal) => set({ allowReveal })} />
      <Check label="People may upload and download files during a session. Every file is logged, and administrators always can" checked={form.allowFiles} onChange={(allowFiles) => set({ allowFiles })} />
      <fieldset style={{ border: 0, padding: 0, margin: 0 }} className="col">
        <legend className="small" style={{ padding: 0, marginBottom: 6 }}>Roles that may ask for these accounts</legend>
        {askers.map((r) => <Check key={r.id} label={r.name} checked={form.requesterRoles.includes(r.id)} onChange={(on) => set({ requesterRoles: on ? [...form.requesterRoles, r.id] : form.requesterRoles.filter((x) => x !== r.id) })} />)}
      </fieldset>
      <h3>Password rotation</h3>
      <Check label="Rotate on a schedule" checked={form.rotationDays !== null} onChange={(on) => set({ rotationDays: on ? 30 : null })} />
      <div className="grid2">
        {form.rotationDays !== null && <Field label="Every how many days"><input className="input" type="number" min={1} max={365} required value={form.rotationDays} onChange={(e) => set({ rotationDays: Number(e.target.value) })} /></Field>}
        <Field label="Password length"><input className="input" type="number" min={12} max={128} required value={form.passwordLength} onChange={(e) => set({ passwordLength: Number(e.target.value) })} /></Field>
      </div>
      <Check label="Also rotate after every use" checked={form.rotateAfterUse} onChange={(rotateAfterUse) => set({ rotateAfterUse })} />
    </FormDialog>
  );
}

const ACTION: Record<string, string> = { block: 'Block it', suspend: 'Suspend the session', terminate: 'End the session' };
const RESTARTS = ['reboot', 'shutdown', 'poweroff', 'halt', 'init 0', 'init 6', 'telinit 0', 'telinit 6', 'systemctl reboot', 'systemctl poweroff', 'systemctl halt', 'Restart-Computer', 'Stop-Computer', 'reload', 'request restart system', 'request shutdown system'];

const WINDOWS_SETS: [string, string[]][] = [
  ['Control Panel', ['control', '*.cpl']],
  ['Settings app', ['SystemSettings']],
  ['Registry', ['regedit', 'regedt32', 'reg']],
  ['Command Prompt and PowerShell', ['cmd', 'powershell', 'powershell_ise', 'pwsh', 'WindowsTerminal']],
  ['Management consoles', ['mmc', 'ServerManager']],
  ['Task Manager', ['taskmgr']],
];
const LINUX_SETS: [string, string[]][] = [
  ['Restart and shutdown', RESTARTS],
  ['Disks', ['mkfs*', 'fdisk', 'parted', 'wipefs', 'dd']],
  ['User accounts', ['useradd', 'usermod', 'userdel', 'passwd', 'visudo']],
  ['Services', ['systemctl stop', 'systemctl disable', 'service * stop']],
];
const PLATFORM: Record<string, string> = { any: 'Linux and Windows', linux: 'Linux', windows: 'Windows', web: 'Web applications' };
const KIND: Record<string, string> = { contains: 'Anywhere in the line', window: 'In a window title', page: 'In the address of a page' };

const WEB_SETS: [string, string[]][] = [
  ['Settings', ['/settings', '/admin/']],
  ['User accounts', ['/users', '/roles']],
  ['Removing anything', ['DELETE *', 'POST */delete']],
  ['Exports', ['/export', '*.csv', '*.xlsx']],
];

function PickMany({ legend, everything, items, chosen, onChange }: { legend: string; everything: string; items: any[]; chosen: string[]; onChange: (ids: string[]) => void }) {
  const [some, setSome] = useState(chosen.length > 0);
  return (
    <fieldset style={{ border: 0, padding: 0, margin: 0 }} className="col">
      <legend className="small" style={{ padding: 0, marginBottom: 6 }}>{legend}</legend>
      <Check label={everything} checked={!some} onChange={(all) => { setSome(!all); if (all) onChange([]); }} />
      {some && items.map((i) => <Check key={i.id} label={i.name} checked={chosen.includes(i.id)} onChange={(on) => onChange(on ? [...chosen, i.id] : chosen.filter((x) => x !== i.id))} />)}
      {some && !chosen.length && <div className="small warn">Nothing is ticked, so the rule applies everywhere.</div>}
    </fieldset>
  );
}

function RuleForm({ rule, onClose, onDone }: { rule?: any; onClose: () => void; onDone: () => void }) {
  const enclaves = useApi<any[]>('/enclaves');
  const archetypes = useApi<any[]>('/archetypes');
  const [form, setForm] = useState({
    name: rule?.name ?? '', platform: (rule?.platform ?? 'linux') as string, kind: (rule?.kind ?? 'command') as 'command' | 'contains' | 'window' | 'page', patterns: (rule?.patterns.join('\n') ?? '') as string, action: rule?.action ?? 'suspend',
    note: rule?.note ?? '', enabled: rule?.enabled ?? true, enclaveIds: (rule?.enclave_ids ?? []) as string[], archetypeIds: (rule?.archetype_ids ?? []) as string[],
  });
  const [sample, setSample] = useState({ line: '', type: ['windows', 'web'].includes(rule?.platform) ? rule.platform : 'linux' });
  const [verdict, setVerdict] = useState<boolean | null>(null);
  const attempt = useAction();
  const set = (change: Partial<typeof form>) => { setForm({ ...form, ...change }); setVerdict(null); };
  const windows = form.platform === 'windows';
  const web = form.platform === 'web';
  const choosePlatform = (platform: string) => {
    set({ platform, kind: platform === 'web' ? 'page' : form.kind === 'page' || (platform !== 'windows' && form.kind === 'window') ? 'command' : form.kind });
    setSample({ line: '', type: platform === 'any' ? 'linux' : platform });
  };
  const sets = web ? WEB_SETS : [...(windows ? [] : LINUX_SETS), ...(form.platform === 'linux' ? [] : WINDOWS_SETS)];
  const patterns = form.patterns.split('\n').map((p) => p.trim()).filter(Boolean);
  return (
    <FormDialog title={rule ? `Change ${rule.name}` : 'Add command rule'} submit="Save rule" onClose={onClose} onDone={onDone} onSubmit={() => api(rule ? 'PUT' : 'POST', rule ? `/command-rules/${rule.id}` : '/command-rules', { ...form, patterns })}>
      <Field label="Name"><input className="input" required maxLength={60} placeholder={web ? 'No user management' : windows ? 'No Control Panel' : 'No restarts'} value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      <Field label="For" hint={form.platform === 'linux' || web ? undefined : 'On Windows, rules work on servers where Windows Guard is installed. Get it under Assets.'}>
        <select className="input" value={form.platform} onChange={(e) => choosePlatform(e.target.value)}>
          <option value="linux">Linux (SSH)</option>
          <option value="windows">Windows (RDP)</option>
          <option value="web">Web applications (browser)</option>
          <option value="any">Linux, Windows, databases and network devices</option>
        </select>
      </Field>
      {!web && <Field label="Look for">
        <select className="input" value={form.kind} onChange={(e) => set({ kind: e.target.value as typeof form.kind })}>
          <option value="command">{windows ? 'A program that opens' : 'A command, also behind sudo, pipes and bash -c'}</option>
          <option value="contains">{windows ? 'Text anywhere in the command line of a program' : 'Text anywhere in the line'}</option>
          {windows && <option value="window">Text in the title of a window</option>}
        </select>
      </Field>}
      <Field label={web ? 'Parts of the address, one per line' : form.kind !== 'command' ? 'Texts, one per line' : windows ? 'Programs, one per line' : 'Commands, one per line'} hint={web ? 'A page with this in its address does not open: "/admin/" stops https://app.example.com/admin/users. Put a method in front to stop only that: "DELETE /users" still lets people look. * stands for any text.' : form.kind === 'window' ? 'Capital letters make no difference. Titles follow the language of Windows, and a document or web page can have the same title.' : form.kind === 'command' && windows ? 'The name without .exe, such as "regedit". Words after it have to appear too: "mmc *services.msc" leaves other consoles alone. * stands for any text. Commands typed inside PowerShell are not seen, so forbid PowerShell itself.' : form.kind === 'command' ? 'Words after the command have to appear too: "systemctl reboot" leaves "systemctl status" alone. * stands for any text, as in "mkfs*".' : 'Capital letters make no difference.'}>
        <textarea className="input mono" required rows={5} value={form.patterns} onChange={(e) => set({ patterns: e.target.value })} />
      </Field>
      {(form.kind === 'command' || web) && <div className="row" role="group" aria-label="Add ready-made lines"><span className="small muted">Add:</span>{sets.map(([label, lines]) => <button key={label} type="button" className="btn sm" onClick={() => set({ patterns: [...new Set([...patterns, ...lines])].join('\n') })}>{label}</button>)}</div>}
      <Field label="What happens">
        <select className="input" value={form.action} onChange={(e) => set({ action: e.target.value })}>
          <option value="block">{web ? 'Block: the page does not open, the session goes on' : windows ? 'Block: close it, the session goes on' : 'Block: the command does not run, the session goes on'}</option>
          <option value="suspend">Suspend: also lock the input until someone else unlocks it</option>
          <option value="terminate">Terminate: end the session at once</option>
        </select>
      </Field>
      <Field label="Message to the person"><input className="input" maxLength={200} placeholder="Ask the operations team first." value={form.note} onChange={(e) => set({ note: e.target.value })} /></Field>
      <div className="grid2">
        <PickMany legend="Enclaves" everything="Every enclave" items={enclaves.data ?? []} chosen={form.enclaveIds} onChange={(enclaveIds) => set({ enclaveIds })} />
        <PickMany legend="Archetypes" everything="Every archetype" items={archetypes.data ?? []} chosen={form.archetypeIds} onChange={(archetypeIds) => set({ archetypeIds })} />
      </div>
      <Check label="This rule is on" checked={form.enabled} onChange={(enabled) => set({ enabled })} />
      <h3>Try it</h3>
      <div className="row">
        <input className="input mono" style={{ flex: '1 1 200px', width: 'auto' }} aria-label="Example line" placeholder={web ? 'DELETE https://app.example.com/users/3' : form.kind === 'window' ? 'Network Connections' : windows ? 'control.exe' : 'sudo reboot'} value={sample.line} onChange={(e) => { setSample({ ...sample, line: e.target.value }); setVerdict(null); }} />
        {!web && <select className="input" style={{ width: 'auto' }} aria-label="System" value={sample.type} onChange={(e) => { setSample({ ...sample, type: e.target.value }); setVerdict(null); }}>{Object.entries(TYPE).filter(([id]) => id !== 'web').map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select>}
        <button type="button" className="btn" disabled={!sample.line || !patterns.length || attempt.busy} onClick={() => attempt.run(async () => setVerdict((await api('POST', '/command-rules/try', { kind: form.kind, patterns, ...sample })).matches))}>Try</button>
      </div>
      <Problem>{attempt.error}</Problem>
      {verdict !== null && <div role="status" className={`notice ${verdict ? 'bad' : ''}`}>{verdict ? 'The rule stops this line.' : 'The rule lets this line through.'}</div>}
    </FormDialog>
  );
}

function CommandRules({ manage }: { manage: boolean }) {
  const { data, error, reload } = useApi<any[]>('/command-rules');
  const [dialog, setDialog] = useState<{ kind: 'edit' | 'remove'; rule?: any } | null>(null);
  const close = () => setDialog(null);
  const done = () => { close(); void reload(); };
  return (
    <section className="card col">
      <div className="row between"><h2>Command rules</h2>{manage && <button className="btn primary" onClick={() => setDialog({ kind: 'edit' })}>Add command rule</button>}</div>
      <p className="soft small">On Linux, Keyridian checks every line before it runs. On Windows, it closes a forbidden program or window right after it opens, on servers where Windows Guard is installed (see Assets). In web applications, a forbidden page does not open. A change applies at once, also to sessions that are open. A script, an alias or a renamed program can still get past a rule, so for a hard limit also restrict the account on the server itself.</p>
      <Problem>{error}</Problem>
      <div className="scroll">
        <table className="log" style={{ minWidth: 820 }}>
          {!!data?.length && <thead><tr><th>Rule</th><th>For</th><th>Looks for</th><th>What happens</th><th>Where</th><th>Stopped, last 30 days</th><th /></tr></thead>}
          <tbody>
            {data?.map((r) => (
              <tr key={r.id}>
                <td className="name">{r.name}{!r.enabled && <div className="warn tiny" style={{ fontWeight: 400 }}>Turned off</div>}</td>
                <td>{PLATFORM[r.platform]}</td>
                <td style={{ maxWidth: 300 }}><span className="mono">{r.patterns.slice(0, 6).join(', ')}</span>{r.patterns.length > 6 && <span className="muted tiny"> and {r.patterns.length - 6} more</span>}{KIND[r.kind] && <div className="muted tiny">{KIND[r.kind]}</div>}</td>
                <td>{ACTION[r.action]}</td>
                <td>{r.enclaves.join(', ') || 'Every enclave'}<div className="muted tiny">{r.archetypes.join(', ') || 'Every archetype'}</div></td>
                <td>{r.hits}</td>
                <td className="actions">{manage && <><button className="link" onClick={() => setDialog({ kind: 'edit', rule: r })}>Change</button><button className="link danger" onClick={() => setDialog({ kind: 'remove', rule: r })}>Remove</button></>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && !data.length && <Empty>No command rules yet, so every command and page is allowed. All of them are logged.</Empty>}
      </div>
      {dialog?.kind === 'edit' && <RuleForm rule={dialog.rule} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.rule.name}`} text="People can run these commands again right away. What the rule stopped before stays in the logs." action="Remove rule" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/command-rules/${dialog.rule.id}`)} />}
    </section>
  );
}

export function Policies() {
  const me = useMe();
  const manage = me.can('policies.manage');
  const [params] = useSearchParams();
  const [tab, setTab] = useState<'access' | 'commands'>(params.get('tab') === 'commands' ? 'commands' : 'access');
  const { data, error, reload } = useApi<any[]>('/policies');
  const [dialog, setDialog] = useState<{ kind: 'edit' | 'remove'; policy?: any } | null>(null);
  const close = () => setDialog(null);
  const done = () => { close(); void reload(); };
  return (
    <>
      <PageHead title="Policies">
        <Chips label="View" value={tab} options={[['access', 'Access policies'], ['commands', 'Command rules']]} onChange={setTab} />
        {tab === 'access' && manage && <button className="btn primary" onClick={() => setDialog({ kind: 'edit' })}>Add policy</button>}
      </PageHead>
      {tab === 'commands' && <CommandRules manage={manage} />}
      {tab === 'access' && <Problem>{error}</Problem>}
      {tab === 'access' && <div style={{ display: 'grid', gap: 20, gridTemplateColumns: 'repeat(auto-fit, minmax(min(360px, 100%), 1fr))' }}>
        {data?.map((p) => (
          <section className="card col" key={p.id}>
            <div className="row between"><h2>{p.name}</h2><span className="small muted">{plural(p.accounts, 'account')}</span></div>
            {p.description && <p className="soft">{p.description}</p>}
            <dl className="facts">
              <dt>Approvals</dt><dd>{p.approvals_required ? plural(p.approvals_required, 'person', 'people') : 'None needed'}</dd>
              <dt>Longest access</dt><dd>{minutes(p.max_minutes)}</dd>
              <dt>Ticket</dt><dd>{p.ticket_required ? 'Required' : 'Optional'}</dd>
              <dt>See the password</dt><dd>{p.allow_reveal ? 'Allowed after approval' : 'Never, sessions only'}</dd>
              <dt>Files</dt><dd>{p.allow_files ? 'Upload and download allowed' : 'Off, except for administrators'}</dd>
              <dt>Rotation</dt><dd>{[p.rotation_days && `every ${plural(p.rotation_days, 'day')}`, p.rotate_after_use && 'after every use'].filter(Boolean).join(', and ') || 'By hand'}</dd>
              <dt>Password length</dt><dd>{p.password_length} characters</dd>
              <dt>Who may ask</dt><dd>{p.requester_role_names.join(', ') || <span className="warn">Nobody</span>}</dd>
            </dl>
            {manage && <div className="row" style={{ marginTop: 'auto' }}><button className="btn sm" onClick={() => setDialog({ kind: 'edit', policy: p })}>Change</button><button className="link danger" onClick={() => setDialog({ kind: 'remove', policy: p })}>Remove</button></div>}
          </section>
        ))}
      </div>}
      {tab === 'access' && data && !data.length && <section className="card"><Empty>No policies yet.</Empty></section>}
      {dialog?.kind === 'edit' && <PolicyForm policy={dialog.policy} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.policy.name}`} text="Accounts that use it have to move to another policy first." action="Remove policy" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/policies/${dialog.policy.id}`)} />}
    </>
  );
}
