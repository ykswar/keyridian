import { useState } from 'react';
import { api, useApi } from '../api.ts';
import { minutes, plural } from '../format.ts';
import { Check, Confirm, Empty, Field, FormDialog, PageHead, Problem, useMe } from '../ui.tsx';

function PolicyForm({ policy, onClose, onDone }: { policy?: any; onClose: () => void; onDone: () => void }) {
  const { data } = useApi<{ roles: any[] }>('/roles');
  const [form, setForm] = useState({
    name: policy?.name ?? '', description: policy?.description ?? '', approvalsRequired: policy?.approvals_required ?? 1, maxMinutes: policy?.max_minutes ?? 120,
    ticketRequired: policy?.ticket_required ?? false, allowReveal: policy?.allow_reveal ?? false, rotationDays: policy ? policy.rotation_days : 30,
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

export function Policies() {
  const me = useMe();
  const manage = me.can('policies.manage');
  const { data, error, reload } = useApi<any[]>('/policies');
  const [dialog, setDialog] = useState<{ kind: 'edit' | 'remove'; policy?: any } | null>(null);
  const close = () => setDialog(null);
  const done = () => { close(); void reload(); };
  return (
    <>
      <PageHead title="Policies">{manage && <button className="btn primary" onClick={() => setDialog({ kind: 'edit' })}>Add policy</button>}</PageHead>
      <Problem>{error}</Problem>
      <div style={{ display: 'grid', gap: 20, gridTemplateColumns: 'repeat(auto-fit, minmax(min(360px, 100%), 1fr))' }}>
        {data?.map((p) => (
          <section className="card col" key={p.id}>
            <div className="row between"><h2>{p.name}</h2><span className="small muted">{plural(p.accounts, 'account')}</span></div>
            {p.description && <p className="soft">{p.description}</p>}
            <dl className="facts">
              <dt>Approvals</dt><dd>{p.approvals_required ? plural(p.approvals_required, 'person', 'people') : 'None needed'}</dd>
              <dt>Longest access</dt><dd>{minutes(p.max_minutes)}</dd>
              <dt>Ticket</dt><dd>{p.ticket_required ? 'Required' : 'Optional'}</dd>
              <dt>See the password</dt><dd>{p.allow_reveal ? 'Allowed after approval' : 'Never, sessions only'}</dd>
              <dt>Rotation</dt><dd>{[p.rotation_days && `every ${plural(p.rotation_days, 'day')}`, p.rotate_after_use && 'after every use'].filter(Boolean).join(', and ') || 'By hand'}</dd>
              <dt>Password length</dt><dd>{p.password_length} characters</dd>
              <dt>Who may ask</dt><dd>{p.requester_role_names.join(', ') || <span className="warn">Nobody</span>}</dd>
            </dl>
            {manage && <div className="row" style={{ marginTop: 'auto' }}><button className="btn sm" onClick={() => setDialog({ kind: 'edit', policy: p })}>Change</button><button className="link danger" onClick={() => setDialog({ kind: 'remove', policy: p })}>Remove</button></div>}
          </section>
        ))}
      </div>
      {data && !data.length && <section className="card"><Empty>No policies yet.</Empty></section>}
      {dialog?.kind === 'edit' && <PolicyForm policy={dialog.policy} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove' && <Confirm title={`Remove ${dialog.policy.name}`} text="Accounts that use it have to move to another policy first." action="Remove policy" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/policies/${dialog.policy.id}`)} />}
    </>
  );
}
