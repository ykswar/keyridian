import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, useApi } from '../api.ts';
import { plural, when } from '../format.ts';
import { Check, Confirm, Dialog, Empty, Field, Figures, FormDialog, PageHead, Problem, Secret, useAction, useMe } from '../ui.tsx';

interface Role { id: string; name: string; description: string; builtin: boolean; permissions: string[]; people: number }

function PersonForm({ person, roles, onClose, onDone }: { person?: any; roles: Role[]; onClose: () => void; onDone: (made?: { name: string; temporaryPassword: string }) => void }) {
  const [form, setForm] = useState({ username: person?.username ?? '', name: person?.display_name ?? '', email: person?.email ?? '', roleId: person?.role_id ?? '', active: person?.active ?? true });
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change });
  return (
    <FormDialog
      title={person ? `Change ${person.display_name}` : 'Add person'}
      submit={person ? 'Save' : 'Add person'}
      onClose={onClose}
      onDone={() => {}}
      onSubmit={async () => {
        const { username, active, ...rest } = form;
        const made = await api(person ? 'PUT' : 'POST', person ? `/users/${person.id}` : '/users', person ? { ...rest, active } : { ...rest, username });
        onDone(person ? undefined : { name: form.name, temporaryPassword: made.temporaryPassword });
      }}
    >
      <Field label="Name"><input className="input" required value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
      {!person && <Field label="Username"><input className="input" required autoComplete="off" value={form.username} onChange={(e) => set({ username: e.target.value })} /></Field>}
      <Field label="Email"><input className="input" type="email" value={form.email} onChange={(e) => set({ email: e.target.value })} /></Field>
      <Field label="Role" hint={roles.find((r) => r.id === form.roleId)?.description}>
        <select className="input" required value={form.roleId} onChange={(e) => set({ roleId: e.target.value })}>
          <option value="">Choose a role</option>
          {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
        </select>
      </Field>
      {person && <Check label="May sign in. Turning this off ends this person's sessions and access at once" checked={form.active} onChange={(active) => set({ active })} />}
    </FormDialog>
  );
}

function RoleForm({ role, permissions, onClose, onDone }: { role?: Role; permissions: Record<string, string>; onClose: () => void; onDone: () => void }) {
  const me = useMe();
  const [form, setForm] = useState({ name: role?.name ?? '', description: role?.description ?? '', permissions: role?.permissions ?? [] });
  return (
    <FormDialog title={role ? `Change ${role.name}` : 'Add role'} submit="Save role" onClose={onClose} onDone={onDone} onSubmit={() => api(role ? 'PUT' : 'POST', role ? `/roles/${role.id}` : '/roles', form)}>
      <Field label="Name"><input className="input" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
      <Field label="Description"><input className="input" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
      <h3>What this role can do</h3>
      {Object.entries(permissions).filter(([id]) => me.can(id)).map(([id, label]) => (
        <Check key={id} label={label} checked={form.permissions.includes(id)} onChange={(on) => setForm({ ...form, permissions: on ? [...form.permissions, id] : form.permissions.filter((p) => p !== id) })} />
      ))}
      <p className="small muted">People with this role sign in again after a change.</p>
    </FormDialog>
  );
}

function Reset({ person, onClose, onDone }: { person: any; onClose: () => void; onDone: () => void }) {
  const [mfa, setMfa] = useState(false);
  const [password, setPassword] = useState('');
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`Reset sign-in of ${person.display_name}`} onClose={password ? onDone : onClose}>
      {password ? (
        <><p className="soft">Give this temporary password to {person.display_name} in a safe way. It is shown only once.</p><Secret value={password} /></>
      ) : (
        <>
          <p className="soft">This signs them out everywhere, unlocks the account and makes a temporary password.</p>
          {person.mfa_enabled && <Check label="Also remove two-step sign-in, because the phone was lost" checked={mfa} onChange={setMfa} />}
          <Problem>{error}</Problem>
          <div className="row"><button className="btn primary" disabled={busy} onClick={() => run(async () => setPassword((await api('POST', `/users/${person.id}/reset`, { mfa })).temporaryPassword))}>Reset sign-in</button></div>
        </>
      )}
    </Dialog>
  );
}

export function Users() {
  const me = useMe();
  const { data: people, error, reload } = useApi<any[]>('/users');
  const { data: roleData, reload: reloadRoles } = useApi<{ permissions: Record<string, string>; roles: Role[] }>('/roles');
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const [dialog, setDialog] = useState<{ kind: 'person' | 'reset' | 'role' | 'remove-role'; person?: any; role?: Role } | null>(null);
  const [made, setMade] = useState<{ name: string; temporaryPassword: string } | null>(null);
  const roles = roleData?.roles ?? [];
  const all = people ?? [];
  const close = () => setDialog(null);
  const done = () => { close(); void reload(); void reloadRoles(); };
  const shown = all.filter((u) => `${u.display_name} ${u.username} ${u.role}`.toLowerCase().includes(q.trim().toLowerCase()));

  return (
    <>
      <PageHead title="Users & Roles"><button className="btn primary" onClick={() => setDialog({ kind: 'person' })}>Add person</button></PageHead>
      <div className="stack">
        <Figures items={[
          { value: all.filter((u) => u.active).length, label: 'active people' },
          { value: all.filter((u) => u.active && roles.find((r) => r.id === u.role_id)?.permissions.includes('requests.approve')).length, label: 'can approve requests' },
          { value: all.filter((u) => u.active && !u.mfa_enabled).length, label: 'without two-step sign-in', tone: all.some((u) => u.active && !u.mfa_enabled) ? 'warn' : '' },
          { value: all.filter((u) => u.locked).length, label: 'locked out' },
        ]} />
        <Problem>{error}</Problem>
        <section className="card col">
          <div className="row between"><h2>People</h2><div className="search"><input className="input" type="search" aria-label="Filter people" placeholder="Filter by name or role" value={q} onChange={(e) => setQ(e.target.value)} /></div></div>
          <div className="scroll">
            <table className="log" style={{ minWidth: 760 }}>
              <thead><tr><th>Name</th><th>Username</th><th>Role</th><th>Two-step sign-in</th><th>Last sign-in</th><th>Status</th><th /></tr></thead>
              <tbody>
                {shown.map((u) => (
                  <tr key={u.id}>
                    <td className="name">{u.display_name}<div className="muted tiny" style={{ fontWeight: 400 }}>{u.email}</div></td><td>{u.username}</td><td>{u.role}</td>
                    <td className={u.mfa_enabled ? '' : 'warn'}>{u.mfa_enabled ? 'On' : 'Off'}</td><td>{when(u.last_login_at)}</td>
                    <td className={!u.active || u.locked ? 'bad' : ''}>{!u.active ? 'Blocked' : u.locked ? 'Locked out' : u.must_change_password ? 'Temporary password' : 'Active'}</td>
                    <td className="actions"><button className="link" onClick={() => setDialog({ kind: 'person', person: u })}>Change</button>{u.id !== me.id && <button className="link" onClick={() => setDialog({ kind: 'reset', person: u })}>Reset sign-in</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {people && !shown.length && <Empty>Nobody matches this filter.</Empty>}
          </div>
        </section>
        <section className="card col">
          <div className="row between"><h2>Roles</h2><button className="btn" onClick={() => setDialog({ kind: 'role' })}>Add role</button></div>
          <div className="scroll">
            <table className="log" style={{ minWidth: 700 }}>
              <thead><tr><th>Role</th><th>People</th><th>What it can do</th><th /></tr></thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r.id}>
                    <td className="name">{r.name}<div className="muted tiny" style={{ fontWeight: 400, maxWidth: 220 }}>{r.description}</div></td><td>{plural(r.people, 'person', 'people')}</td>
                    <td className="soft">{r.permissions.length === Object.keys(roleData!.permissions).length ? 'Everything' : r.permissions.map((p) => roleData!.permissions[p]).join('. ')}</td>
                    <td className="actions">{r.builtin ? <span className="muted">Built in</span> : <><button className="link" onClick={() => setDialog({ kind: 'role', role: r })}>Change</button><button className="link danger" onClick={() => setDialog({ kind: 'remove-role', role: r })}>Remove</button></>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
      {dialog?.kind === 'person' && <PersonForm person={dialog.person} roles={roles} onClose={close} onDone={(m) => { if (m) setMade(m); done(); }} />}
      {dialog?.kind === 'reset' && <Reset person={dialog.person} onClose={close} onDone={done} />}
      {dialog?.kind === 'role' && roleData && <RoleForm role={dialog.role} permissions={roleData.permissions} onClose={close} onDone={done} />}
      {dialog?.kind === 'remove-role' && <Confirm title={`Remove ${dialog.role!.name}`} text="People with this role need another role first." action="Remove role" onClose={close} onDone={done} onConfirm={() => api('DELETE', `/roles/${dialog.role!.id}`)} />}
      {made && (
        <Dialog title={`${made.name} was added`} onClose={() => setMade(null)}>
          <p className="soft">Give this temporary password to {made.name} in a safe way. It is shown only once, and has to be changed at the first sign-in.</p>
          <Secret value={made.temporaryPassword} />
        </Dialog>
      )}
    </>
  );
}
