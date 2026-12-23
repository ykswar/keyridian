import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, useApi } from '../api.ts';
import { Check, Field, PageHead, Problem, useAction } from '../ui.tsx';

export function Configuration() {
  const { data, error } = useApi<Record<string, any>>('/settings');
  return (
    <>
      <PageHead title="Configuration" />
      <Problem>{error}</Problem>
      {data && <Form initial={data} />}
    </>
  );
}

function Form({ initial }: { initial: Record<string, any> }) {
  const [form, setForm] = useState(initial);
  const [saved, setSaved] = useState(false);
  const { busy, error, run } = useAction();
  const set = (key: string, value: unknown) => { setSaved(false); setForm({ ...form, [key]: value }); };
  const number = (key: string, label: string, min: number, max: number, hint?: string) => (
    <Field label={label} hint={hint}><input className="input" type="number" required min={min} max={max} value={form[key]} onChange={(e) => set(key, Number(e.target.value))} /></Field>
  );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      setForm(await api('PUT', '/settings', form));
      setSaved(true);
    });
  };
  return (
    <form className="stack" style={{ maxWidth: 860 }} onSubmit={submit}>
      <section className="card col">
        <h2>General</h2>
        <Field label="Organization name" hint="Shown at sign-in and in authenticator apps."><input className="input" maxLength={80} value={form.orgName} onChange={(e) => set('orgName', e.target.value)} /></Field>
        <Field label="Notice on the sign-in page"><textarea className="input" maxLength={500} value={form.loginNotice} onChange={(e) => set('loginNotice', e.target.value)} /></Field>
      </section>
      <section className="card col">
        <h2>Signing in</h2>
        <Check label="Everyone must use two-step sign-in" checked={form.requireMfa} onChange={(v) => set('requireMfa', v)} />
        <div className="grid2">
          {number('consoleIdleMinutes', 'Sign out after minutes without activity', 5, 480)}
          {number('maxFailedLogins', 'Lock an account after failed attempts', 3, 20)}
          {number('lockoutMinutes', 'Keep it locked for minutes', 1, 1440)}
        </div>
      </section>
      <section className="card col">
        <h2>Access and recordings</h2>
        <div className="grid2">
          {number('sessionIdleMinutes', 'End a session after minutes without typing', 1, 240)}
          {number('requestExpiryHours', 'Drop unanswered requests after hours', 1, 168)}
          {number('maxFileMb', 'Largest file to upload or download, in MB', 1, 10240)}
          {number('recordingRetentionDays', 'Keep recordings for days', 0, 3650, 'Older recordings are deleted for good. 0 keeps them forever.')}
        </div>
      </section>
      <section className="card col">
        <h2>Healthcheck</h2>
        <div className="grid2">{number('healthIntervalMinutes', 'Check every how many minutes', 1, 60)}</div>
      </section>
      <Problem>{error}</Problem>
      <div className="row"><button className="btn primary" disabled={busy}>{busy ? 'Saving…' : 'Save settings'}</button>{saved && <span role="status" className="soft">Saved.</span>}</div>
    </form>
  );
}
