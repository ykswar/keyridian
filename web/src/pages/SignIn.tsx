import QRCode from 'qrcode';
import { useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { api, ApiError } from '../api.ts';
import { Logo, PRODUCT } from '../brand.tsx';
import { Field, Problem, useAction } from '../ui.tsx';

type Done = { onDone: () => Promise<void> };

function Gate({ title, text, onSubmit, children }: { title: string; text?: ReactNode; onSubmit: () => void; children: ReactNode }) {
  return (
    <div className="gate">
      <form className="card col" onSubmit={(e: FormEvent) => { e.preventDefault(); onSubmit(); }}>
        <div className="brand" style={{ padding: 0 }}><Logo /><span>{PRODUCT}</span></div>
        <h1 style={{ fontSize: 22 }}>{title}</h1>
        {text && <p className="soft">{text}</p>}
        {children}
      </form>
    </div>
  );
}

export function SignIn({ orgName, notice, onDone }: Done & { orgName: string; notice: string }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [askCode, setAskCode] = useState(false);
  const { busy, error, run } = useAction();

  const submit = () =>
    run(async () => {
      try {
        await api('POST', '/auth/login', { username, password, ...(askCode && { code: code.replaceAll(' ', '') }) });
      } catch (e) {
        if ((e as ApiError).code === 'mfa_required') return setAskCode(true);
        setCode('');
        throw e;
      }
      await onDone();
    });

  return (
    <Gate title={orgName ? `Sign in to ${orgName}` : 'Sign in'} onSubmit={submit}>
      {notice && <p className="notice" style={{ whiteSpace: 'pre-line' }}>{notice}</p>}
      {askCode ? (
        <Field label="6 digit code from your authenticator app">
          <input className="input" autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
        </Field>
      ) : (
        <>
          <Field label="Username"><input className="input" autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></Field>
          <Field label="Password"><input className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></Field>
        </>
      )}
      <Problem>{error}</Problem>
      <button className="btn primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      {askCode && <button type="button" className="link" onClick={() => { setAskCode(false); setPassword(''); setCode(''); }}>Use another account</button>}
    </Gate>
  );
}

export function Setup({ onDone }: Done) {
  const [form, setForm] = useState({ token: '', name: '', username: '', password: '' });
  const [again, setAgain] = useState('');
  const { busy, error, run } = useAction();
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });

  return (
    <Gate
      title="Set up the first administrator"
      text="The setup token is in the .env file on the server. It proves that you run this installation."
      onSubmit={() => run(async () => {
        if (form.password !== again) throw new Error('The two passwords are not the same.');
        await api('POST', '/auth/setup', form);
        await onDone();
      })}
    >
      <Field label="Setup token"><input className="input" autoFocus autoComplete="off" value={form.token} onChange={set('token')} required /></Field>
      <Field label="Your name"><input className="input" autoComplete="name" value={form.name} onChange={set('name')} required /></Field>
      <Field label="Username"><input className="input" autoComplete="username" value={form.username} onChange={set('username')} required /></Field>
      <Field label="Password" hint="At least 12 characters."><input className="input" type="password" autoComplete="new-password" minLength={12} value={form.password} onChange={set('password')} required /></Field>
      <Field label="Password again"><input className="input" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} required /></Field>
      <Problem>{error}</Problem>
      <button className="btn primary" disabled={busy}>Create administrator</button>
    </Gate>
  );
}

export function PasswordFields({ onDone, submit }: { onDone: () => unknown; submit: string }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const { busy, error, run } = useAction();
  return (
    <>
      <Field label="Current password"><input className="input" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} /></Field>
      <Field label="New password" hint="At least 12 characters."><input className="input" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></Field>
      <Field label="New password again"><input className="input" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} /></Field>
      <Problem>{error}</Problem>
      <button
        type="button"
        className="btn primary"
        disabled={busy || !current || !next}
        onClick={() => run(async () => {
          if (next !== again) throw new Error('The two new passwords are not the same.');
          await api('POST', '/auth/password', { current, next });
          setCurrent('');
          setNext('');
          setAgain('');
          await onDone();
        })}
      >
        {submit}
      </button>
    </>
  );
}

export function ChoosePassword({ onDone }: Done) {
  return (
    <Gate title="Choose a new password" text="You signed in with a temporary password. Replace it with one that only you know." onSubmit={() => {}}>
      <PasswordFields onDone={onDone} submit="Save and continue" />
    </Gate>
  );
}

export function MfaFields({ onDone }: { onDone: () => unknown }) {
  const [password, setPassword] = useState('');
  const [setup, setSetup] = useState<{ secret: string; image: string } | null>(null);
  const [code, setCode] = useState('');
  const { busy, error, run } = useAction();

  if (!setup) {
    return (
      <>
        <Field label="Your password"><input className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
        <Problem>{error}</Problem>
        <button type="button" className="btn primary" disabled={busy || !password} onClick={() => run(async () => {
          const { secret, uri } = await api('POST', '/auth/mfa/start', { password });
          setSetup({ secret, image: await QRCode.toDataURL(uri, { width: 200, margin: 2 }) });
        })}>Show the QR code</button>
      </>
    );
  }
  return (
    <>
      <p className="soft">Scan this with an authenticator app, then enter the code it shows.</p>
      <img src={setup.image} width={200} height={200} alt="QR code for your authenticator app" style={{ borderRadius: 6 }} />
      <p className="small muted">Cannot scan it? Type this key in the app:<br /><span className="mono">{setup.secret.match(/.{4}/g)!.join(' ')}</span></p>
      <Field label="6 digit code"><input className="input" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></Field>
      <Problem>{error}</Problem>
      <button type="button" className="btn primary" disabled={busy || !code} onClick={() => run(async () => {
        await api('POST', '/auth/mfa/confirm', { code: code.replaceAll(' ', '') });
        await onDone();
      })}>Turn on two-step sign-in</button>
    </>
  );
}

export function SetUpMfa({ onDone }: Done) {
  return (
    <Gate title="Set up two-step sign-in" text="Your organization asks everyone for a code from an authenticator app." onSubmit={() => {}}>
      <MfaFields onDone={onDone} />
    </Gate>
  );
}
