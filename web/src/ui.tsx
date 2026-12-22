import { createContext, useContext, useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';

export interface Me {
  id: string;
  name: string;
  username: string;
  role: string;
  permissions: string[];
  mfaEnabled: boolean;
  next: 'password' | 'mfa' | null;
}

export const MeContext = createContext<Me>(null as unknown as Me);
export const useMe = () => {
  const me = useContext(MeContext);
  return { ...me, can: (permission: string) => me.permissions.includes(permission) };
};

export function Figures({ items }: { items: { value: ReactNode; label: string; tone?: 'bad' | 'warn' | '' }[] }) {
  return (
    <section aria-label="Key figures" className="figures">
      {items.map((i) => (
        <div className="figure" key={i.label}>
          <b className={i.tone}>{i.value}</b>
          <span>{i.label}</span>
        </div>
      ))}
    </section>
  );
}

export function PageHead({ title, children }: { title: string; children?: ReactNode }) {
  useEffect(() => {
    document.title = `${title} · Keyridian`;
  }, [title]);
  return (
    <header className="page-head">
      <h1>{title}</h1>
      {children}
    </header>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

export function Check({ label, checked, onChange }: { label: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

export function Chips<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: [T, string][]; onChange: (v: T) => void }) {
  return (
    <div className="chips" role="group" aria-label={label}>
      {options.map(([id, text]) => (
        <button key={id} type="button" className="chip" aria-pressed={id === value} onClick={() => onChange(id)}>{text}</button>
      ))}
    </div>
  );
}

export function Problem({ children }: { children: ReactNode }) {
  return children ? <div role="alert" className="notice bad">{children}</div> : null;
}

/** Runs an action, and keeps whether it is busy and what went wrong. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = async (work: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setError('');
    try {
      await work();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run, setError };
}

export function Dialog({ title, wide, onClose, children }: { title: string; wide?: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current!;
    if (!dialog.open) dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog ref={ref} className={wide ? 'wide' : ''} aria-label={title} onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="col">
        <div className="row between">
          <h2>{title}</h2>
          <button type="button" className="btn sm" onClick={onClose}>Close</button>
        </div>
        {children}
      </div>
    </dialog>
  );
}

export function FormDialog({ title, submit, onSubmit, onClose, onDone, children }: {
  title: string;
  submit: string;
  onSubmit: () => Promise<unknown>;
  onClose: () => void;
  onDone?: () => void;
  children: ReactNode;
}) {
  const { busy, error, run } = useAction();
  const send = async (e: FormEvent) => {
    e.preventDefault();
    if (await run(onSubmit)) (onDone ?? onClose)();
  };
  return (
    <Dialog title={title} onClose={onClose}>
      <form className="col" onSubmit={send}>
        {children}
        <Problem>{error}</Problem>
        <div className="row">
          <button className="btn primary" disabled={busy}>{busy ? 'Working…' : submit}</button>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Dialog>
  );
}

export function Confirm({ title, text, action, onConfirm, onClose, onDone }: { title: string; text: ReactNode; action: string; onConfirm: () => Promise<unknown>; onClose: () => void; onDone?: () => void }) {
  const { busy, error, run } = useAction();
  return (
    <Dialog title={title} onClose={onClose}>
      <p className="soft">{text}</p>
      <Problem>{error}</Problem>
      <div className="row">
        <button className="btn danger" disabled={busy} onClick={async () => { if (await run(onConfirm)) (onDone ?? onClose)(); }}>{busy ? 'Working…' : action}</button>
        <button className="btn" onClick={onClose}>Keep it</button>
      </div>
    </Dialog>
  );
}

/** Shows a secret once, with a copy button. */
export function Secret({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="row">
      <code className="mono notice" style={{ flex: 1, fontSize: 16 }}>{value}</code>
      <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(value).then(() => setCopied(true), () => {})}>{copied ? 'Copied' : 'Copy'}</button>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}
