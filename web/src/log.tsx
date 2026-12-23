import { useEffect, useState } from 'react';
import { api, useApi } from './api.ts';
import { Field, useAction } from './ui.tsx';

/** Search words and dates, and the pages of a list that is read newest first. */
export function useLog(path: string, key: string, extra: Record<string, string>, everyMs = 0) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [older, setOlder] = useState<any[]>([]);
  const action = useAction();
  useEffect(() => {
    const timer = setTimeout(() => setQuery(q.trim()), 250);
    return () => clearTimeout(timer);
  }, [q]);
  const params = new URLSearchParams({ q: query, ...extra });
  if (from) params.set('from', new Date(`${from}T00:00`).toISOString());
  if (to) {
    const end = new Date(`${to}T00:00`);
    end.setDate(end.getDate() + 1);
    params.set('to', end.toISOString());
  }
  const filter = params.toString();
  // Only while the first page is all there is: with older pages below it, new entries would push some out of view.
  const { data, error, reload } = useApi<any[]>(`${path}?${filter}`, older.length ? 0 : everyMs);
  useEffect(() => setOlder([]), [filter]);
  const rows = [...(data ?? []), ...older];
  const lastPage = older.length ? older.length % 100 !== 0 : (data?.length ?? 0) < 100;
  return {
    rows, filter, action, reload, error: error || action.error, empty: !!data && !rows.length,
    search: (placeholder: string) => <div className="search"><Field label="Contains"><input className="input" type="search" placeholder={placeholder} value={q} onChange={(e) => setQ(e.target.value)} /></Field></div>,
    dates: (
      <>
        <Field label="From"><input className="input" type="date" value={from} onChange={(e) => setFrom(e.target.value)} /></Field>
        <Field label="Until"><input className="input" type="date" value={to} onChange={(e) => setTo(e.target.value)} /></Field>
      </>
    ),
    more: !lastPage && <button className="btn" disabled={action.busy} onClick={() => action.run(async () => { const next = await api('GET', `${path}?${filter}&before=${rows.at(-1)[key]}`); setOlder([...older, ...next]); })}>Show older entries</button>,
  };
}
