import { useCallback, useEffect, useRef, useState } from 'react';

export class ApiError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

/** Fired when the server says the login is gone or needs a next step, so the app can show the right screen. */
export const onAuthChange = new EventTarget();

export async function api<T = any>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown, background = false): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers: { ...(method !== 'GET' && { 'x-keyridian': '1' }), ...(background && { 'x-keyridian-background': '1' }), ...(body !== undefined && { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError('offline', 'Keyridian cannot be reached. Check your connection.');
  }
  const data = await res.json().catch(() => null);
  if (res.ok) return data as T;
  const error = new ApiError(data?.code ?? 'error', data?.message ?? 'Something went wrong.');
  if (['signed_out', 'must_change_password', 'must_set_mfa'].includes(error.code)) onAuthChange.dispatchEvent(new Event('change'));
  throw error;
}

export interface Loaded<T> {
  data: T | undefined;
  error: string;
  reload: () => Promise<void>;
}

/** Loads a path, and again every `everyMs`. Pass null to load nothing. Repeats do not count as activity, so an unattended console still signs out. */
export function useApi<T = any>(path: string | null, everyMs = 0): Loaded<T> {
  const [state, setState] = useState<{ path: string | null; data?: T; error: string }>({ path, error: '' });
  const wanted = useRef(path);
  wanted.current = path;

  const load = useCallback(async (background: boolean) => {
    if (!path) return;
    try {
      const data = await api<T>('GET', path, undefined, background);
      if (wanted.current === path) setState({ path, data, error: '' });
    } catch (error) {
      if (wanted.current === path) setState((old) => ({ path, data: old.path === path ? old.data : undefined, error: (error as Error).message }));
    }
  }, [path]);

  useEffect(() => {
    void load(false);
    if (!everyMs) return;
    const timer = setInterval(() => document.visibilityState === 'visible' && void load(true), everyMs);
    return () => clearInterval(timer);
  }, [load, everyMs]);
  const reload = useCallback(() => load(false), [load]);

  return { data: state.data, error: state.error, reload };
}

export function socketUrl(path: string): string {
  return `${location.origin.replace(/^http/, 'ws')}/api${path}`;
}
