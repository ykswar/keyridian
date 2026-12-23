import type { ReactNode } from 'react';

/** The "Blok" menu icon set. */
const SHAPES = {
  dashboard: <><rect x="3" y="3" width="10" height="10" /><rect x="15" y="3" width="6" height="10" /><rect x="3" y="15" width="10" height="6" /><circle cx="18" cy="18" r="3" /></>,
  requests: <><path d="M3 11h4v6h10v-6h4v10H3z" /><circle cx="12" cy="8" r="4.5" /></>,
  records: <><path d="M3 3h13v4H7v9H3zM21 21H8v-4h9V8h4z" /><path d="M10 8.7v6.6l5-3.3z" /></>,
  assets: <><rect x="3" y="3" width="12" height="8" /><circle cx="18.7" cy="7" r="2.5" /><rect x="3" y="13" width="12" height="8" /><circle cx="18.7" cy="17" r="2.5" /></>,
  credentials: <><path fillRule="evenodd" d="M2 6h11v11H2zM5.8 9.8v3.4h3.4V9.8z" /><rect x="13" y="9.5" width="9" height="4" /><rect x="17.5" y="13.5" width="4.5" height="4" /></>,
  policies: <><path fillRule="evenodd" d="M4 3h9v7h7v11H4zM8 12.5v2h8v-2zM8 16.5v2h5v-2z" /><path d="M15 3l5 5h-5z" /></>,
  violations: <><path fillRule="evenodd" d="M8 2h8l6 6v8l-6 6H8l-6-6V8zM10 6v7h4V6zM10 15v3h4v-3z" /></>,
  users: <><circle cx="8" cy="7" r="4" /><rect x="2" y="13" width="12" height="8" /><circle cx="19" cy="10.5" r="2.8" /><rect x="16" y="15" width="6" height="6" /></>,
  health: <path fill="none" stroke="currentColor" strokeWidth="3.6" d="M1.5 13H7l3-8 4.5 14 2.5-6h5.5" />,
  reporting: <><rect x="3" y="14" width="5" height="7" /><rect x="9.5" y="8" width="5" height="13" /><rect x="16" y="12" width="5" height="9" /><circle cx="18.5" cy="7" r="2.8" /></>,
  configuration: <><rect x="2" y="5" width="11" height="4" /><circle cx="18.5" cy="7" r="3.5" /><rect x="11" y="15" width="11" height="4" /><circle cx="5.5" cy="17" r="3.5" /></>,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof SHAPES;

export function Icon({ name }: { name: IconName }) {
  return <svg className="icon" aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="currentColor">{SHAPES[name]}</svg>;
}
