import { lazy, Suspense } from 'react';
import { CommandList, Replay, WatchTerminal } from './terminal.tsx';

// The remote desktop code is large, and only people who open or watch a desktop need it.
const WatchDesktop = lazy(() => import('./desktop.tsx').then((m) => ({ default: m.WatchDesktop })));
const ReplayDesktop = lazy(() => import('./desktop.tsx').then((m) => ({ default: m.ReplayDesktop })));
export const OwnDesktop = lazy(() => import('./desktop.tsx').then((m) => ({ default: m.OwnDesktop })));

interface Session {
  id: string;
  kind: 'terminal' | 'desktop';
}

export function Watch({ session, commands, onEnd }: { session: Session; commands?: boolean; onEnd?: () => void }) {
  if (session.kind === 'desktop') return <Suspense><WatchDesktop sessionId={session.id} onEnd={onEnd} /></Suspense>;
  return <><WatchTerminal sessionId={session.id} onEnd={onEnd} />{commands && <CommandList sessionId={session.id} live />}</>;
}

export function ReplayView({ session }: { session: Session }) {
  return session.kind === 'desktop' ? <Suspense><ReplayDesktop sessionId={session.id} /></Suspense> : <Replay sessionId={session.id} />;
}
