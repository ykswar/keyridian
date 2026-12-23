import { useEffect, useState } from 'react';
import type { ComponentType } from 'react';
import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { api, onAuthChange, useApi } from './api.ts';
import { Logo, PRODUCT } from './brand.tsx';
import { Icon } from './icons.tsx';
import type { IconName } from './icons.tsx';
import { Assets } from './pages/Assets.tsx';
import { Configuration } from './pages/Configuration.tsx';
import { Credentials } from './pages/Credentials.tsx';
import { Dashboard } from './pages/Dashboard.tsx';
import { Healthcheck } from './pages/Healthcheck.tsx';
import { Policies } from './pages/Policies.tsx';
import { Profile } from './pages/Profile.tsx';
import { Records } from './pages/Records.tsx';
import { Reporting } from './pages/Reporting.tsx';
import { Requests } from './pages/Requests.tsx';
import { Session } from './pages/Session.tsx';
import { ChoosePassword, SetUpMfa, Setup, SignIn } from './pages/SignIn.tsx';
import { Users } from './pages/Users.tsx';
import { Violations } from './pages/Violations.tsx';
import { currentMode, saveMode } from './theme.ts';
import type { Me } from './ui.tsx';
import { MeContext } from './ui.tsx';

interface Item {
  path: string;
  label: string;
  icon: IconName;
  group: '' | 'Access' | 'Inventory' | 'Control' | 'System';
  page: ComponentType;
  /** Permission needed to see the menu item. */
  needs?: string;
}

const MENU: Item[] = [
  { path: '/', label: 'Dashboard', icon: 'dashboard', group: '', page: Dashboard },
  { path: '/requests', label: 'Requests', icon: 'requests', group: 'Access', page: Requests },
  { path: '/records', label: 'Records', icon: 'records', group: 'Access', page: Records, needs: 'records.view' },
  { path: '/assets', label: 'Assets', icon: 'assets', group: 'Inventory', page: Assets, needs: 'assets.view' },
  { path: '/credentials', label: 'Credentials', icon: 'credentials', group: 'Inventory', page: Credentials, needs: 'assets.view' },
  { path: '/policies', label: 'Policies', icon: 'policies', group: 'Control', page: Policies, needs: 'assets.view' },
  { path: '/violations', label: 'Violation Center', icon: 'violations', group: 'Control', page: Violations, needs: 'records.view' },
  { path: '/users', label: 'Users & Roles', icon: 'users', group: 'Control', page: Users, needs: 'users.manage' },
  { path: '/healthcheck', label: 'Healthcheck', icon: 'health', group: 'System', page: Healthcheck, needs: 'health.view' },
  { path: '/reporting', label: 'Reporting', icon: 'reporting', group: 'System', page: Reporting, needs: 'reports.view' },
  { path: '/configuration', label: 'Configuration', icon: 'configuration', group: 'System', page: Configuration, needs: 'config.manage' },
];

interface Status {
  setupNeeded: boolean;
  orgName: string;
  loginNotice: string;
  user: Me | null;
}

export function App() {
  const { data, error, reload } = useApi<Status>('/auth/status');

  useEffect(() => {
    const check = () => void reload();
    onAuthChange.addEventListener('change', check);
    return () => onAuthChange.removeEventListener('change', check);
  }, [reload]);

  if (!data) return <div className="gate"><p className="muted">{error || 'Loading…'}</p></div>;
  if (data.setupNeeded) return <Setup onDone={reload} />;
  if (!data.user) return <SignIn orgName={data.orgName} notice={data.loginNotice} onDone={reload} />;
  if (data.user.next === 'password') return <ChoosePassword onDone={reload} />;
  if (data.user.next === 'mfa') return <SetUpMfa onDone={reload} />;
  return (
    <MeContext.Provider value={data.user}>
      <Routes>
        <Route path="/session/:requestId" element={<Session />} />
        <Route path="*" element={<Shell me={data.user} orgName={data.orgName} onChange={reload} />} />
      </Routes>
    </MeContext.Provider>
  );
}

function Shell({ me, orgName, onChange }: { me: Me; orgName: string; onChange: () => Promise<void> }) {
  const items = MENU.filter((i) => !i.needs || me.permissions.includes(i.needs));
  const { data: dashboard } = useApi('/dashboard', 15_000);
  const [mode, setMode] = useState(currentMode);
  const [open, setOpen] = useState(false);
  const location = useLocation();
  useEffect(() => setOpen(false), [location.pathname]);

  const flip = () => {
    const next = mode === 'dark' ? 'light' : 'dark';
    saveMode(next);
    setMode(next);
  };
  const badge: Record<string, number> = { '/requests': me.permissions.includes('requests.approve') ? (dashboard?.counts.pending ?? 0) : 0 };

  return (
    <div className="app">
      <nav className={`nav ${open ? 'open' : ''}`} aria-label="Modules">
        <div className="brand">
          <Logo />
          <span>{PRODUCT}</span>
          <button className="btn sm menu-button" aria-expanded={open} onClick={() => setOpen(!open)}>Menu</button>
        </div>
        <div className="menu">
          {[...new Set(items.map((i) => i.group))].map((group) => (
            <div key={group}>
              {group && <div className="nav-title">{group}</div>}
              <div className="nav-group">
                {items.filter((i) => i.group === group).map((i) => (
                  <NavLink key={i.path} to={i.path} end={i.path === '/'}>
                    <Icon name={i.icon} />
                    <span>{i.label}</span>
                    {badge[i.path] ? <span className="badge" aria-label={`${badge[i.path]} waiting`}>{badge[i.path]}</span> : null}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
          <div className="me">
            <span className="strong soft">{me.name}</span>
            <span>{me.role}{orgName && `, ${orgName}`}</span>
            <div className="row" style={{ gap: '0 14px' }}>
              <NavLink to="/profile" style={{ all: 'unset', cursor: 'pointer', textDecoration: 'underline', padding: '6px 0' }}>Profile</NavLink>
              <button className="link" style={{ color: 'inherit' }} onClick={flip}>{mode === 'dark' ? 'Light mode' : 'Dark mode'}</button>
              <button className="link" style={{ color: 'inherit' }} onClick={() => api('POST', '/auth/logout').finally(onChange)}>Sign out</button>
            </div>
          </div>
        </div>
      </nav>
      <main className="main">
        <Routes>
          {items.map((i) => <Route key={i.path} path={i.path} element={<i.page />} />)}
          <Route path="/profile" element={<Profile onChange={onChange} />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
}
