import { useState } from 'react';
import { PageHead, useMe } from '../ui.tsx';
import { MfaFields, PasswordFields } from './SignIn.tsx';

export function Profile({ onChange }: { onChange: () => Promise<void> }) {
  const me = useMe();
  const [saved, setSaved] = useState(false);
  return (
    <>
      <PageHead title="Profile" />
      <div className="split">
        <section className="card col" style={{ flex: '1 1 320px', maxWidth: 480 }}>
          <h2>Password</h2>
          {saved && <div className="notice" role="status">Your password was changed. Other devices were signed out.</div>}
          <PasswordFields submit="Change password" onDone={() => setSaved(true)} />
        </section>
        <section className="card col" style={{ flex: '1 1 320px', maxWidth: 480 }}>
          <h2>Two-step sign-in</h2>
          {me.mfaEnabled ? <p className="soft">On. An administrator can reset it if you lose your phone.</p> : <MfaFields onDone={onChange} />}
        </section>
      </div>
    </>
  );
}
