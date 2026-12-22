CREATE TABLE roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  builtin boolean NOT NULL DEFAULT false,
  permissions text[] NOT NULL DEFAULT '{}'
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text NOT NULL UNIQUE CHECK (username = lower(username)),
  display_name text NOT NULL,
  email text NOT NULL DEFAULT '',
  password_hash text NOT NULL,
  role_id uuid NOT NULL REFERENCES roles(id),
  active boolean NOT NULL DEFAULT true,
  must_change_password boolean NOT NULL DEFAULT false,
  mfa_secret bytea,
  mfa_enabled boolean NOT NULL DEFAULT false,
  mfa_last_step bigint NOT NULL DEFAULT 0,
  failed_logins int NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_login_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE auth_sessions (
  token_hash bytea PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  ip text NOT NULL DEFAULT ''
);

CREATE TABLE policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  approvals_required int NOT NULL DEFAULT 1 CHECK (approvals_required BETWEEN 0 AND 3),
  max_minutes int NOT NULL DEFAULT 120 CHECK (max_minutes BETWEEN 5 AND 1440),
  ticket_required boolean NOT NULL DEFAULT false,
  allow_reveal boolean NOT NULL DEFAULT false,
  rotation_days int CHECK (rotation_days BETWEEN 1 AND 365),
  rotate_after_use boolean NOT NULL DEFAULT false,
  password_length int NOT NULL DEFAULT 24 CHECK (password_length BETWEEN 12 AND 128),
  requester_roles uuid[] NOT NULL DEFAULT '{}'
);

CREATE TABLE assets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  type text NOT NULL CHECK (type IN ('linux', 'windows', 'database', 'network')),
  address text NOT NULL,
  port int NOT NULL CHECK (port BETWEEN 1 AND 65535),
  protocol text NOT NULL CHECK (protocol IN ('ssh', 'postgres', 'rdp')),
  tls_mode text NOT NULL DEFAULT 'verify' CHECK (tls_mode IN ('off', 'require', 'verify')),
  notes text NOT NULL DEFAULT '',
  -- An SSH session or rotation only runs against host_key. seen_host_key is what
  -- the last check found, and an administrator has to confirm it.
  host_key text,
  seen_host_key text,
  reach_state text NOT NULL DEFAULT 'checking' CHECK (reach_state IN ('checking', 'reachable', 'unreachable')),
  reach_error text NOT NULL DEFAULT '',
  reach_ms int,
  reach_checked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE RESTRICT,
  username text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('password', 'ssh_key')),
  policy_id uuid NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
  is_manager boolean NOT NULL DEFAULT false,
  secret bytea NOT NULL,
  -- Written before a rotation touches the target, so a crash in the middle never
  -- loses the password that may already be live there.
  pending_secret bytea,
  rotation_state text NOT NULL DEFAULT 'never' CHECK (rotation_state IN ('never', 'ok', 'failed', 'uncertain')),
  rotation_error text NOT NULL DEFAULT '',
  last_rotated_at timestamptz,
  next_rotation_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (asset_id, username)
);
CREATE UNIQUE INDEX one_manager_per_asset ON credentials (asset_id) WHERE is_manager;

CREATE TABLE credential_history (
  id bigserial PRIMARY KEY,
  credential_id uuid NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
  secret bytea NOT NULL,
  replaced_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  credential_id uuid NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
  requester_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  mode text NOT NULL CHECK (mode IN ('session', 'reveal')),
  reason text NOT NULL,
  ticket text NOT NULL DEFAULT '',
  minutes int NOT NULL,
  approvals_required int NOT NULL,
  status text NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'cancelled', 'revoked', 'finished', 'expired')),
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  expires_at timestamptz,
  used_at timestamptz
);
CREATE INDEX requests_status ON requests (status, created_at DESC);

CREATE TABLE approvals (
  request_id uuid NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  decision text NOT NULL CHECK (decision IN ('approve', 'deny')),
  note text NOT NULL DEFAULT '',
  at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (request_id, user_id)
);

CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id uuid NOT NULL REFERENCES requests(id) ON DELETE RESTRICT,
  credential_id uuid NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  client_ip text NOT NULL DEFAULT '',
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  end_reason text NOT NULL DEFAULT '',
  duration_ms bigint,
  recording_key bytea,
  recording_bytes bigint,
  recording_sha256 text,
  recording_state text NOT NULL DEFAULT 'recording' CHECK (recording_state IN ('recording', 'complete', 'partial', 'purged'))
);
CREATE INDEX sessions_started ON sessions (started_at DESC);

CREATE TABLE audit_log (
  seq bigint PRIMARY KEY,
  at timestamptz NOT NULL,
  actor_id uuid,
  actor_name text NOT NULL,
  action text NOT NULL,
  target text NOT NULL DEFAULT '',
  detail jsonb NOT NULL DEFAULT '{}',
  ip text NOT NULL DEFAULT '',
  prev_hash text NOT NULL,
  hash text NOT NULL
);
CREATE INDEX audit_at ON audit_log (at DESC);

CREATE FUNCTION audit_log_is_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_is_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_is_append_only();

CREATE TABLE settings (
  key text PRIMARY KEY,
  value jsonb NOT NULL
);

CREATE TABLE health_checks (
  id bigserial PRIMARY KEY,
  link text NOT NULL,
  at timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL CHECK (status IN ('ok', 'slow', 'down', 'off')),
  ms int NOT NULL DEFAULT 0,
  detail text NOT NULL DEFAULT ''
);
CREATE INDEX health_link_at ON health_checks (link, at DESC);

INSERT INTO roles (name, description, builtin, permissions) VALUES
  ('Administrator', 'Runs the whole system.', true, ARRAY['requests.create','requests.approve','records.view','records.control','assets.view','assets.manage','credentials.manage','policies.manage','users.manage','health.view','reports.view','config.manage']),
  ('Approver', 'Approves access and watches sessions.', true, ARRAY['requests.create','requests.approve','records.view','records.control','assets.view']),
  ('Auditor', 'Reads records, reports and the audit log. Cannot open sessions.', true, ARRAY['records.view','assets.view','health.view','reports.view']),
  ('User', 'Asks for access and opens approved sessions.', true, ARRAY['requests.create']);

INSERT INTO policies (name, description, approvals_required, max_minutes, ticket_required, allow_reveal, rotation_days, rotate_after_use, requester_roles)
SELECT p.name, p.description, p.approvals, p.minutes, p.ticket, p.reveal, p.days, p.after_use,
       (SELECT array_agg(id) FROM roles WHERE name IN ('Administrator', 'Approver', 'User'))
FROM (VALUES
  ('Standard', 'Everyday admin accounts. One approval.', 1, 240, false, true, 30, false),
  ('Critical', 'Production root and domain accounts. Two approvals, a ticket, and a new password after every use.', 2, 60, true, false, 7, true)
) AS p(name, description, approvals, minutes, ticket, reveal, days, after_use);
