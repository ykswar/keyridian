-- Every rotation that was tried, so that a report can say for any period what happened and why.
CREATE TABLE rotations (
  id bigserial PRIMARY KEY,
  credential_id uuid NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
  at timestamptz NOT NULL DEFAULT now(),
  ok boolean NOT NULL,
  error text NOT NULL DEFAULT '',
  actor text NOT NULL DEFAULT ''
);
CREATE INDEX rotations_credential ON rotations (credential_id, at DESC);

-- Earlier rotations are only in the audit log, under the names the account and the asset had then.
INSERT INTO rotations (credential_id, at, ok, error, actor)
SELECT c.id, l.at, l.action = 'credential.rotated', coalesce(l.detail->>'error', ''), l.actor_name
FROM audit_log l JOIN assets a ON true JOIN credentials c ON c.asset_id = a.id AND l.target = c.username || ' on ' || a.name
WHERE l.action IN ('credential.rotated', 'credential.rotation_failed') AND l.at >= c.created_at
ORDER BY l.seq;
