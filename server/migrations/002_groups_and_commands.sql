-- Shown to people as "Enclave": a group of servers.
CREATE TABLE enclaves (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  description text NOT NULL DEFAULT ''
);

-- Shown to people as "Archetype": the platform of an asset, and how Keyridian talks to it.
CREATE TABLE archetypes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  type text NOT NULL CHECK (type IN ('linux', 'windows', 'database', 'network')),
  protocol text NOT NULL CHECK (protocol IN ('ssh', 'postgres', 'rdp')),
  port int NOT NULL CHECK (port BETWEEN 1 AND 65535)
);

INSERT INTO archetypes (name, description, type, protocol, port) VALUES
  ('Linux', 'Linux and Unix servers over SSH', 'linux', 'ssh', 22),
  ('Windows', 'Windows servers over RDP', 'windows', 'rdp', 3389),
  ('Windows over SSH', 'Windows servers with OpenSSH Server turned on', 'windows', 'ssh', 22),
  ('PostgreSQL', 'PostgreSQL databases', 'database', 'postgres', 5432),
  ('Palo Alto', 'Palo Alto Networks firewalls (PAN-OS)', 'network', 'ssh', 22),
  ('Network device', 'Other switches, routers and firewalls over SSH', 'network', 'ssh', 22);

-- Combinations that existing assets use and the list above does not have.
INSERT INTO archetypes (name, description, type, protocol, port)
SELECT DISTINCT initcap(a.type) || ' (' || a.protocol || ')', '', a.type, a.protocol, CASE a.protocol WHEN 'ssh' THEN 22 WHEN 'rdp' THEN 3389 ELSE 5432 END
FROM assets a WHERE NOT EXISTS (SELECT 1 FROM archetypes t WHERE t.type = a.type AND t.protocol = a.protocol);

ALTER TABLE assets ADD COLUMN enclave_id uuid REFERENCES enclaves(id) ON DELETE RESTRICT;
ALTER TABLE assets ADD COLUMN archetype_id uuid REFERENCES archetypes(id) ON DELETE RESTRICT;
UPDATE assets a SET archetype_id = (
  SELECT t.id FROM archetypes t WHERE t.type = a.type AND t.protocol = a.protocol ORDER BY (t.name = 'Network device') DESC, t.name LIMIT 1
);
ALTER TABLE assets ALTER COLUMN archetype_id SET NOT NULL;

-- What people may not run. An empty enclave or archetype list means "all".
CREATE TABLE command_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  kind text NOT NULL CHECK (kind IN ('command', 'contains')),
  patterns text[] NOT NULL CHECK (cardinality(patterns) > 0),
  action text NOT NULL CHECK (action IN ('block', 'suspend', 'terminate')),
  note text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  enclave_ids uuid[] NOT NULL DEFAULT '{}',
  archetype_ids uuid[] NOT NULL DEFAULT '{}'
);

CREATE TABLE session_commands (
  id bigserial PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE RESTRICT,
  at timestamptz NOT NULL,
  offset_ms bigint NOT NULL,
  command text NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('run', 'block', 'suspend', 'terminate')),
  rule text NOT NULL DEFAULT ''
);
CREATE INDEX session_commands_session ON session_commands (session_id, id);
CREATE INDEX session_commands_at ON session_commands (at DESC);
