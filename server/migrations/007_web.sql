-- Web applications: they open in a browser that runs next to Keyridian.
ALTER TABLE assets DROP CONSTRAINT assets_type_check;
ALTER TABLE assets ADD CONSTRAINT assets_type_check CHECK (type IN ('linux', 'windows', 'database', 'network', 'web'));
ALTER TABLE assets DROP CONSTRAINT assets_protocol_check;
ALTER TABLE assets ADD CONSTRAINT assets_protocol_check CHECK (protocol IN ('ssh', 'postgres', 'rdp', 'web'));
-- Address and port of the asset are taken from web_url, the page where people sign in.
ALTER TABLE assets ADD COLUMN web_url text;
-- Other hosts that its pages may load from, one per entry.
ALTER TABLE assets ADD COLUMN web_hosts text[] NOT NULL DEFAULT '{}';
-- CSS selectors for a sign-in form that Keyridian does not recognise by itself. Empty means: find it.
ALTER TABLE assets ADD COLUMN web_user_field text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN web_password_field text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN web_submit_button text NOT NULL DEFAULT '';
-- Whether a public authority vouched for the certificate at the last check. Then nobody has to confirm it by hand.
ALTER TABLE assets ADD COLUMN web_trusted boolean NOT NULL DEFAULT false;
-- Hosts that pages asked for in sessions and did not get, as a hint for web_hosts.
ALTER TABLE assets ADD COLUMN web_refused text[] NOT NULL DEFAULT '{}';
ALTER TABLE assets ADD CONSTRAINT assets_web CHECK ((protocol = 'web') = (web_url IS NOT NULL) AND (protocol = 'web') = (type = 'web'));

ALTER TABLE archetypes DROP CONSTRAINT archetypes_type_check;
ALTER TABLE archetypes ADD CONSTRAINT archetypes_type_check CHECK (type IN ('linux', 'windows', 'database', 'network', 'web'));
ALTER TABLE archetypes DROP CONSTRAINT archetypes_protocol_check;
ALTER TABLE archetypes ADD CONSTRAINT archetypes_protocol_check CHECK (protocol IN ('ssh', 'postgres', 'rdp', 'web'));
INSERT INTO archetypes (name, description, type, protocol, port) VALUES
  ('Web application', 'Applications that open in a browser', 'web', 'web', 443),
  ('SSH device', 'Anything else that opens over SSH, such as appliances and storage', 'network', 'ssh', 22)
ON CONFLICT (name) DO NOTHING;

-- 'page' looks at the address of a page in a web application, and at what a page sends to it.
ALTER TABLE command_rules DROP CONSTRAINT command_rules_kind_check;
ALTER TABLE command_rules ADD CONSTRAINT command_rules_kind_check CHECK (kind IN ('command', 'contains', 'window', 'page'));
ALTER TABLE command_rules DROP CONSTRAINT command_rules_platform_check;
ALTER TABLE command_rules ADD CONSTRAINT command_rules_platform_check CHECK (platform IN ('any', 'linux', 'windows', 'web'));
ALTER TABLE command_rules ADD CONSTRAINT command_rules_web CHECK ((kind = 'page') = (platform = 'web'));
