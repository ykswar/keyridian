-- 'window' looks at the title of a window on a Windows desktop.
ALTER TABLE command_rules DROP CONSTRAINT command_rules_kind_check;
ALTER TABLE command_rules ADD CONSTRAINT command_rules_kind_check CHECK (kind IN ('command', 'contains', 'window'));

-- When Windows Guard, the script on the server itself, last reported from a session on this asset.
ALTER TABLE assets ADD COLUMN guard_seen_at timestamptz;

-- Which servers a rule is for. 'any' is what rules did before.
ALTER TABLE command_rules ADD COLUMN platform text NOT NULL DEFAULT 'any' CHECK (platform IN ('any', 'linux', 'windows'));
