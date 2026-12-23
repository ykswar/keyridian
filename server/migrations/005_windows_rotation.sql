-- Windows passwords change over SSH, next to the RDP port that sessions use. NULL means that rotation is off.
ALTER TABLE assets ADD COLUMN rotation_port int CHECK (rotation_port BETWEEN 1 AND 65535);
-- The SSH host key on that port. As with host_key, someone has to confirm it before anything is sent.
ALTER TABLE assets ADD COLUMN rotation_key text;
ALTER TABLE assets ADD COLUMN seen_rotation_key text;
ALTER TABLE assets ADD COLUMN rotation_link_error text NOT NULL DEFAULT '';
