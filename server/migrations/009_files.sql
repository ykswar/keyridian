-- Files that people send to a server, or take from it, during a session. Off for every policy until someone
-- turns it on. Direct access of administrators does not depend on it.
ALTER TABLE policies ADD COLUMN allow_files boolean NOT NULL DEFAULT false;

CREATE TABLE session_files (
  id bigserial PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE RESTRICT,
  at timestamptz NOT NULL DEFAULT now(),
  offset_ms bigint NOT NULL,
  direction text NOT NULL CHECK (direction IN ('upload', 'download')),
  path text NOT NULL,
  -- Written as started before the first byte moves, so that nothing gets through without a trace.
  status text NOT NULL DEFAULT 'started' CHECK (status IN ('started', 'done', 'failed')),
  bytes bigint NOT NULL DEFAULT 0,
  -- Of what was transferred, to recognise the file later.
  sha256 text,
  error text NOT NULL DEFAULT ''
);
CREATE INDEX session_files_at ON session_files (at DESC);
CREATE INDEX session_files_session ON session_files (session_id, id);
