-- Administrators open any account without a request. Such access is still a row in requests, so that
-- sessions, recordings, rotation after use and reports work the same for it.
ALTER TABLE requests ADD COLUMN direct boolean NOT NULL DEFAULT false;
UPDATE roles SET permissions = array_append(permissions, 'access.direct'), description = 'Runs the whole system, and opens any account without a request.' WHERE builtin AND name = 'Administrator';
UPDATE roles SET description = 'Asks for access and opens approved sessions. Sees only Dashboard and Requests.' WHERE builtin AND name = 'User';
