-- Protocol v2: registration invites (api/v2/PROTOCOL.md §13.1). There is no
-- note of who used an invite or when, and a row goes away with its last use.

CREATE TABLE invites (
    -- What the operator lists and revokes by. Random, so that it tells nothing.
    id         TEXT PRIMARY KEY,
    code_hash  BYTEA NOT NULL UNIQUE,
    uses_left  INTEGER NOT NULL CHECK (uses_left > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    label      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX invites_expiry ON invites (expires_at);
