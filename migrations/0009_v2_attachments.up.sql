-- Protocol v2: encrypted attachments (api/v2/PROTOCOL.md §10.2). The bytes are
-- files on disk; these rows say which exist.

CREATE TABLE attachments (
    -- SHA-256 of the object id. The id itself is the right to download, so it
    -- is not written down; the files are named by the same hash.
    id_hash      BYTEA PRIMARY KEY,
    -- The recipient, for quotas. No foreign key: when an account is deleted,
    -- the files have to be removed first, and the row is what remembers them.
    user_id      UUID NOT NULL,
    size         BIGINT NOT NULL,
    write_hash   BYTEA NOT NULL,
    complete     BOOLEAN NOT NULL DEFAULT false,
    stored       BIGINT NOT NULL DEFAULT 0,
    upload_until TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX attachments_user ON attachments (user_id);
CREATE INDEX attachments_expiry ON attachments (expires_at);
CREATE INDEX attachments_unfinished ON attachments (upload_until) WHERE NOT complete;

CREATE TABLE attachment_parts (
    id_hash BYTEA NOT NULL REFERENCES attachments(id_hash) ON DELETE CASCADE,
    part    INTEGER NOT NULL,
    PRIMARY KEY (id_hash, part)
);
