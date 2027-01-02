-- Protocol v2: accounts, devices, prekeys, registration (api/v2/PROTOCOL.md
-- §3, §4, §11, §13). Nothing here refers to the v1 tables: there are no v1
-- accounts to migrate, and the v1 tables go away in a later migration.

CREATE TABLE accounts (
    -- Derived from the first account key (§3.1); never assigned by the server.
    user_id           UUID PRIMARY KEY,
    username          TEXT NOT NULL CONSTRAINT accounts_username_key UNIQUE,
    aik               BYTEA NOT NULL,
    -- The current signed device list, as the client sent it, and the values
    -- read from it that later changes are checked against.
    list              BYTEA NOT NULL,
    list_sig          BYTEA NOT NULL,
    list_version      BIGINT NOT NULL,
    next_device_id    INTEGER NOT NULL,
    primary_device_id INTEGER NOT NULL,
    intro_token       BYTEA NOT NULL,
    intro_token_ver   BIGINT NOT NULL,
    contact_hash      BYTEA NOT NULL,
    contact_token_ver BIGINT NOT NULL
);

-- Contact tokens that were replaced and still work for a while (§11.1).
CREATE TABLE old_contact_tokens (
    user_id     UUID NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    ver         BIGINT NOT NULL,
    hash        BYTEA NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, ver)
);

CREATE TABLE account_devices (
    user_id       UUID NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    device_id     INTEGER NOT NULL CHECK (device_id BETWEEN 1 AND 65535),
    record        BYTEA NOT NULL,
    start_counter BIGINT NOT NULL DEFAULT 0,
    -- The manifest is missing between linking a device and its first upload.
    manifest_id   BIGINT,
    manifest      BYTEA,
    manifest_sig  BYTEA,
    PRIMARY KEY (user_id, device_id)
);

-- One-time prekeys of the current manifest. issued_on is the UTC day in which
-- everyone who fetches the bundle gets this key (§4.3).
CREATE TABLE manifest_prekeys (
    user_id   UUID NOT NULL,
    device_id INTEGER NOT NULL,
    prekey_id BIGINT NOT NULL,
    key       BYTEA NOT NULL,
    issued_on DATE,
    PRIMARY KEY (user_id, device_id, prekey_id),
    FOREIGN KEY (user_id, device_id)
        REFERENCES account_devices(user_id, device_id) ON DELETE CASCADE
);

-- The chain of account keys (§3.6). Served with the identity, in order.
CREATE TABLE identity_resets (
    user_id   UUID NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    seq       INTEGER NOT NULL,
    statement BYTEA NOT NULL,
    sig       BYTEA NOT NULL,
    PRIMARY KEY (user_id, seq)
);

-- Ids of deleted accounts stay reserved for good (§3.1). The signed statement
-- lets the account's other devices verify the deletion (§3.7).
CREATE TABLE deleted_accounts (
    user_id      UUID PRIMARY KEY,
    statement_ts BIGINT NOT NULL,
    statement    BYTEA NOT NULL
);

CREATE TABLE username_reservations (
    username TEXT PRIMARY KEY,
    until    TIMESTAMPTZ NOT NULL
);

-- Small values the server keeps across restarts: the registration mode and the
-- secret behind proof-of-work challenges.
CREATE TABLE server_settings (
    name  TEXT PRIMARY KEY,
    value BYTEA NOT NULL
);

-- Spent proof-of-work challenges, until they would expire anyway (§13.4).
CREATE TABLE spent_challenges (
    challenge_hash BYTEA PRIMARY KEY,
    expires_at     TIMESTAMPTZ NOT NULL
);
CREATE INDEX spent_challenges_expiry ON spent_challenges (expires_at);
