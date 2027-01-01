-- Protocol v2: message queues (api/v2/PROTOCOL.md §11, §14).

CREATE TABLE envelopes (
    -- Order of arrival. The public id says nothing about other messages.
    seq        BIGSERIAL PRIMARY KEY,
    id         TEXT NOT NULL,
    user_id    UUID NOT NULL,
    device_id  INTEGER NOT NULL,
    -- Which token the sender had: the intro token, or the contact token.
    intro      BOOLEAN NOT NULL,
    quiet      BOOLEAN NOT NULL,
    sealed     BYTEA NOT NULL,
    server_ts  TIMESTAMPTZ NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (user_id, device_id)
        REFERENCES account_devices(user_id, device_id) ON DELETE CASCADE
);
CREATE INDEX envelopes_queue ON envelopes (user_id, device_id, seq);
CREATE UNIQUE INDEX envelopes_id ON envelopes (user_id, device_id, id);
CREATE INDEX envelopes_expiry ON envelopes (expires_at);

-- Messages sent with the intro token that were accepted in the last minutes, so
-- that repeating one gives the same answer and not a second copy (§11.2).
CREATE TABLE intro_accepted (
    user_id     UUID NOT NULL,
    device_id   INTEGER NOT NULL,
    sealed_hash BYTEA NOT NULL,
    envelope_id TEXT NOT NULL,
    server_ts   TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, device_id, sealed_hash),
    FOREIGN KEY (user_id, device_id)
        REFERENCES account_devices(user_id, device_id) ON DELETE CASCADE
);
CREATE INDEX intro_accepted_expiry ON intro_accepted (expires_at);

-- The gap marker: how many messages were refused because the queue was full,
-- until the device confirms that it knows (§11.2). gap_seq only grows, so a
-- confirmation cannot hide a refusal that came after it.
ALTER TABLE account_devices
    ADD COLUMN gap_seq     BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN gap_contact INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN gap_intro   INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN gap_since   TIMESTAMPTZ,
    ADD COLUMN gap_until   TIMESTAMPTZ;
