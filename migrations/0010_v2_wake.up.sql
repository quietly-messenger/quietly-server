-- Protocol v2: waking locked phones (api/v2/PROTOCOL.md §14.3, §14.4).

ALTER TABLE account_devices
    -- SHA-256 of the wake token.
    ADD COLUMN wake_hash BYTEA CONSTRAINT account_devices_wake_hash_key UNIQUE,

    -- The queue of contacts: after a first wake there are only reminders until
    -- the device has acknowledged everything. wake_count is how many were sent
    -- for what waits now, wake_next when the next one is due.
    ADD COLUMN wake_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN wake_next  TIMESTAMPTZ,
    -- The queue of strangers: at most one wake per hour.
    ADD COLUMN intro_wake_next TIMESTAMPTZ,
    ADD COLUMN intro_wake_last TIMESTAMPTZ,
    -- A wake was sent and the phone has not confirmed it. It gets it again when
    -- its wake socket comes back.
    ADD COLUMN wake_pending BOOLEAN NOT NULL DEFAULT false,

    -- The Web Push subscription. It is used once push_active is set; until then
    -- push_challenge is the hash of the value that the app has to return.
    ADD COLUMN push_endpoint  TEXT,
    ADD COLUMN push_p256dh    BYTEA,
    ADD COLUMN push_auth      BYTEA,
    ADD COLUMN push_challenge BYTEA,
    ADD COLUMN push_active    BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN push_failures  INTEGER NOT NULL DEFAULT 0;

CREATE INDEX account_devices_wake_due ON account_devices (LEAST(wake_next, intro_wake_next))
    WHERE wake_next IS NOT NULL OR intro_wake_next IS NOT NULL;
