-- Prekey ids are unsigned 32-bit (PROTOCOL.md §7.1), but the columns were
-- signed INTEGER, so any id >= 2^31 a spec-conformant client chose failed with
-- an internal error (audit L6). Widen them to BIGINT and pin the u32 range.
ALTER TABLE devices
    ALTER COLUMN signed_prekey_id TYPE BIGINT,
    ADD CONSTRAINT devices_spk_id_u32 CHECK (signed_prekey_id BETWEEN 0 AND 4294967295);

ALTER TABLE one_time_prekeys
    ALTER COLUMN prekey_id TYPE BIGINT,
    ADD CONSTRAINT one_time_prekeys_id_u32 CHECK (prekey_id BETWEEN 1 AND 4294967295);

ALTER TABLE prekey_issuances
    ALTER COLUMN prekey_id TYPE BIGINT;
