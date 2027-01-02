-- Accepted changes of accounts on their way to the journal, a file outside the
-- database (api/v2/PROTOCOL.md §14.2). A change and its entry are committed
-- together, so the file can lack an entry only as long as it waits here.
CREATE TABLE journal_outbox (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id UUID  NOT NULL,
    entry   BYTEA NOT NULL
);

-- A new device may have the id of an old one after a reset (§3.6). A late answer
-- to a wake of the old one must not count for the new one.
ALTER TABLE account_devices ALTER COLUMN wake_seq SET DEFAULT floor(random() * 4503599627370496)::bigint;
