-- Accepted changes of accounts on their way to the journal, a file outside the
-- database (api/v2/PROTOCOL.md §14.2). A change and its entry are committed
-- together, so the file can lack an entry only as long as it waits here.
CREATE TABLE journal_outbox (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id UUID  NOT NULL,
    entry   BYTEA NOT NULL
);
