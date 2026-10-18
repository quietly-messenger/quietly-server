-- Delivery receipts (TASK-003 B, PROTOCOL.md §12.16). A sender may attach a
-- receipt_token to a submitted envelope; when the message is acked the server
-- queues a receipt addressed solely by the token's SHA-256 hash. The table
-- carries no user or device identity: knowing a token is the capability to
-- read its receipts.
ALTER TABLE messages ADD COLUMN receipt_token_hash BYTEA;

CREATE TABLE IF NOT EXISTS delivery_receipts (
    id                 BIGSERIAL PRIMARY KEY,
    receipt_token_hash BYTEA NOT NULL,
    message_id         TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    fetched_at         TIMESTAMPTZ,
    UNIQUE (receipt_token_hash, message_id)
);
-- The fetch path looks up by token hash and re-serves already-fetched rows
-- inside the redelivery window, so the lookup index spans all rows rather
-- than only the never-fetched ones. created_at serves the retention sweeper.
CREATE INDEX IF NOT EXISTS delivery_receipts_hash_idx ON delivery_receipts (receipt_token_hash);
CREATE INDEX IF NOT EXISTS delivery_receipts_created_idx ON delivery_receipts (created_at);
