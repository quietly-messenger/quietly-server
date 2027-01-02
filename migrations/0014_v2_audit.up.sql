-- When the last part of an upload came in. An unfinished upload that nobody
-- continues takes one of its recipient's places only for a short time.
ALTER TABLE attachments ADD COLUMN touched_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- Counts the wakes of a device, so that an answer confirms the wake that it
-- belongs to and not one that was sent later.
ALTER TABLE account_devices ADD COLUMN wake_seq BIGINT NOT NULL DEFAULT 0;
