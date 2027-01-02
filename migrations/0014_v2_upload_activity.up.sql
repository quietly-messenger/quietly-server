-- When the last part of an upload came in. An unfinished upload that nobody
-- continues takes one of its recipient's places only for a short time.
ALTER TABLE attachments ADD COLUMN touched_at TIMESTAMPTZ NOT NULL DEFAULT now();
