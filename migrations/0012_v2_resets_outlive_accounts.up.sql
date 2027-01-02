-- The history of account keys stays with the id of a deleted account, so that a
-- device that missed a reset can still check who signed the deletion
-- (api/v2/PROTOCOL.md §3.7).
ALTER TABLE identity_resets DROP CONSTRAINT identity_resets_user_id_fkey;
