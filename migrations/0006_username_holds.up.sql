-- Username holds (TASK-003 C, PROTOCOL.md §12.17). Deleting an account hard-
-- deletes the user row and everything reachable from it, but the username is
-- reserved for a cooling-off period so a deleted identity cannot be re-taken
-- immediately (impersonation, reply misdelivery). The registration path
-- consults this table inside the same insert that creates the user, so the
-- check cannot race.
CREATE TABLE IF NOT EXISTS username_holds (
    username TEXT PRIMARY KEY,
    until    TIMESTAMPTZ NOT NULL
);
