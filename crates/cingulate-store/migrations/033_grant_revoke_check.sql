-- Record whether a pending revoke was accepted after the device check, so the
-- event and every republish of it can say so. Rows queued before this
-- migration were never checked.
ALTER TABLE grant_revokes ADD COLUMN device_check INTEGER NOT NULL DEFAULT 0;
