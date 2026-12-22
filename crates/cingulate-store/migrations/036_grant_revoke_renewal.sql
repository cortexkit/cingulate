-- Keep the newest request time beside the original event when a pending revoke
-- is reused. A confirmation that predates that request must not clear it.
ALTER TABLE grant_revokes ADD COLUMN renewed_at_ms INTEGER;
