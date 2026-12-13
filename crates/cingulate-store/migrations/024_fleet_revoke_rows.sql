ALTER TABLE grant_revokes ADD COLUMN fleet TEXT;

DROP INDEX grant_revokes_pending_grant;
CREATE UNIQUE INDEX grant_revokes_pending_grant ON grant_revokes (module, grant_id, coalesce(fleet, ''))
    WHERE confirmed_at_ms IS NULL;

CREATE TABLE fleet_revoke_rows (
    module TEXT NOT NULL,
    row_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    row_json TEXT NOT NULL,
    revoke_id TEXT,
    record_id TEXT,
    record_digest TEXT,
    PRIMARY KEY (module, row_id, grant_id, row_key)
);
