CREATE TABLE grant_revokes (
    revoke_id TEXT PRIMARY KEY NOT NULL,
    module TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    granted_at_ms INTEGER,
    requested_at_ms INTEGER NOT NULL,
    last_published_at_ms INTEGER,
    confirmed_at_ms INTEGER,
    confirmed_outcome TEXT,
    applied_at_ms INTEGER
);

CREATE UNIQUE INDEX grant_revokes_pending_grant ON grant_revokes (module, grant_id)
    WHERE confirmed_at_ms IS NULL;
CREATE INDEX grant_revokes_due ON grant_revokes (last_published_at_ms)
    WHERE confirmed_at_ms IS NULL;
CREATE INDEX grant_revokes_retention ON grant_revokes (confirmed_at_ms)
    WHERE confirmed_at_ms IS NOT NULL;
