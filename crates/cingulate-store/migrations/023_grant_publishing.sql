CREATE TABLE grant_card_outbox_next (
    grant_id TEXT PRIMARY KEY NOT NULL,
    elicitation_id TEXT NOT NULL UNIQUE,
    container BLOB NOT NULL,
    state TEXT NOT NULL DEFAULT 'unpublished' CHECK (state IN ('unpublished', 'published', 'conflict')),
    published_at_ms INTEGER,
    retry_at_ms INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0
);
INSERT INTO grant_card_outbox_next (grant_id, elicitation_id, container, state)
    SELECT grant_id, elicitation_id, container, state FROM grant_card_outbox;
DROP TABLE grant_card_outbox;
ALTER TABLE grant_card_outbox_next RENAME TO grant_card_outbox;
CREATE INDEX grant_card_outbox_pending ON grant_card_outbox(retry_at_ms, grant_id)
    WHERE state = 'unpublished';
