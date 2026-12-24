-- When the card or permission request of a notice was closed; NULL while it is
-- open. Notices are removed a fixed time after that. Where the time isn't known,
-- because the card is already gone or its record has none, it counts from this
-- migration.
ALTER TABLE access_notices ADD COLUMN closed_at_ms INTEGER;
UPDATE access_notices SET
    closed_at_ms = CASE
        WHEN EXISTS (SELECT 1 FROM elicitation_records AS card
                     WHERE card.elicitation_id = access_notices.elicitation_id AND card.state = 'pending')
          OR EXISTS (SELECT 1 FROM access_asks AS ask
                     WHERE ask.elicitation_id = access_notices.elicitation_id
                     AND ask.state >= 'pending:' AND ask.state < 'pending;')
            THEN NULL
        ELSE COALESCE(
            (SELECT settled_at_ms FROM elicitation_records AS card
             WHERE card.elicitation_id = access_notices.elicitation_id),
            (SELECT json_extract(record_json, '$.settled_at_ms') FROM access_asks AS ask
             WHERE ask.elicitation_id = access_notices.elicitation_id AND json_valid(record_json)),
            CAST(unixepoch() AS INTEGER) * 1000)
    END,
    -- A finished notice is never sent again, so its text isn't needed any more.
    body_json = CASE status WHEN 'pending' THEN body_json ELSE '' END;

-- When the person asked for this removal. Rows that exist already count from
-- this migration.
ALTER TABLE fleet_revoke_rows ADD COLUMN requested_at_ms INTEGER NOT NULL DEFAULT 0;
UPDATE fleet_revoke_rows SET requested_at_ms = CAST(unixepoch() AS INTEGER) * 1000;

-- Several statements run every second or for every list. Without these indexes
-- each of them reads a table that grows for as long as Approvals is installed.
-- The conditions have to be written exactly like this in the statements, or
-- SQLite doesn't use the index.
CREATE INDEX access_notices_waiting ON access_notices(status) WHERE status = 'pending';
CREATE INDEX access_notices_closed ON access_notices(closed_at_ms) WHERE closed_at_ms IS NOT NULL;
-- Every open state starts with 'pending:', and ';' is the character after ':'.
CREATE INDEX access_asks_open ON access_asks(elicitation_id) WHERE state >= 'pending:' AND state < 'pending;';
CREATE INDEX elicitation_content ON elicitation_records(settled_at_ms)
    WHERE settled_at_ms IS NOT NULL AND record_json IS NOT NULL;
CREATE INDEX elicitation_answered_content ON elicitation_records(elicitation_id)
    WHERE state = 'answered' AND record_json IS NOT NULL;
CREATE INDEX elicitation_acknowledged_empty ON elicitation_records(elicitation_id)
    WHERE acknowledged = 1 AND record_json IS NULL;
CREATE INDEX elicitation_answers_sealed ON elicitation_answers(elicitation_id) WHERE sealed_inputs_json IS NOT NULL;

-- A signed record that was not sent before its delivery deadline is refused by
-- every receiver, so it leaves the queue in a state of its own. SQLite can't
-- change a CHECK in place, so rebuild the table with every row as it is.
-- `deliver_until_ms` is copied from the record inside the container.
CREATE TABLE grant_card_outbox_next (
    grant_id TEXT PRIMARY KEY NOT NULL,
    elicitation_id TEXT NOT NULL,
    container BLOB NOT NULL,
    state TEXT NOT NULL DEFAULT 'unpublished' CHECK (state IN ('unpublished', 'published', 'conflict', 'expired')),
    published_at_ms INTEGER,
    retry_at_ms INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    deliver_until_ms INTEGER
);
INSERT INTO grant_card_outbox_next
    (grant_id, elicitation_id, container, state, published_at_ms, retry_at_ms, failed_attempts, deliver_until_ms)
    SELECT grant_id, elicitation_id, container, state, published_at_ms, retry_at_ms, failed_attempts,
        CASE WHEN json_valid(CAST(container AS TEXT))
            THEN json_extract(CAST(container AS TEXT), '$.record.deliver_until_ms') END
    FROM grant_card_outbox;
DROP TABLE grant_card_outbox;
ALTER TABLE grant_card_outbox_next RENAME TO grant_card_outbox;
CREATE INDEX grant_card_outbox_pending ON grant_card_outbox(retry_at_ms, grant_id) WHERE state = 'unpublished';
CREATE INDEX grant_card_outbox_deadline ON grant_card_outbox(deliver_until_ms) WHERE state = 'unpublished';
CREATE INDEX grant_card_outbox_card ON grant_card_outbox(elicitation_id);
