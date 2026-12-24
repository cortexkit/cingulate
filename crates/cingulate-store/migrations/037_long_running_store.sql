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
