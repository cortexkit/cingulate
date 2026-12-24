-- The Fonsos that each entry of the history is for. A permission card can be for
-- many of them, and the app finds the entry by each one.
CREATE TABLE answer_history_agents (
    agent_id TEXT NOT NULL,
    -- Copied from the entry, which never changes, so that the key below gives an
    -- agent's entries in the order of the list.
    answered_at_ms INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    by_person INTEGER NOT NULL,
    -- Where the Fonso stands on the card, from 0. NULL for the one that asked, which
    -- the entry names as its subject.
    place INTEGER,
    PRIMARY KEY (agent_id, answered_at_ms, seq)
) WITHOUT ROWID;
CREATE INDEX answer_history_agents_entry ON answer_history_agents(seq, place);

INSERT INTO answer_history_agents(agent_id, answered_at_ms, seq, by_person)
    SELECT agent_id, answered_at_ms, seq, by_person FROM answer_history WHERE agent_id IS NOT NULL;

-- The cards that the store still holds. The function returns NULL for a record that
-- it can't read. Without MATERIALIZED, SQLite may call it more than once for a row.
WITH cards AS MATERIALIZED (
    SELECT elicitation_id, cingulate_migration43_about(elicitation_id, record_json) AS about
        FROM elicitation_records WHERE state = 'answered' AND record_json IS NOT NULL
)
INSERT OR IGNORE INTO answer_history_agents(agent_id, answered_at_ms, seq, by_person, place)
    SELECT named.value, entry.answered_at_ms, entry.seq, entry.by_person, named.key
    FROM cards JOIN answer_history AS entry USING (elicitation_id), json_each(cards.about) AS named
    WHERE cards.about IS NOT NULL;

-- Its work is done by the key of the table above.
DROP INDEX answer_history_agent;
