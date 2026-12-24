-- One short entry for every answer. It stays after the card's content is deleted,
-- and nothing removes it (src/history.rs says what is in it).
CREATE TABLE answer_history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    elicitation_id TEXT NOT NULL UNIQUE,
    answered_at_ms INTEGER NOT NULL,
    -- The Fonso the request was for. A worker's request counts for its Fonso.
    agent_id TEXT,
    -- 1 if a person answered, 0 if a Fonso answered for its worker.
    by_person INTEGER NOT NULL,
    entry_json TEXT NOT NULL
);
-- The histories of several computers are merged by time, and a clock that was set
-- back makes a later row an earlier answer. So a page is read in order of time,
-- and seq only decides between two answers of the same millisecond.
CREATE INDEX answer_history_time ON answer_history(answered_at_ms, seq);
CREATE INDEX answer_history_agent ON answer_history(agent_id, answered_at_ms, seq);
CREATE INDEX answer_history_person ON answer_history(by_person, answered_at_ms, seq);

-- The answers that the store still holds, oldest first. The function composes
-- the entry as for a new answer and returns NULL for a record it can't read.
-- Without MATERIALIZED, SQLite may call it again for every column.
WITH answered AS MATERIALIZED (
    SELECT elicitation_id, cingulate_migration38_answer('card', elicitation_id, record_json) AS answer
        FROM elicitation_records WHERE state = 'answered' AND record_json IS NOT NULL
    UNION ALL
    SELECT elicitation_id, cingulate_migration38_answer('request', elicitation_id, record_json)
        FROM access_asks WHERE state = 'settled'
)
INSERT INTO answer_history(elicitation_id, answered_at_ms, agent_id, by_person, entry_json)
    SELECT elicitation_id, json_extract(answer, '$.answered_at_ms') AS at,
        json_extract(answer, '$.agent_id'), json_extract(answer, '$.by_person'),
        json_extract(answer, '$.entry_json')
    FROM answered WHERE answer IS NOT NULL ORDER BY at, elicitation_id;
