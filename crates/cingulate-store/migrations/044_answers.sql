-- The hub may already have the same permission signed by another device.
-- Keep the digest of the original answer even when its container changes.
-- Older rows may already have changed, so their original digest isn't known.
ALTER TABLE grant_card_outbox ADD COLUMN answered_sha256 TEXT;

-- A saved cursor can come from after a backup. A restored store remembers
-- how far each reader got in that copy, independently of other settlements:
-- `served` is the last cursor sent to it with records, `received` the highest one
-- with which it came back. The reply between the two can be lost.
CREATE TABLE answer_feed_positions (
    feed TEXT NOT NULL,
    owner TEXT NOT NULL,
    served INTEGER NOT NULL,
    received INTEGER NOT NULL,
    PRIMARY KEY (feed, owner)
) WITHOUT ROWID;

-- Older releases didn't track readers, so honor all pre-upgrade positions.
INSERT INTO answer_feed_positions (feed, owner, served, received)
    SELECT 'baseline', '', seq, seq
    FROM (SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='elicitation_answers'), 0) AS seq);

-- A requester chooses this key and can put anything into it. It goes with the
-- content of the card now; these cards lost theirs before.
UPDATE elicitation_records SET dedup_key=NULL WHERE record_json IS NULL AND dedup_key IS NOT NULL;

CREATE INDEX elicitation_records_owner ON elicitation_records(owner);
CREATE TRIGGER forget_answer_reader AFTER DELETE ON elicitation_records
WHEN NOT EXISTS (SELECT 1 FROM elicitation_records WHERE owner=OLD.owner)
BEGIN
    DELETE FROM answer_feed_positions WHERE feed='answers' AND owner=OLD.owner;
END;
