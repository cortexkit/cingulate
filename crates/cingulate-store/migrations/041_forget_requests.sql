-- Settled permission requests stay for good, until the person deletes the history
-- of answers. Those whose requester may still read the answer then get a time here
-- and are deleted when it comes.
ALTER TABLE access_asks ADD COLUMN forget_at_ms INTEGER;
CREATE INDEX access_asks_to_forget ON access_asks(forget_at_ms) WHERE forget_at_ms IS NOT NULL;
