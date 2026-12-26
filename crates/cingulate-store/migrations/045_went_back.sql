-- A mark that Approvals counts up while it runs and also writes to a file outside
-- the data folder. Restoring the data folder from an older backup brings an older
-- number back into this row while the file outside keeps its newer number.
-- Before the first mark is made, number and marked_at_ms are NULL. A notice that
-- is open sits in to_ms and noticed_at_ms and clears both when seen. file_written
-- becomes 1 once a file write has succeeded, so a missing file only counts when
-- a file existed before.
-- Programs that don't know this step can go on.
CREATE TABLE went_back (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    number INTEGER CHECK (number IS NULL OR number >= 0),
    marked_at_ms INTEGER,
    to_ms INTEGER,
    noticed_at_ms INTEGER,
    file_written INTEGER NOT NULL DEFAULT 0 CHECK (file_written IN (0, 1)),
    CHECK ((number IS NULL) = (marked_at_ms IS NULL)),
    CHECK ((to_ms IS NULL) = (noticed_at_ms IS NULL))
);
INSERT INTO went_back (singleton) VALUES (1);
