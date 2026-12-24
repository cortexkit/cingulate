-- The last name of each paired device that Connected Devices gave out. The
-- history shows who answered from where, also after a device was unpaired.
CREATE TABLE device_names (
    fingerprint TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    -- What kind of device it is, in Connected Devices' own word.
    class TEXT,
    seen_at_ms INTEGER NOT NULL
);
