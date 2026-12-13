ALTER TABLE fleet_revoke_rows ADD COLUMN completed_at_ms INTEGER;
ALTER TABLE fleet_revoke_rows ADD COLUMN completed_targets_json TEXT
    CHECK ((completed_at_ms IS NULL) = (completed_targets_json IS NULL));
