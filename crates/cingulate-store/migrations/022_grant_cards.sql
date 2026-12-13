-- Keep visibility flags for watch removals even after the card is pruned.
ALTER TABLE elicitation_records ADD COLUMN grant_card INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cingulate_changes ADD COLUMN grant_card INTEGER NOT NULL DEFAULT 0;

DROP TRIGGER cingulate_change_card_insert;
DROP TRIGGER cingulate_change_card_update;
DROP TRIGGER cingulate_change_card_delete;
CREATE TRIGGER cingulate_change_card_insert AFTER INSERT ON elicitation_records
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card)
        VALUES (NEW.elicitation_id,NEW.secret_use,NEW.manifest_binding,NEW.config_plan,NEW.broker_action,NEW.sandbox_escape,NEW.vault_access,NEW.vault_recovery_passkey,NEW.grant_card);
END;
CREATE TRIGGER cingulate_change_card_update AFTER UPDATE ON elicitation_records
WHEN OLD.state IS NOT NEW.state OR OLD.record_json IS NOT NEW.record_json
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card)
        VALUES (NEW.elicitation_id,NEW.secret_use,NEW.manifest_binding,NEW.config_plan,NEW.broker_action,NEW.sandbox_escape,NEW.vault_access,NEW.vault_recovery_passkey,NEW.grant_card);
END;
CREATE TRIGGER cingulate_change_card_delete AFTER DELETE ON elicitation_records
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card)
        VALUES (OLD.elicitation_id,OLD.secret_use,OLD.manifest_binding,OLD.config_plan,OLD.broker_action,OLD.sandbox_escape,OLD.vault_access,OLD.vault_recovery_passkey,OLD.grant_card);
END;

-- Keep signed containers independently of the card's retention period.
CREATE TABLE grant_card_outbox (
    grant_id TEXT PRIMARY KEY NOT NULL,
    elicitation_id TEXT NOT NULL UNIQUE,
    container BLOB NOT NULL,
    state TEXT NOT NULL DEFAULT 'unpublished' CHECK (state IN ('unpublished', 'published'))
);
