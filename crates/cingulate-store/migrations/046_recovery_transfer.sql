-- Keep the private kind on a change even after the card's content is gone.
-- Older programs can keep writing ordinary cards using the defaults. Their
-- reader rejects the new request member instead of showing an ordinary card.
-- Programs that don't know this step can go on.
ALTER TABLE elicitation_records ADD COLUMN vault_recovery_transfer INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cingulate_changes ADD COLUMN vault_recovery_transfer INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_features ADD COLUMN production_phone INTEGER NOT NULL DEFAULT 0;

DROP TRIGGER cingulate_change_card_insert;
DROP TRIGGER cingulate_change_card_update;
DROP TRIGGER cingulate_change_card_delete;
CREATE TRIGGER cingulate_change_card_insert AFTER INSERT ON elicitation_records
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants,secret_use_envelope,grant_card_alternatives,grant_card_batch,flow_install_fleet_statements,vault_recovery_transfer)
        VALUES (NEW.elicitation_id,NEW.secret_use,NEW.manifest_binding,NEW.config_plan,NEW.broker_action,NEW.sandbox_escape,NEW.vault_access,NEW.vault_recovery_passkey,NEW.grant_card,NEW.grant_card_groups,NEW.flow_entry_statements,NEW.transient_preview,NEW.grant_card_secrets,NEW.flow_install_grants,NEW.secret_use_envelope,NEW.grant_card_alternatives,NEW.grant_card_batch,NEW.flow_install_fleet_statements,NEW.vault_recovery_transfer);
END;
CREATE TRIGGER cingulate_change_card_update AFTER UPDATE ON elicitation_records
WHEN OLD.state IS NOT NEW.state OR OLD.record_json IS NOT NEW.record_json
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants,secret_use_envelope,grant_card_alternatives,grant_card_batch,flow_install_fleet_statements,vault_recovery_transfer)
        VALUES (NEW.elicitation_id,NEW.secret_use,NEW.manifest_binding,NEW.config_plan,NEW.broker_action,NEW.sandbox_escape,NEW.vault_access,NEW.vault_recovery_passkey,NEW.grant_card,NEW.grant_card_groups,NEW.flow_entry_statements,NEW.transient_preview,NEW.grant_card_secrets,NEW.flow_install_grants,NEW.secret_use_envelope,NEW.grant_card_alternatives,NEW.grant_card_batch,NEW.flow_install_fleet_statements,NEW.vault_recovery_transfer);
END;
CREATE TRIGGER cingulate_change_card_delete AFTER DELETE ON elicitation_records
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants,secret_use_envelope,grant_card_alternatives,grant_card_batch,flow_install_fleet_statements,vault_recovery_transfer)
        VALUES (OLD.elicitation_id,OLD.secret_use,OLD.manifest_binding,OLD.config_plan,OLD.broker_action,OLD.sandbox_escape,OLD.vault_access,OLD.vault_recovery_passkey,OLD.grant_card,OLD.grant_card_groups,OLD.flow_entry_statements,OLD.transient_preview,OLD.grant_card_secrets,OLD.flow_install_grants,OLD.secret_use_envelope,OLD.grant_card_alternatives,OLD.grant_card_batch,OLD.flow_install_fleet_statements,OLD.vault_recovery_transfer);
END;
