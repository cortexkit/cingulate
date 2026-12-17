-- Keep automation install cards with grant entries hidden after their payload is pruned.
ALTER TABLE elicitation_records ADD COLUMN flow_install_grants INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cingulate_changes ADD COLUMN flow_install_grants INTEGER NOT NULL DEFAULT 0;

DROP TRIGGER cingulate_change_card_insert;
DROP TRIGGER cingulate_change_card_update;
DROP TRIGGER cingulate_change_card_delete;
CREATE TRIGGER cingulate_change_card_insert AFTER INSERT ON elicitation_records
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants)
        VALUES (NEW.elicitation_id,NEW.secret_use,NEW.manifest_binding,NEW.config_plan,NEW.broker_action,NEW.sandbox_escape,NEW.vault_access,NEW.vault_recovery_passkey,NEW.grant_card,NEW.grant_card_groups,NEW.flow_entry_statements,NEW.transient_preview,NEW.grant_card_secrets,NEW.flow_install_grants);
END;
CREATE TRIGGER cingulate_change_card_update AFTER UPDATE ON elicitation_records
WHEN OLD.state IS NOT NEW.state OR OLD.record_json IS NOT NEW.record_json
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants)
        VALUES (NEW.elicitation_id,NEW.secret_use,NEW.manifest_binding,NEW.config_plan,NEW.broker_action,NEW.sandbox_escape,NEW.vault_access,NEW.vault_recovery_passkey,NEW.grant_card,NEW.grant_card_groups,NEW.flow_entry_statements,NEW.transient_preview,NEW.grant_card_secrets,NEW.flow_install_grants);
END;
CREATE TRIGGER cingulate_change_card_delete AFTER DELETE ON elicitation_records
BEGIN
    INSERT INTO cingulate_changes (elicitation_id,secret_use,manifest_binding,config_plan,broker_action,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants)
        VALUES (OLD.elicitation_id,OLD.secret_use,OLD.manifest_binding,OLD.config_plan,OLD.broker_action,OLD.sandbox_escape,OLD.vault_access,OLD.vault_recovery_passkey,OLD.grant_card,OLD.grant_card_groups,OLD.flow_entry_statements,OLD.transient_preview,OLD.grant_card_secrets,OLD.flow_install_grants);
END;

-- One approved automation install card signs one container per grant entry,
-- so a card may now own several outbox rows. Rebuild the table without the
-- one-row-per-card constraint, keeping every row and its publication state.
CREATE TABLE grant_card_outbox_next (
    grant_id TEXT PRIMARY KEY NOT NULL,
    elicitation_id TEXT NOT NULL,
    container BLOB NOT NULL,
    state TEXT NOT NULL DEFAULT 'unpublished' CHECK (state IN ('unpublished', 'published', 'conflict')),
    published_at_ms INTEGER,
    retry_at_ms INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0
);
INSERT INTO grant_card_outbox_next
    (grant_id, elicitation_id, container, state, published_at_ms, retry_at_ms, failed_attempts)
    SELECT grant_id, elicitation_id, container, state, published_at_ms, retry_at_ms, failed_attempts
    FROM grant_card_outbox;
DROP TABLE grant_card_outbox;
ALTER TABLE grant_card_outbox_next RENAME TO grant_card_outbox;
CREATE INDEX grant_card_outbox_pending ON grant_card_outbox(retry_at_ms, grant_id)
    WHERE state = 'unpublished';
CREATE INDEX grant_card_outbox_card ON grant_card_outbox(elicitation_id);
