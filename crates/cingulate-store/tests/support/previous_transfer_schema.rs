/// Rebuild the three tables as an older writer knew them before testing an upgrade.
pub fn undo_recovery_transfer_sql() -> String {
    let before = include_str!("../../migrations/034_flow_install_fleet_statements.sql");
    let triggers = &before[before
        .find("CREATE TRIGGER cingulate_change_card_insert")
        .unwrap()..];
    format!(
        "DROP TRIGGER cingulate_change_card_insert;
         DROP TRIGGER cingulate_change_card_update;
         DROP TRIGGER cingulate_change_card_delete;
         ALTER TABLE elicitation_records DROP COLUMN vault_recovery_transfer;
         ALTER TABLE cingulate_changes DROP COLUMN vault_recovery_transfer;
         ALTER TABLE app_features DROP COLUMN production_phone;
         DELETE FROM cortexkit_schema_version WHERE namespace='cingulate' AND version=46;
         {triggers}"
    )
}
