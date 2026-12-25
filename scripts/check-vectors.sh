#!/usr/bin/env bash
# Each generator rebuilds its samples in memory from the real handler and fails on
# any byte that differs from test-vectors/, their SHA256SUMS included. Nothing is
# written. CI and scripts/gate.sh both run this list. The samples of the generators
# that aren't in it are compared by the tests in crates/cingulate-vectors/tests.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# All generators at once, also those that the list below doesn't run: `cargo run` in
# the loop would build them one after the other, on a single processor core.
cargo build -q -p cingulate-vectors --examples --locked

for example in \
  generate_vectors \
  generate_answer_history_vectors \
  generate_answer_uptime_vectors \
  generate_bot_grants_served_vectors \
  generate_card_check_setting_vectors \
  generate_config_plan_desktop_vectors \
  generate_config_plan_files_vectors \
  generate_config_plan_texts_vectors \
  generate_config_plan_waiting_vectors \
  generate_consent_app_features_vectors \
  generate_consent_card_picks_vectors \
  generate_consent_outcomes_refs_vectors \
  generate_consent_requester_engram_vectors \
  generate_consent_requester_prefrontal_vectors \
  generate_consent_sign_in_v2_vectors \
  generate_consent_sign_in_vectors \
  generate_deny_payload_vectors \
  generate_desktop_answers_requester_vectors \
  generate_fleet_setting_list_vectors \
  generate_fleet_setting_publish_vectors \
  generate_flow_entry_statements_vectors \
  generate_flow_install_grants_v2_vectors \
  generate_flow_install_grants_vectors \
  generate_gmail_send_card_v2_vectors \
  generate_gmail_send_card_vectors \
  generate_grant_card_alternatives_vectors \
  generate_grant_card_batch_v2_vectors \
  generate_grant_card_secrets_vectors \
  generate_grant_card_v2_vectors \
  generate_grant_card_vectors \
  generate_grant_payload_v2_vectors \
  generate_grant_payload_vectors \
  generate_grant_places_vectors \
  generate_grant_project_folders_vectors \
  generate_grant_repository_owners_vectors \
  generate_no_expiry_vectors \
  generate_option_grant_vectors \
  generate_option_presence_vectors \
  generate_permissions_catalog_state_vectors \
  generate_permissions_deny_revoke_vectors \
  generate_permissions_incomplete_vectors \
  generate_permissions_installed_module_vectors \
  generate_permissions_last_read_vectors \
  generate_permissions_no_bus_vectors \
  generate_permissions_save_unconfirmed_vectors \
  generate_permissions_sign_vectors \
  generate_phone_ordinary_cards_vectors \
  generate_sandbox_escape_desktop_vectors \
  generate_sandbox_escape_vectors \
  generate_secret_rule_port_vectors \
  generate_secret_use_envelope_vectors \
  generate_secret_use_fleet_statement_vectors \
  generate_served_time_vectors \
  generate_session_ended_vectors \
  generate_transient_preview_once_vectors \
  generate_transient_preview_vectors \
  generate_vault_late_answers_vectors \
  generate_vault_recovery_passkey_served_vectors \
  generate_vault_statements_vectors \
  generate_watch_pending_vectors \
  generate_windows_paths_vectors; do
  echo "== $example"
  cargo run -q -p cingulate-vectors --example "$example" --locked -- --check
done
