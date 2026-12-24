#!/usr/bin/env bash
# The checks a change must pass before it lands on main. CI runs the same checks
# on Linux, macOS and Windows (.github/workflows/ci.yml); this script runs them on
# the current machine. Run it from anywhere in the repository; any failing step
# stops it with that step's exit code.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

step() { printf '\n== %s\n' "$*"; }

step "format"
cargo fmt --all -- --check
step "clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings
step "tests"
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
step "vector corpora match their generators"
for example in \
  generate_vectors \
  generate_answer_uptime_vectors \
  generate_consent_card_picks_vectors \
  generate_consent_outcomes_refs_vectors \
  generate_consent_requester_prefrontal_vectors \
  generate_consent_sign_in_vectors \
  generate_consent_sign_in_v2_vectors \
  generate_desktop_answers_requester_vectors \
  generate_fleet_setting_publish_vectors \
  generate_flow_entry_statements_vectors \
  generate_flow_install_grants_vectors \
  generate_flow_install_grants_v2_vectors \
  generate_gmail_send_card_vectors \
  generate_gmail_send_card_v2_vectors \
  generate_grant_card_vectors \
  generate_bot_grants_served_vectors \
  generate_config_plan_desktop_vectors \
  generate_config_plan_files_vectors \
  generate_config_plan_waiting_vectors \
  generate_grant_card_v2_vectors \
  generate_grant_card_secrets_vectors \
  generate_grant_card_alternatives_vectors \
  generate_grant_card_batch_vectors \
  generate_grant_card_batch_v2_vectors \
  generate_grant_payload_vectors \
  generate_grant_payload_v2_vectors \
  generate_grant_repository_owners_vectors \
  generate_no_expiry_vectors \
  generate_option_presence_vectors \
  generate_phone_ordinary_cards_vectors \
  generate_served_time_vectors \
  generate_permissions_catalog_state_vectors \
  generate_permissions_deny_revoke_vectors \
  generate_permissions_incomplete_vectors \
  generate_permissions_installed_module_vectors \
  generate_permissions_last_read_vectors \
  generate_sandbox_escape_desktop_vectors \
  generate_sandbox_escape_vectors \
  generate_secret_use_envelope_vectors \
  generate_secret_use_fleet_statement_vectors \
  generate_session_ended_vectors \
  generate_transient_preview_vectors \
  generate_transient_preview_once_vectors \
  generate_vault_recovery_passkey_served_vectors \
  generate_vault_statements_vectors \
  generate_watch_pending_vectors \
  generate_windows_paths_vectors; do
  cargo run -q -p cingulate-vectors --example "$example" --locked -- --check
done
step "no orchestrator dependency"
# Capture first, so a failing cargo tree stops the gate instead of reading as "no match".
tree="$(cargo tree --workspace --edges normal --locked --prefix none --color never)"
test -n "$tree"
if printf '%s\n' "$tree" | grep -E '^prefrontal-'; then
  echo "an orchestrator crate is a normal dependency" >&2
  exit 1
fi
step "tracked .cortexkit paths match the allowlist"
bash scripts/check-cortexkit-layout.sh
step "gate passed"
