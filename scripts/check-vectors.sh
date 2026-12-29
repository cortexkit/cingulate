#!/usr/bin/env bash
# Each generator rebuilds its samples in memory from the real handler and fails on
# any byte that differs from test-vectors/, their SHA256SUMS included. Nothing is
# written. CI and scripts/gate.sh both run this list.
#
# It holds only the generators whose samples no test compares. The others stand in
# scripts/samples-compared-by-tests.txt, each with the test that compares its files.
# A new generator belongs in one of the two lists.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# All generators at once, also those that the list below doesn't run: `cargo run` in
# the loop would build them one after the other, on a single processor core.
cargo build -q -p cingulate-vectors --examples --locked

for example in \
  generate_vectors \
  generate_answer_history_words_vectors \
  generate_card_words_vectors \
  generate_config_plan_authors_vectors \
  generate_deny_payload_vectors \
  generate_deny_words_vectors \
  generate_fleet_setting_list_vectors \
  generate_fleet_setting_publish_vectors \
  generate_grant_card_alternatives_vectors \
  generate_grant_payload_v2_vectors \
  generate_grant_payload_vectors \
  generate_grant_places_vectors \
  generate_grant_project_folders_vectors \
  generate_grant_repository_owners_vectors \
  generate_history_given_vectors \
  generate_history_removals_vectors \
  generate_permissions_went_back_vectors; do
  echo "== $example"
  cargo run -q -p cingulate-vectors --example "$example" --locked -- --check
done
