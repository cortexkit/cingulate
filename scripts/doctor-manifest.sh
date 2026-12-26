#!/usr/bin/env bash
# Writes the list of log sentences that `ck doctor` recognises, or compares it with
# --check. Name every crate here that logs inside the program: a sentence that isn't
# on the list is left out of a person's problem report, and nothing else notices.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

cortexkit-log-manifest --crate crates/ck-cingulate --crate crates/cingulate-store \
  --out crates/ck-cingulate/doctor-manifest.json --module-id cingulate \
  --repository https://github.com/cortexkit/cingulate --log-glob 'logs/*.log' "$@"
