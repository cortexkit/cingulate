#!/usr/bin/env bash
# The checks a change must pass before it lands on main. CI runs the same checks
# on Linux, macOS and Windows (.github/workflows/ci.yml); this script runs them on
# the current machine. Run it from anywhere in the repository; any failing step
# stops it with that step's exit code.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# As in CI: tests don't wait for the disk after each commit of their throwaway stores.
# A `cargo` command without this variable builds SQLite again, and what depends on it.
export LIBSQLITE3_FLAGS="-DSQLITE_DEFAULT_SYNCHRONOUS=0 -DSQLITE_DEFAULT_WAL_SYNCHRONOUS=0"

step() { printf '\n== %s\n' "$*"; }

step "format"
cargo fmt --all -- --check
step "clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings
step "tests"
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
step "vector corpora match their generators"
bash scripts/check-vectors.sh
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
