#!/usr/bin/env bash
# Only .cortexkit/WORKER.md, .cortexkit/release-notes/, .cortexkit/rules/ and top-level .cortexkit/*.jsonc are shared source; everything else under .cortexkit/ is maintainer-local and must stay untracked.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

tracked=""
if ! tracked="$(git ls-files -- .cortexkit)"; then
  echo "REFUSING: 'git ls-files -- .cortexkit' failed" >&2
  exit 1
fi

offenders=""
while IFS= read -r path; do
  case "$path" in
    ""|.cortexkit/WORKER.md|.cortexkit/release-notes/*|.cortexkit/rules/*)
      continue
      ;;
    .cortexkit/*)
      # Only JSONC files directly under .cortexkit are allowed here.
      case "${path#.cortexkit/}" in
        */*) ;;
        ?*.jsonc) continue ;;
      esac
      ;;
  esac
  if [ -z "$offenders" ]; then
    offenders="$path"
  else
    offenders="$offenders
$path"
  fi
done <<<"$tracked"

if [ -n "$offenders" ]; then
  echo "REFUSING: tracked .cortexkit/ paths outside the allowlist:" >&2
  printf '%s\n' "$offenders" >&2
  exit 1
fi

# --no-index: without it git reports "not ignored" for a path that is already tracked.
if git check-ignore -q --no-index .agents/skills/x/SKILL.md; then
  echo "REFUSING: .agents/ is ignored by .gitignore; skills belong under .agents/skills/" >&2
  exit 1
fi
