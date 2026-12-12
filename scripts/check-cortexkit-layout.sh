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
failed=0
while IFS= read -r path; do
  if [ -z "$path" ]; then
    continue
  fi
  allowed=0
  case "$path" in
    .cortexkit/WORKER.md|.cortexkit/release-notes/*|.cortexkit/rules/*)
      allowed=1
      ;;
    *)
      rest="${path#.cortexkit/}"
      if [ "$rest" = "$path" ]; then
        allowed=0
      else
        case "$rest" in
          */*)
            allowed=0
            ;;
          ?*.jsonc)
            allowed=1
            ;;
          *)
            allowed=0
            ;;
        esac
      fi
      ;;
  esac
  if [ "$allowed" -eq 0 ]; then
    if [ -z "$offenders" ]; then
      offenders="$path"
    else
      offenders="$offenders
$path"
    fi
    failed=1
  fi
done <<<"$tracked"

if [ "$failed" -ne 0 ]; then
  echo "REFUSING: tracked .cortexkit/ paths outside the allowlist:" >&2
  printf '%s\n' "$offenders" >&2
  exit 1
fi

# --no-index: without it git reports "not ignored" for a path that is already tracked.
if git check-ignore -q --no-index .agents/skills/x/SKILL.md; then
  echo "REFUSING: .agents/ is ignored by .gitignore; skills belong under .agents/skills/" >&2
  exit 1
fi
