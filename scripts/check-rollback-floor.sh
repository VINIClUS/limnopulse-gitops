#!/usr/bin/env bash
set -euo pipefail

main_roles=${1:?roles.yaml at the commit on main}
target_roles=${2:?roles.yaml at the rollback target}

work=$(mktemp -d)
conftest parse "$main_roles" > "$work/main.json"
conftest parse "$target_roles" > "$work/target.json"

violations=$(jq -r --slurpfile target "$work/target.json" '
  ($target[0].roles | map({key: .name, value: (.rollback.epoch // -1)}) | from_entries) as $epochs
  | .roles[]
  | select((.rollback.floor // 0) > 0)
  | select(($epochs[.name] // -1) < .rollback.floor)
  | "\(.name): epoch \($epochs[.name] // "missing") is below the floor \(.rollback.floor)"
' "$work/main.json")

rm -rf "$work"

if [ -n "$violations" ]; then
  echo "rollback target is older than a role floor on main:" >&2
  echo "$violations" >&2
  exit 1
fi
echo "every role epoch at the target meets the floor on main"
