#!/usr/bin/env bash
set -euo pipefail

overlay=${1:?overlay kustomization file}
output=${2:?output file}
clone=${LIMNOPULSE_CLONE:?LIMNOPULSE_CLONE}
roles_path=ops/workers/roles.yaml
workload_pattern='^[[:space:]]+workload:'

tag=$("$(dirname "$0")/promoted-tag.sh" "$overlay")
sha=${tag#main-}

git -C "$clone" show "$sha:$roles_path" > "$output"
if grep -Eq "$workload_pattern" "$output"; then
  echo "roles.yaml taken at the promoted commit $sha"
  exit 0
fi

echo "roles.yaml at the promoted commit $sha has no workload blocks; falling back to main"
git -C "$clone" show "origin/main:$roles_path" > "$output"
if grep -Eq "$workload_pattern" "$output"; then
  echo "roles.yaml taken from main"
else
  echo "roles.yaml on main has no workload blocks either: the roles consistency check passes vacuously"
fi
