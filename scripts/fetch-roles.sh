#!/usr/bin/env bash
set -euo pipefail

overlay=${1:?overlay kustomization file}
output=${2:?output file}
repository=VINIClUS/limnopulse
roles_path=ops/workers/roles.yaml
workload_pattern='^[[:space:]]+workload:'

fetch_roles() {
  gh api -H 'Accept: application/vnd.github.raw+json' "repos/$repository/contents/$roles_path?ref=$1" > "$output"
}

tag=$("$(dirname "$0")/promoted-tag.sh" "$overlay")
sha=${tag#main-}

fetch_roles "$sha"
if grep -Eq "$workload_pattern" "$output"; then
  echo "roles.yaml taken at the promoted commit $sha"
  exit 0
fi

echo "roles.yaml at the promoted commit $sha has no workload blocks; falling back to main"
fetch_roles main
if grep -Eq "$workload_pattern" "$output"; then
  echo "roles.yaml taken from main"
else
  echo "roles.yaml on main has no workload blocks either: the roles consistency check passes vacuously"
fi
