#!/usr/bin/env bash
set -euo pipefail

overlay=${1:?overlay kustomization file}
image_pattern='^[[:space:]-]*name:[[:space:]]*ghcr\.io/viniclus/limnopulse/(api|frontend|python-workers|go-workers|telemetry-stream)[[:space:]]*$'
tag_pattern='^main-[0-9a-f]{40}$'

pinned_names=$(grep -E "$image_pattern" "$overlay" | sed -E 's#.*limnopulse/##; s/[[:space:]]*$//' | sort | tr '\n' ' ') || true
image_count=$(wc -w <<< "$pinned_names")
core_names="api frontend go-workers python-workers "
if [[ "$pinned_names" != "$core_names" && "$pinned_names" != "${core_names}telemetry-stream " ]]; then
  echo "overlay must pin the four core limnopulse images, plus telemetry-stream once it is released; found: $pinned_names" >&2
  exit 1
fi

tags=$(grep -E '^[[:space:]]+newTag:' "$overlay" | sed -E "s/^[[:space:]]+newTag:[[:space:]]*//; s/[\"']//g" | sort) || true
tag_count=$(printf '%s\n' "$tags" | wc -l)
unique_tags=$(printf '%s\n' "$tags" | sort -u)
if [[ "$tag_count" -ne "$image_count" ]] || [[ "$(printf '%s\n' "$unique_tags" | wc -l)" -ne 1 ]]; then
  echo "the limnopulse images must share one newTag, found: $(printf '%s ' $unique_tags)" >&2
  exit 1
fi
if ! [[ "$unique_tags" =~ $tag_pattern ]]; then
  echo "newTag $unique_tags does not match main-<40 hex>" >&2
  exit 1
fi
printf '%s\n' "$unique_tags"
