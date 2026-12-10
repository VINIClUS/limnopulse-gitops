#!/usr/bin/env bash
set -euo pipefail

overlay=${1:?overlay kustomization file}
image_pattern='^[[:space:]-]*name:[[:space:]]*ghcr\.io/viniclus/limnopulse/(api|frontend|ingress|python-workers|go-workers)[[:space:]]*$'
tag_pattern='^main-[0-9a-f]{40}$'

image_count=$(grep -Ec "$image_pattern" "$overlay" || true)
if [ "$image_count" -ne 5 ]; then
  echo "overlay must pin exactly the five limnopulse images, found $image_count" >&2
  exit 1
fi

tags=$(grep -E '^[[:space:]]+newTag:' "$overlay" | sed -E "s/^[[:space:]]+newTag:[[:space:]]*//; s/[\"']//g" | sort)
tag_count=$(printf '%s\n' "$tags" | wc -l)
unique_tags=$(printf '%s\n' "$tags" | sort -u)
if [ "$tag_count" -ne 5 ] || [ "$(printf '%s\n' "$unique_tags" | wc -l)" -ne 1 ]; then
  echo "the five images must share one newTag, found: $(printf '%s ' $unique_tags)" >&2
  exit 1
fi
if ! [[ "$unique_tags" =~ $tag_pattern ]]; then
  echo "newTag $unique_tags does not match main-<40 hex>" >&2
  exit 1
fi
printf '%s\n' "$unique_tags"
