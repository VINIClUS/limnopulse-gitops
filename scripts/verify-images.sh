#!/usr/bin/env bash
set -euo pipefail

rendered=${1:?rendered manifests}
overlay=${2:?overlay kustomization file}
repository_prefix=ghcr.io/viniclus/limnopulse

[ -f cosign.pub ] || {
  echo "::error::cosign.pub is missing: export the public key of the AWS KMS signing key and commit it as cosign.pub"
  exit 1
}

tag=$("$(dirname "$0")/promoted-tag.sh" "$overlay")

references=$(grep -oE "$repository_prefix/[a-z-]+(:main-[0-9a-f]{40})?(@sha256:[0-9a-f]{64})?" "$rendered" | sort -u)
count=$(printf '%s\n' "$references" | grep -c .)
echo "rendered limnopulse image references: $count"

names_found=$(printf '%s\n' "$references" | sed -E "s#^$repository_prefix/([a-z-]+).*#\\1#" | sort -u | tr '\n' ' ')
names_pinned=$(grep -E '^[[:space:]-]*name:[[:space:]]*ghcr\.io/viniclus/limnopulse/' "$overlay" | sed -E 's#.*limnopulse/##; s/[[:space:]]*$//' | sort | tr '\n' ' ')
if [ "$names_found" != "$names_pinned" ]; then
  echo "rendered manifests must use exactly the limnopulse images the overlay pins ($names_pinned), found: $names_found" >&2
  exit 1
fi

while IFS= read -r reference; do
  repository=${reference%%[:@]*}
  rendered_digest=
  case "$reference" in
    *@sha256:*) rendered_digest=sha256:${reference##*@sha256:} ;;
  esac
  registry_digest=$(docker buildx imagetools inspect "$repository:$tag" --format '{{.Manifest.Digest}}')
  if [ -n "$rendered_digest" ] && [ "$rendered_digest" != "$registry_digest" ]; then
    echo "$repository:$tag resolves to $registry_digest in GHCR but the overlay renders $rendered_digest" >&2
    exit 1
  fi
  if [ -z "$rendered_digest" ]; then
    echo "$repository is rendered by tag only; verifying the digest $registry_digest the tag resolves to now"
  fi
  cosign verify --key cosign.pub --insecure-ignore-tlog=true "$repository@$registry_digest" > /dev/null
  echo "verified $repository@$registry_digest ($tag)"
done <<< "$(printf '%s\n' "$references" | sed -E 's/:main-[0-9a-f]{40}@/@/; s/:main-[0-9a-f]{40}$//' | sort -u)"
