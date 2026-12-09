#!/usr/bin/env bash
set -euo pipefail

if [ -z "${GH_TOKEN:-}" ]; then
  echo "::error::repository secret LIMNOPULSE_READ_TOKEN is missing or empty: create a fine-grained token limited to VINIClUS/limnopulse with contents and metadata read, and store it as that secret"
  exit 1
fi
