#!/usr/bin/env bash
set -euo pipefail

main_sha=${1:?commit promoted on main}
pull_request_sha=${2:?commit promoted by the pull request}
rollback=${3:?true when the pull request carries the rollback label}

status=$(gh api "repos/VINIClUS/limnopulse/compare/$main_sha...$pull_request_sha" --jq .status)
echo "limnopulse compare $main_sha...$pull_request_sha: $status"

case "$status" in
  ahead | identical)
    exit 0
    ;;
esac

if [ "$rollback" = true ]; then
  echo "status $status accepted because the pull request carries the rollback label"
  exit 0
fi

echo "the promoted commit is $status of the commit on main; add the rollback label to roll back deliberately" >&2
exit 1
