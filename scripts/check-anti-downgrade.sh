#!/usr/bin/env bash
set -euo pipefail

main_sha=${1:?commit promoted on main}
pull_request_sha=${2:?commit promoted by the pull request}
rollback=${3:?true when the pull request carries the rollback label}
clone=${LIMNOPULSE_CLONE:?LIMNOPULSE_CLONE}

if git -C "$clone" merge-base --is-ancestor "$main_sha" "$pull_request_sha"; then
  echo "$pull_request_sha is $main_sha or descends from it"
  exit 0
fi

if [ "$rollback" = true ]; then
  echo "$pull_request_sha does not descend from $main_sha; accepted because the pull request carries the rollback label"
  exit 0
fi

echo "$pull_request_sha does not descend from the commit on main $main_sha; add the rollback label to roll back deliberately" >&2
exit 1
