#!/usr/bin/env bash
set -euo pipefail

clone_dir=${1:?directory for the limnopulse clone}
work=${RUNNER_TEMP:?RUNNER_TEMP}
repository_root=$(cd "$(dirname "$0")/.." && pwd)

if [ -z "${LIMNOPULSE_DEPLOY_KEY:-}" ]; then
  echo "::error::repository secret LIMNOPULSE_DEPLOY_KEY is missing or empty: store the private half of the read-only deploy key of VINIClUS/limnopulse as that secret"
  exit 1
fi

key_file="$work/limnopulse-deploy-key"
umask 077
printf '%s\n' "$LIMNOPULSE_DEPLOY_KEY" > "$key_file"
chmod 0600 "$key_file"

ssh_command="ssh -i $key_file -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$repository_root/known_hosts"
{
  echo "GIT_SSH_COMMAND=$ssh_command"
  echo "LIMNOPULSE_CLONE=$clone_dir"
} >> "$GITHUB_ENV"

GIT_SSH_COMMAND=$ssh_command git clone --quiet --filter=blob:none --no-checkout git@github.com:VINIClUS/limnopulse.git "$clone_dir"
echo "limnopulse cloned into $clone_dir"
