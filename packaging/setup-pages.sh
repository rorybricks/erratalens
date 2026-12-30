#!/bin/bash
# Run once as repository admin on a trusted Linux workstation.
set -euo pipefail
umask 077
repo=rorybricks/erratalens
export GNUPGHOME="$HOME/.erratalens-signing"
if ! gh api "repos/$repo/pages" --jq .build_type > /dev/null 2>&1; then
  gh api -X POST "repos/$repo/pages" -f build_type=workflow >/dev/null
fi
test "$(gh api "repos/$repo/pages" --jq .build_type)" = workflow || {
  echo "Select GitHub Actions as the Pages source before continuing." >&2
  exit 1
}
env_api="repos/$repo/environments/rpm-signing"
if ! gh api "$env_api" >/dev/null 2>&1; then
  gh api -X PUT "$env_api" -F 'deployment_branch_policy[protected_branches]=false' \
    -F 'deployment_branch_policy[custom_branch_policies]=true' >/dev/null
  gh api -X POST "$env_api/deployment-branch-policies" -f name=main -f type=branch >/dev/null
fi
test "$(gh api "$env_api" --jq .deployment_branch_policy.custom_branch_policies)" = true
test "$(gh api "$env_api/deployment-branch-policies" --jq '.branch_policies[] | .type + ":" + .name')" = branch:main
secrets=$(gh secret list --env rpm-signing -R "$repo" --json name --jq '.[].name')
if grep -qx ERRATALENS_SIGNING_KEY <<<"$secrets"; then
  echo "Signing secret already exists. Refusing to replace it." >&2
  exit 1
fi
if [[ ! -e $GNUPGHOME ]]; then
  mkdir -m 700 "$GNUPGHOME"
  gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
    'ErrataLens EL9 repository signing' rsa4096 sign 0
fi
key=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr" {print $10}')
[[ $key =~ ^[0-9A-F]{40}$ ]]
echo "Pin this fingerprint on clients: $key"
gh variable set ERRATALENS_SIGNING_FINGERPRINT -R "$repo" --body "$key"
gpg --batch --armor --export-secret-keys "$key" | gh secret set ERRATALENS_SIGNING_KEY --env rpm-signing -R "$repo"
