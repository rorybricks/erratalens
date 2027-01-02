#!/bin/bash
set -euo pipefail
mkdir -p dist
export ANSIBLE_COLLECTIONS_PATH
ANSIBLE_COLLECTIONS_PATH=$(mktemp -d)
# Package the same standard-library collector shipped in the RPM.
src="$ANSIBLE_COLLECTIONS_PATH/src"
mkdir -p "$src"
cp -R ansible/{README.md,galaxy.yml,inventory.example.yml,playbooks,plugins,roles} "$src/"
mkdir -p "$src/plugins/module_utils"
cp client/erratalens-client.py "$src/plugins/module_utils/agent.py"
ansible-galaxy collection build "$src" --output-path dist --force
version=$(awk '/^version:/ {print $2}' ansible/galaxy.yml)
ansible-galaxy collection install "dist/rorybricks-erratalens-$version.tar.gz" -p "$ANSIBLE_COLLECTIONS_PATH" --no-deps
ansible-playbook -i ansible/inventory.example.yml --syntax-check rorybricks.erratalens.deploy
ansible-playbook -i ansible/inventory.example.yml --syntax-check rorybricks.erratalens.collect
ansible-playbook -i ansible/inventory.example.yml --syntax-check rorybricks.erratalens.compliance
