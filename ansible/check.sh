#!/bin/bash
set -euo pipefail
mkdir -p dist
export ANSIBLE_COLLECTIONS_PATH
ANSIBLE_COLLECTIONS_PATH=$(mktemp -d)
ansible-galaxy collection build ansible --output-path dist --force
ansible-galaxy collection install dist/rorybricks-erratalens-*.tar.gz -p "$ANSIBLE_COLLECTIONS_PATH" --no-deps
ansible-playbook -i ansible/inventory.example.yml --syntax-check rorybricks.erratalens.deploy
