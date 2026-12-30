#!/bin/bash
set -euo pipefail
mkdir -p dist
export ANSIBLE_COLLECTIONS_PATH
ANSIBLE_COLLECTIONS_PATH=$(mktemp -d)
ansible-galaxy collection build ansible --output-path dist --force
version=$(awk '/^version:/ {print $2}' ansible/galaxy.yml)
ansible-galaxy collection install "dist/rorybricks-erratalens-$version.tar.gz" -p "$ANSIBLE_COLLECTIONS_PATH" --no-deps
ansible-playbook -i ansible/inventory.example.yml --syntax-check rorybricks.erratalens.deploy
