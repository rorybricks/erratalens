#!/bin/bash
# Prepare a flat, architecture-independent repository for the offline signer.
set -euo pipefail
umask 022
output=${1:-input/apt}
mkdir -p "$output"
cp dist/erratalens-client_*_all.deb "$output/"
cd "$output"
dpkg-scanpackages . /dev/null > Packages
gzip -n -9 -c Packages > Packages.gz
{
  echo 'Origin: ErrataLens'
  echo 'Label: ErrataLens'
  echo "Date: $(LC_ALL=C date -Ru)"
  echo 'SHA256:'
  for name in Packages Packages.gz; do
    printf ' %s %s %s\n' "$(sha256sum "$name" | cut -d' ' -f1)" "$(stat -c %s "$name")" "$name"
  done
} > Release
