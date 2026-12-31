#!/bin/bash
# Run in a disposable EL9 container. Only the public site leaves the container.
set -euo pipefail
export GNUPGHOME
GNUPGHOME=$(mktemp -d)
case "$1" in
  test)
    gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
      'ErrataLens disposable CI key' rsa2048 sign 1d
    ;;
  sign)
    : "${SIGNING_FINGERPRINT:?Missing signing fingerprint}"
    gpg --batch --import
    ;;
  *) exit 2 ;;
esac
key=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr" {print $10; exit}')
test -n "$key"
if [[ $1 == sign ]]; then test "$key" = "$SIGNING_FINGERPRINT"; fi
rpm_dir=/site
for platform in el9 suse; do
  mkdir -p "$rpm_dir/$platform"
  cd "$rpm_dir/$platform"
  cp /input/erratalens-client-*."$platform".noarch.rpm .
  gpg --armor --export "$key" > RPM-GPG-KEY-ErrataLens
  rpm --import RPM-GPG-KEY-ErrataLens
  rpmsign --define "_gpg_name $key" --define "__gpg /usr/bin/gpg" \
    --define "_gpg_digest_algo sha256" --addsign ./*.rpm
  rpmkeys --checksig --verbose ./*.rpm | grep -i 'signature.*: OK'
  createrepo_c .
  gpg --batch --armor --detach-sign --digest-algo SHA256 --local-user "$key" repodata/repomd.xml
  gpg --verify repodata/repomd.xml.asc repodata/repomd.xml
done
cd /site/el9
cp /erratalens.repo .
# Exercise DNF with both checks on, including bootstrapping its metadata keyring.
sed 's|^baseurl=.*|baseurl=file:///site/el9/|;s|^gpgkey=.*|gpgkey=file:///site/el9/RPM-GPG-KEY-ErrataLens|' \
  erratalens.repo > /etc/yum.repos.d/erratalens.repo
dnf -y --disablerepo='*' --enablerepo=erratalens install erratalens-client
erratalens-client --version

# Pages does not generate directory listings. Render both entry points.
packages=(erratalens-client-*.el9.noarch.rpm)
test "${#packages[@]}" -eq 1
[[ ${packages[0]} =~ ^[a-zA-Z0-9._+-]+$ ]]
for page in /site/index.html /site/el9/index.html; do
  base=el9/
  if [[ $page == /site/el9/* ]]; then base=./; fi
  sed -e "s|@BASE@|$base|g" -e "s|@RPM@|${packages[0]}|g" -e "s|@KEY@|$key|g" /index.html > "$page"
  grep -Fq "$key" "$page"
  grep -Fq "href=\"$base${packages[0]}\"" "$page"
done

# APT verifies the signed Release index and its chain of package hashes.
cp -R /input/apt /site/apt
cd /site/apt
gpg --armor --export "$key" > erratalens.asc
gpg --batch --local-user "$key" --digest-algo SHA256 --clearsign -o InRelease Release
gpg --verify InRelease
chmod -R a+rX /site/apt

# A fixture for hosts without access to subscription-only SLES update channels.
if [[ $1 == test ]]; then
  mkdir /site/test-patches
  cd /site/test-patches
  createrepo_c .
  modifyrepo_c --mdtype=updateinfo /test-updateinfo.xml repodata
  gpg --batch --armor --detach-sign --digest-algo SHA256 --local-user "$key" repodata/repomd.xml
fi
