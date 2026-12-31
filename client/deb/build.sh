#!/bin/bash
# Build from the project root using dpkg-dev.
set -euo pipefail
umask 022
version=$(awk '/^Version:/ {print $2}' client/rpm/erratalens-client.spec)
root=$(mktemp -d)
chmod 755 "$root"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/DEBIAN" dist
cat > "$root/DEBIAN/control" <<CONTROL
Package: erratalens-client
Version: $version-2
Section: admin
Priority: optional
Architecture: all
Maintainer: ErrataLens contributors <noreply@github.com>
Depends: python3 (>= 3.10), apt, ca-certificates, systemd
Recommends: iproute2
Description: ErrataLens security update reporting client
 Reports pending Debian and Ubuntu security updates and optional host facts.
CONTROL
echo /etc/erratalens/client.conf > "$root/DEBIAN/conffiles"
install -Dm755 client/erratalens-client.py "$root/usr/bin/erratalens-client"
install -Dm600 client/client.conf "$root/etc/erratalens/client.conf"
install -Dm644 LICENSE "$root/usr/share/doc/erratalens-client/copyright"
install -Dm644 -t "$root/usr/lib/systemd/system/" client/systemd/erratalens-client.{service,timer}
install -m755 client/deb/{postinst,prerm} "$root/DEBIAN/"
dpkg-deb --root-owner-group -Zxz --build "$root" dist/
