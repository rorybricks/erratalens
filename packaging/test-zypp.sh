#!/bin/bash
# Test the disposable signed repository on SLES and openSUSE Leap.
set -euo pipefail
zypper -n install --no-recommends python3 systemd
rpm --import /site/suse/RPM-GPG-KEY-ErrataLens
zypper -n addrepo --gpgcheck-strict file:///site/suse erratalens
zypper -n refresh erratalens
zypper -n install --repo erratalens erratalens-client
erratalens-client --version
zypper -n addrepo --gpgcheck-strict file:///site/test-patches patches
erratalens-client --json --repo patches | python3 -c '
import json, sys
report = json.load(sys.stdin)["report"]
assert report["os_id"] in ("opensuse-leap", "sles")
assert report["repos"] == [{"id": "patches", "state": "fresh"}], report["repos"]
assert report["advisories"] == [dict(id="TEST-2099-1", severity="Important", packages=[], cves=["CVE-2099-0001"])]
assert report["inventory"]["package_count"] > 0
'
