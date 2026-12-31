#!/bin/bash
# Called inside a disposable Debian container with the signed site mounted at /site.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo 'deb [signed-by=/site/apt/erratalens.asc] file:/site/apt ./' > /etc/apt/sources.list.d/erratalens.list
apt-get update -o APT::Update::Error-Mode=any
apt-get install -y --no-install-recommends erratalens-client
erratalens-client --version
erratalens-client --json | python3 -c '
import json, sys
data = json.load(sys.stdin)
report = data["report"]
assert report["os_id"] == "debian"
assert report["repos"] == [{"id": "debian-security", "state": "fresh"}], report["repos"]
assert report["inventory"]["package_count"] == len(data["local_installed_packages"])
'
