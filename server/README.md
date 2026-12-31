# ErrataLens server v0.1.0 (development)

Flask, SQLite and Gunicorn. No live hosts are required for the local demo in the root README.

## Configure and run

Use a distinct database from the demo. From the repository root:

```bash
source .venv/bin/activate
cd server
unset ERRATALENS_DEMO
export ERRATALENS_DB=data/live.sqlite3
read -rsp 'Dashboard password (16+ characters): ' ERRATALENS_ADMIN_PASSWORD; echo
export ERRATALENS_ADMIN_PASSWORD
gunicorn --bind 127.0.0.1:8000 --workers 2 --threads 2 wsgi:app
```

Dashboard username: `admin`. Put Caddy or another trusted HTTPS reverse proxy in front before accessing from other machines. Do not send Basic credentials or bearer tokens over HTTP. Keep the server port loopback-bound. In development mode, the Flask dev server is local only.

## Enroll one agent

Use the [admin enrollment API](../docs/api.md#post-apiv1enrollments)
from a trusted provisioning system to issue a one-time token over HTTPS.
The [Ansible collection](../ansible/README.md) handles this exchange
automatically. Never put the dashboard password on an agent.

For manual administration the server CLI remains available:

```bash
flask --app app create-enrollment --label 'Lab VM' --repo baseos --repo appstream --repo extras
```

Adjust repository IDs to the intended checked repositories on your host; confirm with DNF. The command displays the random host ID and a registration token once, valid 24 hours by default. Keep the token out of Git and logs; securely transfer it into `/etc/erratalens/registration.token` (mode 0600) on that machine. The agent exchanges it for a distinct report credential and receives the checked repo list. Reuse is rejected. No raw machine ID or complete RPM list is uploaded.

To disable an existing or pending enrollment:

```bash
flask --app app revoke HOST_ID
```

Historical findings are retained. The agent's local unregister command does not revoke the server token. For exceptional manual setup, `enroll --host-id ... --label ... --repo ...` creates a report-token-only enrollment; `rotate-token HOST_ID` replaces its bearer token (manual update of client state required). If registration's response is lost, revoke the affected ID and create a fresh enrollment. Never commit actual credentials or inventory.

## Container deployment template

From repository root:

```bash
podman build -t erratalens:0.1.0 -f server/Containerfile .
podman volume create erratalens-data
# Create a protected ~/erratalens.env file containing ERRATALENS_ADMIN_PASSWORD.
podman run -d --name erratalens \
  --env-file "$HOME/erratalens.env" \
  -p 127.0.0.1:8000:8000 \
  -v erratalens-data:/data:Z,U \
  erratalens:0.1.0
```

Use the same rootless Podman account. Use `podman exec erratalens flask --app app create-enrollment ...` to enroll hosts. Configure your existing Caddy HTTPS reverse proxy for the loopback address, choosing another port if 8000 is occupied.

## Reporting behavior

- Last attempted report and last complete snapshot are independent.
- Explicit repository scope is configured at enrollment. A claimed complete report is downgraded if any required repo is missing, skipped, stale, failed or without advisory metadata.
- Duplicate advisory IDs are merged per host; duplicates/out-of-order reports cannot overwrite newer observations.
- A complete empty report clears prior findings and states that no pending advisories were found in checked repositories. A partial/failed refresh never clears prior findings.
- Stale observation or receipt time (24h default) is shown without erasing findings.
- Running kernel is inventory only, not a reboot signal.

SQLite uses WAL. Back up via SQLite online backup API, not by copying an active main database file alone; test restore off-host. Automatic backup, report retention, multi-user access, rate limiting, and real deployment hardening are not yet implemented. Use for development on a trusted network only.

Read [the API contract](../docs/api.md) and [agent instructions](../client/README.md). Original starter portions retain the MIT notice linked at repository root; new contributions are Apache-2.0.

## Fleet overview

Open a host to assign its group and environment. Clear either field to remove
the tag. Tags live in SQLite and stay in place when a host uploads a new report.

Group and environment set the scope of the summary cards. The other filters
narrow the table and exports. Click a severity bar or host action to filter.
Search accepts a host label, host ID, advisory ID or CVE substring. A CVE
and severity must match the same advisory. The table shows each host's full
severity breakdown alongside matching entries. CSV includes package details,
and PDF summarizes matching advisories and CVEs.

Compliance measures current security patch status in checked repositories.
Stale, missing, partial and failed checks count as unknown in the denominator.
Pending counts include retained findings from the last complete report, one
per host and advisory. The separate reboot hint does not affect compliance.

Upgrade the server before installing the updated client. Older servers
reject the optional reboot field. Existing clients continue to work and
show unknown reboot status.

## Advisory explorer

Open **Advisories** at `/advisories`. Search matches part of a CVE, advisory ID
or reported package, ignoring case. Combine it with a severity and OS release.
For example, try `CVE-2099-0010` in the demo. Expand a group to view host
links and the package and CVE references supplied by each host. Recognized
vendor IDs link to the publisher. Package groupings without advisory IDs
or CVE mappings retain their original scope.

Upgrade the server before deploying APT client 0.1.0-4 or Ansible
collection 0.7.0. Large Debian notices can exceed the old 1,000-CVE limit.
New reports carry matched DSA, DLA or USN identifiers. Older reports retain
their source groupings. When mappings change, a source group may disappear
from the snapshot even if its packages still need updates.

Groups share an advisory ID, OS release and severity. The host and CVE
totals count distinct matches. Only the last complete report for each host
supplies findings. Hosts with no complete report are absent. Review **Fleet**
for coverage gaps. A stale, failed or partial latest check marks a matching
host for rechecking.

First seen is the earliest complete observation of that advisory on that
host and OS release, including earlier occurrences before a reporting gap
or a clean check. Last seen is the matching complete snapshot. Group dates
span the matching hosts. On first startup after upgrading, the server
builds a SQLite index of first observations from retained reports.

**Export CSV** downloads one row per matching host and advisory. The same
filters apply to `/advisories.csv`, for example
`/advisories.csv?q=CVE-2099-0010&severity=Critical&os=almalinux%2010`.
Both routes use the same access controls as the fleet dashboard.

## Patch SLAs

Open **Patch SLAs** at `/sla` to see overdue hosts, advisories due in the
next 72 hours, the oldest outstanding advisory and compliance by environment.
Each deadline row represents one advisory on one host. Select a host to
inspect its packages or an advisory to see its impact across the fleet.

Expand **Fleet policy** to set deadlines from 1 to 3650 whole days. The
defaults are Critical 7, Important 14, Moderate 30 and Low 90. Changes apply
to the whole fleet even when a filter is active. The server stores them in
SQLite. Demo mode is read-only. No agent upgrade is needed.

The clock starts at the earliest complete observation of the advisory on
that host and OS version. An advisory is overdue at its deadline. Closing
it removes it from the list. If it returns on the same OS version, its
original first-seen date still applies.

A fresh, complete check with no missed deadlines or unrated findings
counts as within SLA. A host with pending updates can therefore meet its
SLA while still showing Pending in Fleet. Missing, stale, failed and
partial checks count as Unknown. Unknown severity has no deadline and
makes the host Unknown unless another advisory is already overdue.

The percentage divides hosts within SLA by all active hosts in scope,
including unknown hosts. Filter by group and environment, or select a
7, 30 or 90 day window. The daily breakdown uses the same UTC snapshots
as History. Current deadlines and tags apply across the selected period,
so editing them can change the historical percentages.

## Compliance history

Open **History** at `/history` for the last 7, 30 (default) or 90 UTC days.
Filter by group and environment, then use **Export CSV** to download the
daily counts and compliance rates. The same filters work on
`/history.csv?days=30&team=Apps&environment=Production`.

Each past day uses the last report received by the end of that UTC day.
Today reflects the current time. Delayed reports enter the chart on the
day they arrive. Both the observation and receipt must meet the configured
freshness window. A missing, stale, failed or partial latest check counts
as unknown, even when a previous complete check showed no pending updates.

Compliance is the percentage of all registered hosts in scope that had a
fresh, complete check with no pending advisories. A host enters the count
on its registration day. The rate is blank on days with no hosts. The
server stores only current group and environment tags, so retagging a host
changes which filtered views include its earlier reports.

The server reconstructs history from stored reports and creates a receipt
time index at startup. No new client or scheduled task is required. Fresh
demo databases include a month of synthetic daily checks.

## Host details

Select a host to review the Overview, Advisories, Packages, Repositories
and History tabs. Older clients remain supported. Missing facts display
as unknown. The Packages tab uses affected packages from the last complete
advisory snapshot. It also shows the installed package count when available.

Patch age measures days since the most recent successful DNF4 upgrade at
the time of collection. It does not establish when a security fix was applied.
The lifecycle warning starts 180 days before standard major-version
maintenance ends. Dates for [AlmaLinux](https://wiki.almalinux.org/release-notes/)
and [RHEL](https://access.redhat.com/support/policy/updates/errata) 8, 9 and 10
are maintained in `server/inventory.py`. Minor release support, subscriptions
and extended support contracts are outside this calculation.
[Rocky Linux](https://wiki.rockylinux.org/rocky/version/) 8–10 uses the EL
maintenance dates. [CentOS Stream](https://www.centos.org/centos-stream/)
9 and 10 use their shorter development windows. Fedora lifecycle dates
are left unknown. Fedora advisories link to Bodhi and Rocky advisories
link to the Rocky Linux errata portal.

Debian hosts use the [Debian LTS end dates](https://www.debian.org/releases/)
for 12 and 13. LTS applies to selected architectures and packages only.
Enroll these hosts with the single repository ID `debian-security` and
keep the Debian security archive enabled on the host.

Ubuntu 22.04, 24.04 and 26.04 LTS use `ubuntu-security`. The host view shows
[standard support](https://ubuntu.com/about/release-cycle) dates from Ubuntu's
`distro-info-data` package. Ubuntu Pro and ESM are outside this scope.

### Manage hosts in the dashboard

Sign in as admin and open **Manage hosts**. Enter a label and the required
repository IDs separated by commas. Select **Get registration token** and
copy the single-use token to the client's root-owned
`/etc/erratalens/registration.token` (mode 0600). It expires after 24 hours.

Choose **Revoke…** and confirm with **Revoke token** to invalidate reporting
and any unused registration token. Cancel leaves credentials unchanged. Use
**Archive** to remove a host from fleet totals, exports and current advisory
counts. Archiving alone still permits reporting. **Restore** returns the host
to the fleet without changing its credentials. Daily history preserves the
periods when the host was active. **Delete** permanently removes the host,
its credentials, tags and all report history after confirmation.
