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

Put Caddy or another trusted HTTPS reverse proxy in front before accessing from other machines. Do not send Basic credentials or bearer tokens over HTTP. Keep the server port loopback-bound. In development mode, the Flask dev server is local only.

## Dashboard accounts

Sign in over HTTPS using `admin` and `ERRATALENS_ADMIN_PASSWORD`. This built-in
account remains available for recovery. To rotate its password, update the
environment variable and restart the service. This invalidates browser cookies.
User management is unavailable in demo mode.

Open **Users → Add user**. Choose a username of up to 48 characters beginning
with a letter and containing ASCII letters, numbers, dots, underscores or
hyphens. Names are stored in lowercase. Set a unique password of 16–256
characters and share it privately. Select the username in the navigation
bar to change your own named account password.

- **Read-only** (default) can view the entire fleet, host details, advisories,
  history and patch SLAs, download reports and configure browser notifications.
- **Administrator** also manages hosts, tags, enrollments, SLA policy,
  backups and other named accounts, including other administrators.

Under **Users**, change a role, reset a password, disable access temporarily,
re-enable a user or delete an account. Administrators cannot remove or change
their own role or disable themselves. **Account activity** shows the last 50
account changes, including who made them. Deleting a user keeps this history.

Browser sessions use secure cookies and expire after 12 hours. **Sign out**
ends the current session. Find it at the bottom of the desktop sidebar
(exit icon when collapsed) or beside the menu on mobile. Browser requests
use the ErrataLens sign-in form even when the browser sends cached Basic
credentials. If a reverse proxy also requires authentication, its login
is managed separately. Changing a password or role, disabling an account
or deleting it revokes all its sessions. HTTP Basic remains available to
automation and the enrollment API. For dashboard scripts, omit browser
fetch metadata and use the default curl Accept header (`*/*`). Apply rate limits at the HTTPS
proxy, especially for sign-in and HTTP Basic requests.

## Enroll one agent

Use the [admin enrollment API](../docs/api.md#post-apiv1enrollments)
from a trusted provisioning system to issue a one-time token over HTTPS.
The [Ansible collection](../ansible/README.md) handles this exchange
automatically. Never put the dashboard password on an agent.

For manual administration the server CLI remains available:

```bash
flask --app app create-enrollment --label 'Lab VM' --repo baseos --repo appstream --repo extras
```

Adjust repository IDs to the intended checked repositories on your host; confirm with DNF. The command displays the random host ID and a registration token once, valid 24 hours by default. Keep the token out of Git and logs; securely transfer it into `/etc/erratalens/registration.token` (mode 0600) on that machine. The agent exchanges it for a distinct report credential and receives the checked repo list. Reuse is rejected. Registration omits machine IDs and installed packages. RPM inventory in reports requires explicit opt-in.

To disable an existing or pending enrollment:

```bash
flask --app app revoke HOST_ID
```

Historical findings are retained. The agent's local unregister command does not revoke the server token. For exceptional manual setup, `enroll --host-id ... --label ... --repo ...` creates a report-token-only enrollment; `rotate-token HOST_ID` replaces its bearer token (manual update of client state required). If registration's response is lost, revoke the affected ID and create a fresh enrollment. Never commit actual credentials or inventory.

## Container deployment template

Supported Linux server platforms are AMD64 (`x86_64`) and ARM64
(`aarch64`), including Raspberry Pi systems running a 64-bit OS. The
standard GHCR tags, Ansible server role and Quadlet work on both. Server
and client architectures can differ. To pull the published image and
check the selected platform, run these commands on the server.

```bash
podman pull ghcr.io/rorybricks/erratalens:latest
podman image inspect --format '{{.Os}}/{{.Architecture}}' ghcr.io/rorybricks/erratalens:latest
```

For offline installs, choose the [CI bundle](../README.md#build-and-install)
for the destination architecture. When moving a deployment across
architectures, migrate the data using [Backup & restore](#move-the-server-to-another-host)
and load the matching server image on the new host.

For a native build from the repository root, use the commands below.
Docker users can also run `make container quadlet` on either architecture.
For an ARM64 cross-build, `make container quadlet PLATFORM=linux/arm64`
requires a Docker builder with ARM64 execution support.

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

## Move the server to another host

The server keeps its data in SQLite on the `erratalens-data` volume. The
container image and CSV reports alone cannot restore the fleet. Use one
**.elbackup** file to carry active and archived hosts, repository scopes,
tags, reports, inventory, advisory history, SLA policy, registration and
reporting token hashes, revocations and form replay protection.

### Using the web interface

1. Start a new server with a **fresh volume** and the same release. Set
   `ERRATALENS_ADMIN_PASSWORD` and configure HTTPS separately. Keep the
   destination isolated from reporting traffic during import.
2. On the old server, open **Manage hosts → Backup & restore → Download
   backup**. A live export takes a consistent snapshot including committed
   WAL changes. For the final move, pause agent uploads, Ansible collection,
   enrollment and admin edits before exporting. Changes after the snapshot
   will stay on the old host.
3. On the new server, open **Manage hosts → Backup & restore**, select the
   trusted file, confirm and choose **Import backup**. Import checks the
   format and SHA-256 checksum and restores in one transaction. It refuses
   to merge or overwrite data, including an existing policy. A failed
   restore leaves the database unchanged.
4. Compare host and report counts, tags, history and policy on the two
   servers. Stop the old service, point the existing HTTPS address at the
   new host and resume uploads. Confirm a fresh report arrives. Keep the
   original volume offline until verification is complete. A rollback to
   the old snapshot loses later writes and can undo token revocations.

Keep the same server URL and trusted TLS identity. Agents store the URL
and their own credentials locally. The Ansible controller also keeps its
own state. Preserve these files to keep existing registrations working.
Version 5 backups include OpenSCAP assessments. Version 4 backups still
import with Advisor reviews and no compliance assessments. Copy custom rule files separately.
Versions 1–3 still import without reviews. Version 3 added support for host exposure overrides, named users, salted
password hashes, roles, enabled status and account history. Version 2
imports keep accounts and default to risk file exposure settings. The
downloaded intelligence cache is rebuilt by the next synchronization. Restore before creating users on the
destination. Version 1 backups still import without named accounts.
The backup excludes browser sessions, the built-in admin password, proxy configuration, TLS keys,
Quadlet, environment file and client or controller files.

### Container commands

For large databases use the CLI. The web import request limit is 512 MiB
including multipart overhead. Reverse proxies may have smaller limits,
and long requests may time out. Web export also needs temporary disk space
for the snapshot. Run these commands as the account that owns the container.
For Docker, substitute `docker` for `podman`. Do not allocate a TTY.

On the source host, write a private file and transfer it over SSH. Replace
`new-host` with the destination.

```bash
set -eu
umask 077
file="erratalens-$(date -u +%Y%m%d-%H%M%S).elbackup"
podman exec erratalens flask --app app export-backup > "$file"
scp -p "$file" new-host:~/
```

If the source image already includes Patch SLAs but predates the backup
commands, run this alternative export from this repository's root on the
old host. It opens the running container's database read-only.

```bash
umask 077
podman exec -i erratalens python - < server/backup.py > migration.elbackup
```

On the destination host, start the new container with an empty volume
and replace the filename below with the transferred file.

```bash
podman exec -i erratalens flask --app app import-backup < migration.elbackup
```

Backups are **unencrypted** and contain sensitive inventory and credential
hashes. Use encrypted storage and transfer, and restore only files you
trust. The checksum detects accidental damage. It cannot authenticate the
source. Backup and restore are disabled in the web and CLI demo modes.

## Reporting behavior

- Last attempted report and last complete snapshot are independent.
- Explicit repository scope is configured at enrollment. A claimed complete report is downgraded if any required repo is missing, skipped, stale, failed or without advisory metadata.
- Duplicate advisory IDs are merged per host; duplicates/out-of-order reports cannot overwrite newer observations.
- A complete empty report clears prior findings and states that no pending advisories were found in checked repositories. A partial/failed refresh never clears prior findings.
- Stale observation or receipt time (24h default) is shown without erasing findings.
- Running kernel is inventory only, not a reboot signal.

SQLite uses WAL. Use the [migration backup](#move-the-server-to-another-host) instead of copying the active main database file alone. Automatic backup, report retention, rate limiting, and real deployment hardening are not yet implemented. Use for development on a trusted network only.

Read [the API contract](../docs/api.md) and [agent instructions](../client/README.md). Original starter portions retain the MIT notice linked at repository root; new contributions are Apache-2.0.

## Fleet overview

Open a host to assign its group and environment. Clear either field to remove
the tag. Tags live in SQLite and stay in place when a host uploads a new report.

Group and environment set the scope of the summary cards. Select the seven-day
compliance chart to open **History** with the same scope. Days without hosts
appear as gaps. Select a severity bar or host action to see the hosts behind
that count. These shortcuts retain group and environment and replace other
table filters.

**Next deadline** uses the earliest rated advisory deadline on each host.
**Overdue** includes hosts at or past that deadline. **Due within 72h**
covers the next three days and excludes already overdue hosts. **On track**
means the earliest deadline is further away. **Unrated** means pending
advisories have no known deadline. **Clear** means no pending advisories.
Stale, missing, partial and failed checks show **Unknown**. See **Patch SLAs**
for individual advisory deadlines.

Filter by operating system and version or sort hosts by severity counts,
total advisories, earliest deadline or oldest complete check (never first).
The table shows up to 25 hosts per page. Bookmark the URL to reuse a view.
CSV and PDF exports cover all matching hosts in the selected order. The
CSV appends `Host deadline status` and `Next host deadline UTC` to each row.
These apply to the host even when the search selects just one advisory.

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

## RPM vendor assessment

Use this check when an internal mirror might lag its upstream. A repository
check can report zero updates even though a vendor has published fixes.

1. Upgrade the server. The container includes native RPM comparison support.
   For a manual installation install the OS `rpm` package (including
   `librpmio`) and update the Python environment from `requirements.txt`.
2. Enable [agent RPM inventory](../client/README.md#installed-rpm-reporting)
   or [Ansible collection](../ansible/README.md#server-side-rpm-assessment).
   Only opt in where policy permits storing full software inventories in
   report history and backups. Plan for the additional database growth.
3. After the first upload select **Intelligence → Refresh feeds** or wait
   for the daily sync. The server downloads RPM-MD security updateinfo and
   checks the compressed file against the SHA-2 checksum in `repomd.xml`.
   Bulk requests reveal the selected product, release and architecture.
   The server sends no package list or host identifiers to vendors.
4. Open **Fleet → RPM vendor assessment** or select a host. Each row
   identifies an advisory, package, architecture, installed and fixed EVR,
   vendor severity and CVEs. Matched CVEs participate in the existing
   CVSS, KEV and EPSS synchronization.

### Choosing trusted channels

| Platform | Default reference repositories |
| --- | --- |
| AlmaLinux and Rocky Linux 8–10 | Current major-release BaseOS and AppStream |
| Oracle Linux 8–10 | BaseOS Latest and AppStream |
| Fedora 42+ | Release updates on the Fedora download server |
| RHEL, SLES, openSUSE, CentOS Stream and pinned channels | Configure matching RPM-MD sources explicitly |

The public defaults use `repo.almalinux.org`, `dl.rockylinux.org`,
`yum.oracle.com` and `dl.fedoraproject.org`. Availability depends on release
lifecycle and architecture. Third-party repositories, Oracle UEK and
subscription-only channels require separate coverage.

Set `ERRATALENS_RPM_SOURCES` to a trusted JSON configuration file and
restart the server to replace defaults for selected platforms. Keys use
`os_id/os_version/arch`. The exact version wins over the major version.
Include all relevant channels. An empty list disables that platform.
Values are HTTPS repository roots containing `repodata/repomd.xml` or
absolute paths to trusted XML updateinfo files (plain, gzip, xz, bzip2
or Zstandard). For example, an administrator could stage metadata from
entitled RHEL 9.4 EUS channels and an SLES subscription on a trusted system.

```json
{
  "rhel/9.4/x86_64": ["/metadata/rhel94-baseos.xml.gz", "/metadata/rhel94-appstream.xml.gz"],
  "sles/15.6/x86_64": ["/metadata/sles15sp6.xml.gz"],
  "rocky/9/x86_64": ["https://updates.example.org/rocky/9/BaseOS/x86_64/os", "https://updates.example.org/rocky/9/AppStream/x86_64/os"]
}
```

Mount the configuration and files read-only, readable by container UID
10001. Use an independent, authoritative channel matching the product and
support lifecycle. Pointing at the same lagging mirror defeats the check.
Verify the provenance and freshness of staged files separately. The server
uses HTTPS trust and checksums for remote metadata. It does not validate
repository GPG signatures. For offline use set `ERRATALENS_FEEDS=0` and
run `podman exec erratalens flask --app app sync-rpm` after staging files.
The CLI refreshes active inventory channels and skips HTTPS when offline.
The vendor cache is rebuilt separately after a backup restore.

### Interpreting results

The comparison uses native RPM epoch, version and release ordering, including
vendor backports. It compares the highest installed build for each exact
name and architecture. Older parallel kernels and running kernel status are
outside this check. Modular entries are excluded when identified. Matching
does not establish the provenance of third-party rebuilds.

- **Reported** means the host reported the same advisory ID. **CVEs reported**
  means all referenced CVEs appeared elsewhere in the host report.
- **Potential gap** means neither match occurred in a complete repository
  check. Check mirror synchronization, enabled channels, exclusions and
  version locks. Confirm repository contents separately. Counts are per
  package, architecture, advisory and fixed build.
- A fresh inventory can reveal missing fixes even after a failed or partial
  repository check. Gap counts then remain unknown. Missing or stale
  inventory cannot establish a clean result. A failed channel or a cache
  last checked more than 48 hours ago makes results provisional.
- **No matches** only describes the checked metadata. Fleet compliance,
  patch risk and deadlines continue to measure reported repository findings.
  Vendor comparisons are independent and use the latest inventory.

## Risk dashboard

Open **Risk** at `/risk` to review 7, 30 or 90 days. Filter by group or
environment. Administrators and read-only users can download the same
view using **Export CSV** or **Export PDF**. For example, use
`/risk.csv?days=7&environment=Production`. The CSV groups rows by the
`Section` column. A blank average means no host could be scored.

Each daily average includes fresh complete checks, including zero scores.
The chart leaves a gap when no host qualifies. Each past day uses the last
report available by the end of that UTC day. Today uses the latest report.
The server recalculates past scores with the current intelligence cache,
exposure settings, tags and SLA policy. It evaluates deadlines as of each
day. Changes to these inputs can revise the entire curve. The database
does not retain previous feed versions.

- Select a band to open Fleet or a host to inspect its score.
- The highest-risk table ranks up to ten hosts with pending advisories.
  Internet-facing hosts appear in the critical list if a vendor rates an
  advisory Critical or a linked CVE has a CVSS base score of at least 9.
- Known exploitation includes CISA KEV and local entries. The EPSS table
  ranks up to ten distinct CVEs by 30-day exploitation probability.
  Repeated occurrences of the same CVE count once per host in both tables.
- CVE changes compare the first and last day. A host needs a fresh complete
  report on both dates with matching OS, version, architecture and repositories.
  Each host and CVE pair counts once. Resolved means the CVE disappeared
  from reported findings. Changes in vendor mapping can also cause that.
- OS, group and environment tables show current coverage and average risk.
  High or critical counts include scores of 40 or more.

## Patch risk

On **Fleet**, select **Highest risk** or filter by **Risk band**. Open a score
for its breakdown. This local 0–100 scale helps prioritize patch work within
the repositories checked. It does not estimate breach probability. Search
and severity filters leave the whole host score intact. Fleet CSV appends
`Host risk score` and `Host risk band`. The PDF includes both per host.

A fresh complete check with no pending advisories scores **0 · Clear**.
Missing, stale, failed and partial checks show **Unknown**, have a blank CSV
score and sort after scored hosts. Review these under **Check reporting**.

For pending advisories, add the following points and cap the result at 100.

| Factor | Points |
| --- | --- |
| Base | Highest vendor weight (Critical 60, Important 40, Moderate 20, unrated 20, Low 5) or highest matched CVSS × 6 rounded to an integer, whichever is higher |
| Advisory volume | 2 per additional distinct advisory, at most 10 |
| Earliest rated deadline | 10 if overdue or 5 if due within 72 hours |
| Exploitation | 20 once for any KEV match, otherwise 10 × highest EPSS probability rounded to an integer |
| Internet exposure | 10 once if the host ID is listed |

Bands are Low (1–19), Medium (20–39), High (40–69) and Critical (70–100).
For example, a host with one Critical and four other advisories, including
an overdue patch, scores 60 + 8 + 10 = **78 · Critical**.

### Vulnerability intelligence

On the standard Gunicorn `wsgi:app` deployment and in the container, a
background worker checks every five minutes and refreshes once per 24
hours. The first run starts at startup if eligible CVEs are present.
The shared SQLite database coordinates workers. Demo mode never downloads
feeds. Administrators can open **Intelligence** to see last successful
sync times in UTC, cached match counts and errors. Select **Refresh feeds**
to start an asynchronous update, then **Check status**. Reload Fleet or a
host to see recalculated scores. No new agent report is needed.

The server downloads public bulk files over HTTPS. It sends no individual
CVE lists, host IDs, addresses or credentials. Only the years needed for
NVD files are visible in request paths. Allow outbound HTTPS to the sources
below and their download redirects. Annual NVD files can use substantial
bandwidth on fleets spanning many years.

- [NVD](https://nvd.nist.gov/vuln/data-feeds) annual JSON 2.0 files from
  `nvd.nist.gov` supply CVSS base scores. The newest available metric
  version takes precedence, with a primary rating preferred.
- [CISA KEV](https://github.com/cisagov/kev-data) via `raw.githubusercontent.com`
  lists vulnerabilities known to have been exploited.
- [FIRST EPSS](https://www.first.org/epss/) via `epss.cyentia.com` estimates
  exploitation in the next 30 days. A 0.8 probability adds 8 points when
  there is no known exploitation. The host page shows the highest match.

The worker matches CVEs from 1999 through the current year in the latest
complete reports on active hosts. It stores matching values in SQLite.
Each source updates independently. A failed download keeps the last good
values. New CVEs may have no matches until the next successful refresh.
Missing data adds no points. Cached values remain in use even when stale.
For offline operation set `ERRATALENS_FEEDS=0` and restart the server to
disable both automatic and manual downloads.

Administrators can open a host, expand **Edit group, environment and exposure**
and set **Internet-facing** to **Yes** or **No**. This overrides the local
file. Select **Use risk file** to remove the override. No automatic exposure
detection is performed.

### Optional risk data

Local CVSS scores override NVD values for matching CVEs. Local known
exploitation entries supplement CISA KEV. Set `ERRATALENS_RISK_FILE`
to a trusted UTF-8 JSON file on the server. All three fields are optional.
Replace these synthetic examples with your own data.

```json
{
  "cvss": {"CVE-2099-0010": 9.8},
  "known_exploited": ["CVE-2099-0010"],
  "exposed_hosts": ["demo-web"]
}
```

Use numeric CVSS base scores from 0 to 10, known exploited CVE IDs from
a trusted source such as the CISA KEV catalog, and exact internet-facing
host IDs. Missing entries provide no extra points and leave those signals
unassessed. A match indicates known exploitation of the vulnerability.
It does not establish that the host was compromised.

For a container, mount the file read-only and use its path inside the
container. Keep it readable by UID 10001. Maintain the file separately
from database backups and restart the service after changes. A missing
configured file or invalid data prevents startup. No agent update is required.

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

## Browser notifications

Open **Notifications** on the dashboard in a desktop browser over HTTPS
or localhost. Choose categories, select **Enable notifications** and allow
the browser permission prompt. Use **Send test** to check delivery. If the
browser blocked permission, allow notifications for this site in its
settings and reload. Check the operating system's notification settings
and focus mode if a test doesn't appear.

Alerts cover all active hosts, regardless of dashboard filters.

- Critical findings and SLA deadlines use fresh, complete reports. The
  warning window is 72 hours. Reaching the deadline triggers an overdue
  alert, with no recovery for the earlier warning.
- Missing reports use the same 24-hour freshness window as the dashboard.
  Newly enrolled hosts get 24 hours to send their first report.
- Failed or partial checks trigger a collection alert. Reboot alerts
  require an explicit positive reboot hint on a fresh report.
- Recoveries are optional. A stale or incomplete check cannot clear a
  previous critical finding. An absent reboot hint cannot clear a reboot
  alert. Archiving or deleting a host silently removes it from monitoring.

Enabling or saving preferences establishes a baseline. The page lists
current alerts as of page load. Choose **Refresh list** for a new view.
Keep at least one signed-in ErrataLens tab open. Tabs coordinate through
Web Locks to check the authenticated `/notifications.json` endpoint about
once per minute. Alerts summarize changes since the last successful check.
Browsers can suspend background tabs, so transient changes between checks
may be missed. This feature does not use a push service or deliver alerts
when the browser is closed.

Settings and the last snapshot are local to this browser profile and site.
The snapshot uses hashed identifiers. System notifications show category
counts only. Select **Turn off** to remove the saved snapshot and preferences
from this browser. You can also revoke browser permission. The feature needs
JavaScript, local storage, Web Locks and desktop Notification support.
Mobile browsers that require service workers may not deliver notifications.
All other dashboards remain usable without JavaScript.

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

## Health Advisor

Open **Health Advisor** at `/advisor` or follow the link from a host.
Filter by host, severity or review status. The counters cover all active
hosts. Expand a finding for its evidence, impact, recommended action and
first and last observations. The Advisor never executes remediation.

The [14 built-in checks](advisor.yaml) use the latest report. Missing
facts and stale reports appear under **Check coverage** as unknown.
A partial or failed scan can still provide inventory. The repository
check flags any incomplete report, so inspect its details for the cause.
A kernel difference alone does not establish a pending security update.
See the [optional probes](../client/README.md#health-advisor) for SSH,
time, services, certificates and other local checks.

Viewers can read findings. Administrators can acknowledge an issue or
grant an exception for 1–365 days with a reason. Both remain visible
with the reviewer's name. Reopen manually to clear a review. Exceptions
expire automatically. Reviews apply to one host and rule revision until
a passing observation ends the episode. Missing data does not end it.
The server derives earlier matches from retained reports.

To add local checks, mount a trusted YAML file read-only, set
`ERRATALENS_ADVISOR_RULES` to its path inside the server and restart.
For example, to flag hosts up for at least 180 days, use this file.

```yaml
- id: long-uptime
  title: Review long-running hosts
  severity: Low
  fact: uptime_seconds
  op: gte
  value: 15552000
  impact: A new kernel may still be waiting for a reboot.
  remediation: Compare running and installed kernels before scheduling downtime.
```

Supply up to 100 rules. IDs must be unique across both files, start with
a lowercase letter and use only lowercase letters, digits and hyphens
(up to 64 characters). Use Critical, High, Medium or Low. Invalid rules
prevent startup. All facts accept `eq` and `ne`. Integers also accept
`lt`, `lte`, `gt` and `gte`.

| Type | Facts |
| --- | --- |
| Integer | `root_used_percent`, `root_inode_percent`, `failed_services`, `certificate_days`, `support_days`, `patch_age` (days), `uptime_seconds`, `memory_bytes`, `cpu_count`, `package_count` |
| Boolean | `kernel_mismatch`, `reboot_required`, `repository_complete`, `firewalld_active`, `ssh_root_login`, `ssh_password_auth`, `time_synced` |
| Text | `selinux`, `crypto_policy`, `virtualization`, `os_id`, `os_version` (quote numeric versions) |

## OpenSCAP compliance dashboard

Open **Security → Compliance** at `/compliance`. Viewers and administrators
can see every active host, including those with no patch or OpenSCAP
reports. Archived hosts are excluded. Use the separate
[Ansible role](../ansible/README.md#openscap-compliance) to submit assessments.

The cards count all active hosts by their most recent assessment across
profiles. Results use observation time, with the last submission winning
a tie. The dashboard preserves the OpenSCAP score when available. It
does not apply a score threshold or change the Fleet patch status.

| Last result | Meaning |
| --- | --- |
| Failed | At least one rule failed, even if other checks were unresolved. |
| Incomplete | No failures, but at least one error, unknown or unchecked rule, or no passing rules. |
| Never scanned | The server has received no assessment for this host. |
| Passed | At least one passing rule, no failures and no unresolved rules. |

Select a card to filter hosts. Search by label or host ID and filter by
team, environment, profile, result and scan age. The seven-day marker
highlights older scans and leaves their last result intact. Check the
timestamp before relying on an assessment.

The five most common failed rules count distinct matching hosts per
rule ID. Select a rule to see affected hosts. Select an assessed host
to open its **Compliance** tab. **Reset** clears all filters.
