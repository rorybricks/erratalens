# ErrataLens client

A scheduled, read-only Python collector. No remote command execution, patch installation or inbound network service.

## SLES and openSUSE Leap

Install the [signed SUSE RPM](../packaging/README.md#sles-and-opensuse-leap)
on SUSE Linux Enterprise Server or openSUSE Leap 15/16 with Zypper.
Use maintained releases and current Zypper packages. The patch-based
collector does not assess Tumbleweed snapshots.

```bash
sudo zypper lr -E
sudo erratalens-client --json --repo 'openSUSE:repo-oss'
```

Replace the example with the exact aliases of enabled repositories that
publish security patches. Repeat `--repo` for every required update channel.
Enroll with those same aliases. SLES requires explicit aliases for the
registered system and its modules. Unregistered SLES container repositories
may provide packages without patch metadata. Leap 16 defaults to
`openSUSE:repo-oss`. Leap 15 defaults to `repo-update`, `repo-sle-update`
and `repo-backports-update`. Adjust the scope for local mirrors and any
additional channels.

Each check refreshes metadata in a temporary cache using Zypper's configured
trust settings. Keep signature checks enabled and import trusted keys before
scheduling reports. The collector reads all patch states, including security
patches blocked by stack updates and locked patches marked unwanted. Missing
patch metadata, refresh errors or unknown security patch states prevent a
complete check. An available patch's reboot suggestion concerns a future
installation. The current reboot hint comes from `zypper needs-rebooting`.

The report includes vendor patch IDs, severity and referenced CVEs. Zypper's
patch list omits per-package mappings. Installed RPMs remain visible in local
JSON. Upgrade dates and latest installed kernel are unavailable for this adapter.

<a id="debian"></a>

## Debian and Ubuntu LTS

For Debian 12 (bookworm), 13 (trixie), Ubuntu 22.04 (jammy), 24.04 (noble)
or 26.04 (resolute), follow the [signed APT setup](../packaging/README.md#debian-and-ubuntu-lts).
For a local build run `make deb` and `sudo apt install ./dist/erratalens-client_*_all.deb`.
Configure the server URL and enroll with `ubuntu-security` on Ubuntu
or `debian-security` on Debian. The package
includes the same timer as EL and leaves it disabled until configured.

```bash
sudo apt update
sudo erratalens-client --json
```

Keep APT lists current using the system's normal refresh schedule. The client
reads the local APT indexes and never installs updates or refreshes lists.
It requires trusted security archive metadata for the matching release, checks
InRelease expiry and package-index hashes, and requires main coverage for
each installed architecture. Missing, invalid or expired lists prevent a
complete check. Keep signature verification enabled on your APT sources.

Ubuntu checks the matching `jammy-security`, `noble-security` or
`resolute-security` suite. Ubuntu normally omits `Valid-Until`, so the
client marks metadata stale after seven days or at an earlier explicit
expiry. Regular updates, proposed updates and Ubuntu Pro/ESM are excluded.

An update means a version in the checked security archive exceeds the
installed version according to dpkg. This includes held packages. It does
not resolve APT pins or simulate installation. Security fixes available only
through other archives are outside this scope.

### APT vendor advisories

When updates are pending, the collector downloads public advisory feeds over
HTTPS and matches them locally. Requests identify the feed or release only.
The collector never sends the package inventory to a vendor. Normalized
metadata is cached for 24 hours under `/var/cache/erratalens/` when writable.

- Debian uses the security tracker's [DSA](https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list)
  and [DLA](https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DLA/list)
  lists. Matches require the release and source package. The collector uses
  source versions so a binary rebuild alone cannot trigger a notice. These
  lists do not provide severity, so Debian reports `Unknown`.
- Ubuntu uses Canonical's [USN OVAL feeds](https://security-metadata.canonical.com/oval/).
  The release, source and binary must match a supported package criterion.
  The collector uses the binary version threshold from the notice. Runtime
  kernel tests and ESM criteria are excluded. High maps to Important and
  Medium to Moderate. Critical and Low retain their labels. Other values
  become Unknown.

A notice applies when the installed version is below the fixed version and
the available security update reaches it. One update can address multiple
notices. CVEs are references from the notice as a whole. A missing CVE list
does not establish that a package is unaffected.

If feeds are unavailable or no notice matches, the pending update stays
visible as `DEB:<source>` or `UBUNTU:<source>` with plus signs encoded as
underscores. Feed availability does not change APT repository coverage.
For offline operation, disable enrichment in `/etc/erratalens/client.conf`.
This skips both downloads and cached mappings.

```ini
[apt]
vendor_advisories = false
```

Patch age uses successfully configured upgrades in dpkg.log and dpkg.log.1.
Missing history leaves the date unknown. A present `/run/reboot-required`
sets the reboot hint to true. Its absence is inconclusive.

## Install on a disposable AlmaLinux VM first

```bash
sudo install -Dm755 client/erratalens-client.py /usr/bin/erratalens-client
sudo install -Dm600 client/client.conf /etc/erratalens/client.conf
sudo vim /etc/erratalens/client.conf
```

## Automatic enrollment

For a fleet, use the [Ansible deployment playbook](../ansible/README.md).
It issues and transfers a different one-time token for each new host,
registers the client, enables the timer and sends the first report.

For standalone installations, set the final HTTPS endpoint in
`/etc/erratalens/client.conf`. Provision a [single-use enrollment token](../docs/api.md#post-apiv1enrollments)
for that host in `/etc/erratalens/registration.token` (root-owned, mode
0600). Never bake a token or a registered state file into a machine image.

Starting with RPM 0.1.0-4, the first scheduled or manual upload registers
the host automatically. With the package installed, enable the timer to enroll
on its next hourly run. To report immediately, run the upload first.

```bash
sudo erratalens-client --upload
sudo systemctl enable --now erratalens-client.timer
sudo erratalens-client --status
```

The client saves the server-issued ID, repository scope and reporting
credential in `/var/lib/erratalens/state.json` (mode 0600) before collecting.
If reporting fails, subsequent uploads reuse that registration. The agent
removes the consumed token when writable. The systemd service mounts
`/etc` read-only, so remove the spent file after timer-based enrollment.
It cannot be reused. Missing, expired or rejected tokens prevent initial
registration. If the registration response is lost, revoke that enrollment
on the server before issuing a replacement.

Use `--register` to enroll without reporting. To decommission a host,
disable its timer, revoke it on the server, remove any staged registration
token and then run `sudo erratalens-client --unregister` locally.
Local unregister alone does not revoke credentials.

To inspect locally with no server, run `sudo erratalens-client --json --repo baseos --repo appstream --repo extras` (replace IDs with the intended scope). Output includes local package inventory for review; installed RPM upload is disabled unless explicitly enabled. An unsupported or unrecognized collection result never implies that the system is clean.

<a id="dnf"></a>
## Fedora, CentOS Stream and Rocky Linux

| Distribution | Collector | Default repository IDs |
| --- | --- | --- |
| Fedora 42+ | DNF5 with advisory JSON | `updates` |
| CentOS Stream 9 and 10 | DNF4 | `baseos`, `appstream` |
| Rocky Linux 8, 9 and 10 | DNF4 | `baseos`, `appstream` |

Use maintained releases and the [signed noarch RPM](../packaging/README.md#client-installation)
on Fedora, Rocky Linux 9/10 and CentOS Stream 9/10. For Rocky 8 use the
manual Python installation above. Test before enrolling.

```bash
sudo erratalens-client --json
# Compare on Fedora
sudo dnf5 --repo=updates advisory list --available --security --json
# Compare on Rocky Linux or CentOS Stream
sudo dnf --repo=baseos --repo=appstream updateinfo list --available --security
```

Enroll with the same repository IDs. Use repeated `--repo` options for a
local preview of a custom scope. Add third-party repositories explicitly
when they publish security advisories. Fedora release media and EL Extras
are outside these defaults. DNF5 upgrade history is unavailable.
Fedora CVEs come from explicit CVE references and CVE IDs in linked
Bugzilla titles. Advisories without those references can have an empty CVE list.

CentOS Stream often ships packages without updateinfo. The agent still
reports inventory and flags each affected repository as
`no_advisory_metadata`. Compliance remains Unknown. Use a trusted mirror
with matching updateinfo to obtain advisory coverage. Legacy CentOS Linux
and Fedora Rawhide are outside the supported scope.

### Metadata checks

For each explicit repository, the collector uses DNF's available security advisory list, refreshes metadata in an isolated temporary cache, disables skip-if-unavailable for that repo, and checks for updateinfo metadata and its checksum. It reads matching CVE references from XML (gzip/xz/bzip2/zstd/plain XML). Unrecognized output, unsupported compression, missing metadata, warnings or errors are not complete coverage. This is deliberately conservative; repository/cache layout and DNF versions have not yet been verified on live AlmaLinux 8/9/10. Compare output to DNF on a disposable VM before enabling the timer; do not broaden coverage based on package names or unrelated upstream versions.

The upload exit code is 0 for successful complete reporting, 2 for incomplete/failed coverage (report still stored on the server), and 1 for configuration or transport failure.

## Timer and RPM

After verifying the actual collection and server round trip, optionally install:

```bash
sudo install -Dm644 client/systemd/erratalens-client.service /etc/systemd/system/erratalens-client.service
sudo install -Dm644 client/systemd/erratalens-client.timer /etc/systemd/system/erratalens-client.timer
sudo systemctl daemon-reload
sudo systemctl enable --now erratalens-client.timer
```

`journalctl -u erratalens-client.service` shows collection result without raw DNF output or credentials.

Run `make rpm` at the repository root to build and install-test the client inside AlmaLinux 9. The package includes both systemd units and leaves the timer disabled. Skip the manual installation commands when using the RPM. Validate collection on a disposable VM before enabling the timer.

References: [DNF config](https://dnf.readthedocs.io/en/stable/conf_ref.html), [AlmaLinux errata](https://almalinux.org/wiki/documentation/errata.html).

### Reboot hint

Upgrade the server first. Starting with RPM release 0.1.0-2, the agent runs
`needs-restarting -r` on supported hosts when available (provided by
`dnf-utils` on EL9). It reports only recognized positive or negative results.
Missing utilities and ambiguous errors leave reboot status unknown.

From 0.1.0-3, inspect the local JSON preview with:

```bash
sudo erratalens-client --json | jq '.report.reboot_required'
```

The field is always present in the preview. It is `true` when a reboot is
required, `false` when explicitly cleared, or `null` when unknown. If the
standalone command is missing, the client tries `dnf needs-restarting -r`.
For a null result, check the plugin with `sudo dnf needs-restarting -r`
and install `dnf-plugins-core` if needed. Uploads omit unknown hints to
remain compatible with the v1 API.

## Host inventory

Upgrade the server first. Starting with RPM 0.1.0-5, the agent includes
logical CPUs, memory, root filesystem usage, virtualization, uptime,
SELinux, installed RPM count, latest installed kernel-core and last DNF4
upgrade when available. Edit `/etc/erratalens/client.conf` to change these
defaults, including on hosts with an existing configuration.

```ini
[inventory]
enabled = true
include_network = false
include_rpms = false
```

Set `include_network = true` to report the hostname and up to 32 global-scope
IPv4 and IPv6 addresses, including private LAN addresses. Set `enabled = false`
to omit the inventory object entirely. The existing OS, architecture,
running kernel, reboot hint and advisory fields are independent of this
setting. Inspect the next report locally with
`sudo erratalens-client --json | jq .report.inventory`.

Inventory probes are best effort. Missing utilities or unsupported DNF
history formats leave fields unknown. A kernel difference alone does not
set the reboot indicator.

## Installed RPM reporting

Upgrade the server first, then install RPM release 0.1.0-11 or later.
In `/etc/erratalens/client.conf`, set `include_rpms = true` under the existing
`[inventory]` section with `enabled = true`. The next scheduled report
includes RPM names, epochs, versions, releases and architectures. Run
`sudo erratalens-client --upload` to send a report immediately.

The setting defaults to false. It applies to RPM systems, including SUSE,
and leaves APT collection unchanged. Inventory excludes GPG keys.
If the RPM query fails or the full list would exceed the report limits,
the collector omits it and continues sending repository results. Older
reports and backups retain previously submitted inventories. See the
[server guide](../server/README.md#rpm-vendor-assessment) for channel setup.

## Health Advisor

Upgrade the server first. To enable additional read-only checks, edit
the existing `[inventory]` section of the client configuration.

```ini
[inventory]
enabled = true
include_health = true
# Optional local PEM file
health_certificate = /etc/pki/tls/certs/site.pem
```

Health probes default to off. They report root inode use, failed systemd
service count, installed firewalld activity, time synchronization, system
crypto policy, SSH defaults and optionally the certificate expiry time.
Only summary values leave the host. Missing tools, permissions or a missing
certificate path leave the corresponding checks unknown. The certificate
check reads one local file and does not probe a network endpoint.

`sshd -T` describes global defaults. Per-connection Match rules can differ.
Root login includes key-only access. Check for alternative firewall software
before changing firewalld.
