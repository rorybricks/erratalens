# ErrataLens

A lightweight, self-hosted dashboard for pending Linux security advisories and collection health.

## Screenshots

The [local demo](#quick-local-demo) shows four fictional hosts. The [fleet overview](server/README.md#fleet-overview) shows seven days of compliance and links to hosts with overdue patches, upcoming deadlines, reporting problems or pending reboots.

Sort by **Highest risk** to prioritize hosts. Select a score to see its
[patch risk breakdown](server/README.md#patch-risk), including CVSS, known
exploitation, EPSS and internet exposure. The server downloads
[bulk vulnerability feeds](server/README.md#vulnerability-intelligence)
daily by default. Set `ERRATALENS_FEEDS=0` for offline deployments.

[![Fleet overview showing one compliant host, one with pending updates and two with unknown compliance](docs/screenshots/fleet.png)](docs/screenshots/fleet.png)

Open **[Health Advisor](server/README.md#health-advisor)** in the collapsible sidebar to review system health, see which checks lack evidence and track exceptions. Expand a finding to see the reported value, impact and recommended action.

[![Health Advisor showing disk usage and recommended actions for the database host](docs/screenshots/advisor.png)](docs/screenshots/advisor.png)

Open **[Compliance](server/README.md#openscap-compliance-dashboard)** to review the latest OpenSCAP assessment for each active host, find unscanned hosts and see which rules fail most often. Select a host for its rule results.

[![OpenSCAP compliance dashboard showing four hosts and common failed rules](docs/screenshots/compliance.png)](docs/screenshots/compliance.png)

Open **Risk** to [compare risk over time](server/README.md#risk-dashboard),
review the highest-risk hosts and track new and resolved CVEs. The demo
uses synthetic vulnerability intelligence and exposure settings.

[![Risk dashboard with a 30-day trend, current risk distribution and vulnerability rankings](docs/screenshots/risk.png)](docs/screenshots/risk.png)

Open **Advisories** to [search across the fleet](server/README.md#advisory-explorer) by CVE, advisory ID or package. Expand a match to see which hosts reported it, then export the filtered results as CSV.

[![Advisory explorer showing three hosts with the same critical advisory and two checks to revisit](docs/screenshots/explorer.png)](docs/screenshots/explorer.png)

Open **History** to [track compliance](server/README.md#compliance-history) over 7, 30 or 90 days. Compare the compliance rate with the number of hosts reporting pending updates or missing reliable checks.

[![Thirty days of demo compliance rates and daily counts of compliant, pending and unknown hosts](docs/screenshots/history.png)](docs/screenshots/history.png)

Open **[Patch SLAs](server/README.md#patch-slas)** to set remediation deadlines by severity, identify overdue hosts and compare SLA compliance across environments.

[![Patch SLAs with a daily trend, environment comparison and upcoming deadlines](docs/screenshots/sla.png)](docs/screenshots/sla.png)

Open **[Notifications](server/README.md#browser-notifications)** to enable desktop alerts for critical advisories, patch deadlines, missing reports, failed checks, reboot requirements and recoveries. Keep a dashboard tab open over HTTPS or localhost.

Select a host to inspect its inventory and pending advisories. Click either screenshot to view it at full size.

| Host overview | Pending advisories |
| --- | --- |
| [![Web VM inventory showing a kernel mismatch and required reboot](docs/screenshots/host.png)](docs/screenshots/host.png) | [![Web VM advisories with vendor severity, affected packages and CVE IDs](docs/screenshots/advisories.png)](docs/screenshots/advisories.png) |

## Status — v0.1.0 development

The Flask/SQLite server and Python agent share a versioned report API.
The synthetic demo runs without a managed Linux host. The DNF collector
targets AlmaLinux, RHEL, Oracle Linux and Rocky Linux 8–10, CentOS Stream 9–10 and
Fedora 42+ with DNF5. See [DNF setup and repository defaults](client/README.md#dnf).
CentOS Stream mirrors often omit security metadata. These checks show
**Unknown** until the required repositories publish advisory data.

ErrataLens reports **pending vendor security advisories in checked repositories**. It is not a comprehensive vulnerability scanner, does not install patches or reboot hosts, and never treats failed or incomplete collection as proof a host is secure.

For hosts behind internal mirrors, enable the optional
[server-side RPM vendor assessment](server/README.md#rpm-vendor-assessment).
Open **Fleet → RPM vendor assessment** to find missing security fixes even
when a host reports no available updates.

| Component | Location |
|---|---|
| Server, templates, Containerfile | [server/](server/) |
| Standard-library Python client, systemd, RPM spec | [client/](client/) |
| API contract | [docs/api.md](docs/api.md) |
| Regression and synthetic integration tests | [tests/](tests/) |

## SUSE Linux Enterprise Server and openSUSE Leap

Install the [signed SUSE RPM](packaging/README.md#sles-and-opensuse-leap)
or use the [Ansible collection](ansible/README.md). The [Zypper adapter](client/README.md#sles-and-opensuse-leap)
checks security patches on SLES and Leap 15/16. Enroll SLES with the exact
update repository aliases from `zypper lr -E`.

## Debian 12 and 13 and Ubuntu 22.04, 24.04 and 26.04 LTS

Install the client through the [signed APT repository](packaging/README.md#debian-and-ubuntu-lts)
or use the [agentless Ansible role](ansible/README.md#agentless-collection).

Run the separate [OpenSCAP compliance role](ansible/README.md#openscap-compliance)
on its own schedule. The host's **Compliance** tab shows the latest score and rule results.
Enroll with `ubuntu-security` on Ubuntu or `debian-security` on Debian.
The [APT checks](client/README.md#debian-and-ubuntu-lts)
use local security indexes and [vendor notices](client/README.md#apt-vendor-advisories)
to report Debian DSA/DLA and Ubuntu USN identifiers and referenced CVEs.
Updates without a match remain visible under their source package.

## Automatic agent enrollment

The [Ansible playbook](ansible/README.md) provisions one-time credentials
and submits an initial report for each new host. For other provisioning
tools, stage a private per-host token and enable the hourly timer.
The [client](client/README.md#automatic-enrollment) enrolls on its first upload.

## Quick local demo

Python 3.11+:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r server/requirements.txt
cd server
export ERRATALENS_DEMO=1
flask --app app seed-demo
flask --app app run --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. This is a fictional local-only fleet, not your actual systems. For agent enrollment, HTTPS, Podman and configuration see [server/README.md](server/README.md) and [client/README.md](client/README.md).

From the repository root, run `PYTHONPATH=server python -m unittest discover -s tests -v`.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Original server starter portions retain the [MIT notice](LICENSES/MIT-starter.txt).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Build and install

Run `make` from the repository root with GNU Make, Docker BuildKit and dpkg-deb.
The individual targets are `make deb`, `make rpm`, `make container` and `make quadlet`.
GitHub Actions also provides the Debian and Ubuntu client package, unsigned EL9 and SUSE RPMs and a
server bundle with the matching image archive and rootless Podman unit.
Choose one bundle for the server host. Use `erratalens-server` for AMD64
(x86-64) or `erratalens-server-arm64` for ARM64 (AArch64). Both contain
the same filenames.
Extract the artifacts into `dist/` to use these commands.

On the client, run `sudo dnf install ./dist/erratalens-client-*.rpm`.
Follow the [client instructions](client/README.md) to configure and enroll
the agent before enabling its timer.

On the server, use a single unprivileged account with Podman 5 and a systemd
user session. Create `~/erratalens.env` with mode 0600 and one line setting
`ERRATALENS_ADMIN_PASSWORD` to a unique password of at least 16 characters.
Use the Quadlet instead of the manual Podman run command.

```bash
podman load -i dist/erratalens-0.1.0.tar
install -Dm644 dist/erratalens.container ~/.config/containers/systemd/erratalens.container
systemctl --user daemon-reload
systemctl --user restart erratalens.service
curl --retry 10 --retry-connrefused http://127.0.0.1:8000/health
```

Podman creates the persistent volume `erratalens-data` on first use.
The unit starts with the user manager. For startup at boot without login,
enable lingering with `loginctl enable-linger "$USER"`.
See the [server guide](server/README.md) for HTTPS and enrollment.

## Dashboard users

Sign in over HTTPS as `admin` with `ERRATALENS_ADMIN_PASSWORD`. Open **Users → Add user**
to create a read-only account or another administrator. Select your username
to change a named account's password. See [Dashboard accounts](server/README.md#dashboard-accounts)
for permissions, recovery and session expiry.

## Server migration

Use **Manage hosts → Backup & restore** to download a full server backup
and import it on a fresh instance. See the [migration guide](server/README.md#move-the-server-to-another-host)
for container commands, older source images and how to keep agents enrolled.

## Published server image

After the tests, RPM build and container checks pass on a push to `main`,
GitHub Actions combines the two natively tested Linux images into one
multi-architecture image on GHCR. Docker and Podman select AMD64 or ARM64
automatically. Both architectures use
`ghcr.io/rorybricks/erratalens:sha-<full-commit-SHA>`. Each server bundle's
Quadlet uses the same tag, so you can skip the archive load
when the host can reach GHCR. The current head of `main` also updates
`ghcr.io/rorybricks/erratalens:latest`. Version tags remain unchanged.

Pull requests, development branches and manual runs build local artifacts
without publishing. Only the publish job receives package write permission.

## Published client RPM

After the same checks pass on a push to `main`, CI publishes the tested
EL9 and SUSE RPMs and `SHA256SUMS` to [GitHub Releases](https://github.com/rorybricks/erratalens/releases)
as a prerelease tagged `client-el9-<full-commit-SHA>`. Reruns preserve
existing releases. Pick the commit matching the server build and download
all three files into an empty directory. The checksum verifies file integrity.
Both release RPMs are unsigned. For EL9 use the following command.

```bash
sha256sum -c SHA256SUMS && sudo dnf install ./erratalens-client-*.el9.noarch.rpm
```

Follow the [client instructions](client/README.md) before enabling the timer.

## Signed package repositories and Ansible

See [repository setup and EL9 installation](packaging/README.md) for the
GitHub Pages signing workflow and trust bootstrap. The separate GitHub
Releases download above is unsigned. Use the [Ansible collection](ansible/README.md)
to deploy the rootless server, configure the signed repository and enroll
clients. CI builds the collection as the `erratalens-ansible` artifact.

## Agentless reporting

Use the [Ansible collector](ansible/README.md#agentless-collection) to
report from SSH targets without installing a package or timer. The fleet
dashboard can filter hosts by Agent or Ansible. Host history records
the method of each attempt.
