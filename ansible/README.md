# ErrataLens deployment

Use an Ansible Core 2.18 controller with SSH and sudo access to a Podman 5 server
(EL9 or Debian 13) and Fedora 42+, Rocky Linux 9/10, CentOS Stream 9/10, EL9, SLES or openSUSE Leap 15/16, Debian 12/13 or Ubuntu 22.04/24.04/26.04 LTS clients. Install the
collection from the CI artifact or build from the repository root.

```bash
bash ansible/check.sh
ansible-galaxy collection install dist/rorybricks-erratalens-0.11.0.tar.gz
cp ansible/inventory.example.yml inventory.yml
ansible-vault create credentials.yml
```

Store `erratalens_admin_password` in the vault as a quoted random string of
at least 16 printable ASCII characters without spaces. Keep vault and real
inventory files outside Git. Set the inventory hostnames, HTTPS endpoint,
and the signing fingerprint provided by the repository administrator.
Set `erratalens_repos` to the actual enabled repository IDs on each client.
SLES requires an explicit `erratalens_repos` list of registered update aliases
from `zypper lr -E` for both client and agentless roles. Leap uses the
[client defaults](../client/README.md#sles-and-opensuse-leap). For Ansible
Core 2.18 on SUSE 15, install Python 3.11 and set `ansible_python_interpreter`
to `/usr/bin/python3.11` if system Python is older than 3.8.

Fedora defaults to `updates`. Rocky Linux and CentOS Stream default to
`baseos` and `appstream`. Both roles use these defaults. See the
[CentOS Stream metadata limitation](../client/README.md#dnf).
For Fedora use an Ansible Core version compatible with the target Python
version and install `python3-libdnf5` for the DNF5 package module.

Ubuntu defaults to `ubuntu-security`. Debian defaults to `debian-security`. AlmaLinux defaults to BaseOS, AppStream and Extras. The RHEL example
assumes x86_64 and an active subscription.

```bash
ansible-playbook -i inventory.yml --ask-vault-pass -e @credentials.yml \
  rorybricks.erratalens.deploy --limit erratalens_servers
# Configure a trusted HTTPS reverse proxy to 127.0.0.1:8000 on the server.
ansible-playbook -i inventory.yml --ask-vault-pass -e @credentials.yml \
  rorybricks.erratalens.deploy
```

The server uses a dedicated rootless user with lingering, a persistent
Podman volume and a loopback-only listener. Use a fresh account or ensure
the existing user has subordinate UID/GID mappings. The default image is
GHCR latest. Set `erratalens_image` to a new commit tag to roll out an
update. The role leaves an unchanged running service in place.

Clients verify the pinned repository key and configure signed DNF or APT metadata. For upgrades
set `erratalens_package_state: latest`. A client without local state receives
a one-use token from the controller. The controller calls
`POST /api/v1/enrollments` over verified HTTPS using the admin password
from Vault. Upgrade the server first and ensure the controller trusts its
certificate. Enrollment alone requires no SSH access to the Podman host.
The token is removed
after the registration attempt. The role enables the hourly timer and submits an initial report
when no upload has been recorded. A later run retries a failed first upload
without issuing a new credential. Existing
registrations keep their server and checked repositories. If registration
fails after token issuance, inspect and revoke the unused enrollment on the
server before retrying. Back up existing configuration before adopting a
manually provisioned installation.

## APT vendor notices

Both client and collector roles default to `erratalens_vendor_advisories: true`.
When APT updates are pending, managed nodes fetch [public vendor metadata](../client/README.md#apt-vendor-advisories)
from `salsa.debian.org` or `security-metadata.canonical.com`. Set the variable
to `false` to skip downloads and report source packages only. Upgrade the
server first, then use collection 0.10.0. For existing installed agents set
`erratalens_package_state: latest` to update the client.

## Agentless collection

Upgrade the ErrataLens server first. Use the CI collection artifact or
`bash ansible/check.sh` as shown above. The build script bundles the same
Python collector as both client packages. A direct Galaxy build of the source directory
skips that step.

Add SSH targets to `erratalens_agentless` in your inventory. Use a stable
inventory name for each host and configure `erratalens_repos` as for the
client role. Keep these hosts separate from `erratalens_clients` to avoid
duplicate registrations. Targets need Python and sudo privileges. EL targets need DNF4 and repository access. Fedora needs DNF5 with advisory JSON. Install `zstd` for compressed updateinfo. Debian and Ubuntu targets need current APT security indexes and dpkg. Schedule `apt update` separately. Only the controller needs HTTPS access to ErrataLens.

```bash
# Enroll new hosts and submit their first reports
ansible-playbook -i inventory.yml --ask-vault-pass -e @credentials.yml rorybricks.erratalens.collect
# Repeat without the admin password after every host has enrolled
ansible-playbook -i inventory.yml rorybricks.erratalens.collect
```

The role `rorybricks.erratalens.collector` runs a temporary Ansible module
on each target. By default it returns scoped advisory data without the full installed
package inventory. The controller registers the host and uploads the report.
The task prints the stored coverage status, including partial or failed
checks. An unreachable machine cannot submit and eventually appears stale.

The default controller state directory is `~/.local/state/erratalens`.
Set `erratalens_state_dir` to a persistent, private directory (0700) owned
by the account running Ansible. Back it up securely. Each server URL and
inventory name has a separate credential file (0600). Missing state with
admin access creates a new host. Restore state before moving controllers.
For AWX or AAP mount the same protected directory for every scheduled job.
Keep the admin password out of recurring jobs. Use a trusted inventory and
Vault for initial enrollment. If the repository scope changes, revoke the
old registration, archive its state and enroll again.

## Inventory controls

Upgrade the ErrataLens server before deploying collection 0.4.0 or client
RPM 0.1.0-6. The client and collector roles share these inventory variables:

```yaml
erratalens_collect_inventory: true
erratalens_include_network: false
erratalens_include_rpms: false
erratalens_include_health: false
erratalens_health_certificate: ''
```

Set the second variable to true only for hosts where collecting hostnames
and IP addresses is permitted. Setting the first variable to false omits
all additional host inventory. See [the report fields](https://github.com/rorybricks/erratalens/blob/main/docs/api.md#optional-host-inventory).

## Health Advisor

Upgrade the server first, then use collection 0.10.0. Set
`erratalens_include_health: true` with inventory enabled for either role.
For installed agents upgrade to RPM 0.1.0-12 or later. Optionally set
`erratalens_health_certificate` to an absolute PEM file path on the
managed host. See the [collector limits](../client/README.md#health-advisor).

## Server-side RPM assessment

Upgrade the server and install collection 0.10.0. Set
`erratalens_include_rpms: true` and `erratalens_collect_inventory: true` for
the relevant hosts. The collector role sends installed RPM versions via
the controller even when the repository check fails. For installed agents,
the client role writes the equivalent configuration. Set
`erratalens_package_state: latest` to upgrade existing clients. See the
[server guide](../server/README.md#rpm-vendor-assessment) for channel selection.

## OpenSCAP compliance

Upgrade the ErrataLens server first and install collection 0.11.0.
The `rorybricks.erratalens.compliance` role runs independently. It does
not install the ErrataLens agent, collect patch data or remediate findings.

Add selected hosts to `erratalens_compliance` using their existing Ansible
inventory names. For example, on a RHEL 9 host with compatible content:

```yaml
erratalens_compliance:
  hosts:
    web01:
      erratalens_server_url: https://errata.example.org
      erratalens_openscap_install: true
      erratalens_openscap_content: /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
      erratalens_openscap_profile: cis_server_l1
```

Use a trusted local benchmark or data stream. Check the available profile
IDs with `oscap info /path/to/content.xml`. Supply a full XCCDF ID or the
SSG suffix. Set the correct path and profile for each distribution.
Package installation defaults to off. When enabled it installs
`erratalens_openscap_packages` (defaults to openscap-scanner and
scap-security-guide). The scan timeout defaults to 1800 seconds and can
be changed with `erratalens_openscap_timeout`.

For an existing agentless host, use the same controller, server URL and
private `erratalens_state_dir` used for patch collection. Run the separate
playbook directly or schedule it in AWX.

```bash
ansible-playbook -i inventory.yml rorybricks.erratalens.compliance
```

For a new host without controller state, set `erratalens_repos` to its
repository IDs and pass `--ask-vault-pass -e @credentials.yml` on the
first run for enrollment. Omit the admin password on recurring runs.
Do not enroll an existing agent-managed host again. Its local token is
not available to the controller automatically.

OpenSCAP runs with privilege escalation on the target. Exit 2 means the
scan completed with findings. Temporary XML is removed after parsing.
Only the controller needs HTTPS connectivity to ErrataLens. A failed
scan or upload fails the task and leaves the previous assessment visible.
Check the timestamp under **Host → Compliance**. The tab appears after
the first successful upload. Check mode skips assessment and submission.
