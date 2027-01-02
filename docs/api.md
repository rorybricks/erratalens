# API version 1 (development)

HTTPS required by the client. Never retry with plaintext HTTP. The server should be bound to loopback behind a TLS reverse proxy. JSON payload cap: 2 MiB. No user/host secrets in logs.

## POST /api/v1/enrollments

Provisioning tools authenticate over HTTPS with HTTP Basic using the
built-in `admin` or a named administrator and their password. A browser
session alone cannot authorize enrollment. Keep this credential on the trusted
controller. Send `Content-Type: application/json` with a body like this one.

```json
{"label":"web-01","repos":["baseos","appstream","extras"],"hours":24}
```

The label is required (1–120 characters). Provide 1–100 explicit repository
IDs for the host. The optional integer `hours` defaults to 24 and accepts
1–168. Each successful request creates a new host, so avoid automatic retries.

A successful response has status 201 and `Cache-Control: no-store`.

```json
{
  "host_id": "example-host-uuid",
  "registration_token": "single-use-secret",
  "expires_at": "2026-01-02T12:00:00.000000+00:00",
  "required_repos": ["appstream", "baseos", "extras"]
}
```

Transfer only `registration_token` to the intended agent in its private
registration file. The server stores its digest and cannot display the
token again. Keep request headers and response bodies out of logs. Expect
400 for invalid input, 401 for missing or incorrect admin credentials,
403 for read-only accounts or demo mode and 415 for non-JSON bodies.

## POST /api/v1/register

Request header: `Authorization: Bearer <single-use registration credential>`.

```json
{"schema_version":1,"agent_version":"0.1.0"}
```

Response 201: `{"system_id":"opaque UUID","token":"new host-scoped bearer credential","required_repos":["baseos","appstream"]}`.

The administrator supplies a label and explicit repo scope at enrollment, and the token expires (24h default). Exchange is transactional; token is consumed and the host receives a different credential. Expired, revoked or reused token returns 401. Raw machine ID, full RPM inventory, and hostname are not accepted as registration fields.

## POST /api/v1/reports

Request header: `Authorization: Bearer <host credential>`.

```json
{
  "schema_version": 1,
  "host_id": "opaque UUID",
  "report_id": "unique request UUID",
  "observed_at": "2026-01-01T10:00:00Z",
  "os_id": "almalinux",
  "os_version": "10",
  "arch": "x86_64",
  "running_kernel": "synthetic-kernel",
  "status": "complete",
  "repos": [
    {"id":"baseos","state":"fresh"},
    {"id":"appstream","state":"fresh"}
  ],
  "advisories": [
    {"id":"ALSA-2099:0001","severity":"Important","packages":["example-1:2.3-4.x86_64"],"cves":["CVE-2099-0001"]}
  ]
}
```

Sample values are fictional. Status: complete, partial, failed. Repository state: fresh, skipped, stale, no_advisory_metadata, failed. Vendor severity: Critical, Important, Moderate, Low, Unknown. Dates require timezone and server records receipt time; observations over five minutes ahead are rejected. Only required fresh repositories count as complete coverage, and a reported incomplete repo downgrades an otherwise complete report. Scope is limited to checked repos; no comprehensive vulnerability coverage implied.

Response 201 includes stored status (may be downgraded to partial). Exact identical request retry returns 200 duplicate; a changed payload with reused ID or out-of-order/equal observation timestamp returns 409. Invalid report 400; wrong or revoked host token 401; large request 413; wrong media type 415. Partial/failed reports never replace the last complete snapshot.

The earlier prototype endpoint `/api/v1/inventory` is intentionally replaced by this single advisory payload contract; there is no raw inventory upload compatibility alias or host machine-ID matching.

Reports may include the optional boolean `reboot_required`. Omit it when the
collector cannot determine reboot status. Stale reports and missing values
display as unknown. The latest attempt supplies this hint independently of
the last complete advisory snapshot.

Reports accept an optional `collection_method` of `agent` or `ansible`.
Omitted values identify existing agent reports. Hosts with no reports
show Unknown. The fleet table, filter and exports use the latest attempt,
even when advisories come from an older complete check. The method is
reported by the sender and is never used for authorization.

## Optional host inventory

A report can include an `inventory` object. All keys are optional. Omit
unavailable facts. The server rejects unknown fields. For example:

```json
{
  "inventory": {
    "collector_version": "0.1.0",
    "cpu_count": 8,
    "memory_bytes": 17179869184,
    "root_disk": {"used": 51539607552, "total": 107374182400},
    "uptime_seconds": 3636000,
    "virtualization": "kvm",
    "selinux": "Enforcing",
    "latest_kernel": "6.12.0-60.el10.x86_64",
    "package_count": 1246,
    "last_upgrade": 1767000000,
    "hostname": "web.example.org",
    "addresses": ["192.0.2.10"]
  }
}
```

`last_upgrade` is a Unix timestamp in seconds for the latest successful
DNF4 RPM upgrade. Patch age and estimated boot time use the observation
timestamp. Failed and partial reports may still carry inventory. The UI
uses the latest attempt for these facts and the latest complete snapshot
for advisories. Omitting inventory hides earlier values from the current
view. It does not erase historical reports.

Hostname and IP addresses require explicit opt-in. The collector does not
upload hardware serials, MAC addresses or machine IDs.

RPM systems can opt in to a top-level `rpms` field on report submission.
It is independent of repository status. The server validates each entry's
exact five fields. Each string must be printable ASCII of 1–256 characters.
The epoch must be an unsigned 32-bit integer, using 0 for an absent epoch.
The list must contain 1–15,000 entries within the 2 MiB request limit.
Omit the field for unavailable or disabled inventory. Only the most recent
attempt supplies inventory for [vendor comparisons](../server/README.md#rpm-vendor-assessment).

```json
{"rpms":[{"name":"xz-libs","epoch":0,"version":"5.2.5","release":"7.el9","arch":"x86_64"}]}
```

Debian 12 and 13 use `repos: ["debian-security"]` for enrollment.
Ubuntu 22.04, 24.04 and 26.04 LTS use `repos: ["ubuntu-security"]`.
APT findings use Debian DSA or DLA IDs and Ubuntu USN IDs when a
[vendor notice matches](../client/README.md#apt-vendor-advisories).
The `cves` array contains notice references. A single available package
(`name:architecture=version`) can appear in multiple notices. Without a
match the collector retains `DEB:<source>` or `UBUNTU:<source>`, severity
`Unknown` and an empty CVE list. Schema v1 accepts up to 4,096 CVEs per
advisory within the existing 2 MiB request limit.

SLES and openSUSE Leap enroll with Zypper update repository aliases.
Security findings use vendor patch IDs and referenced CVEs. The Zypper
patch list provides no package mapping, so `packages` is empty. Severity
defaults to `Unknown` when the vendor supplies no recognized severity.

## Optional health facts

Schema version 1 accepts these additional keys inside `inventory`.
Omit unavailable values. Use JSON booleans for `firewalld_active`,
`time_synced`, `ssh_root_login` (includes key-only access) and
`ssh_password_auth`. Send `root_inode_percent` (0–100), `failed_services`
(0–1000000) and `certificate_expiry` (Unix seconds, 0–17179869184)
as integers. `crypto_policy` is the base policy name (1–128 printable
characters). See [Health Advisor](../server/README.md#health-advisor).

## OpenSCAP assessments

`POST /api/v1/compliance/reports` accepts JSON using the existing host
Bearer token. The request size limit is 2 MiB. Example for one rule:

```json
{
  "schema_version": 1,
  "host_id": "web01",
  "report_id": "a2efea8d-1c27-4074-aeac-f6ea870cdf26",
  "observed_at": "2026-04-15T12:00:00Z",
  "scanner": "openscap",
  "collection_method": "ansible",
  "profile": "xccdf_org.example_profile_local",
  "content_version": "1.0",
  "score": null,
  "rules": [
    {"id": "xccdf_org.example_rule_manual", "title": "Manual review", "severity": "medium", "result": "notchecked"}
  ]
}
```

Send up to 10,000 individual XCCDF results with the default XCCDF score
(0–100 or null when absent). Counts are derived from the rules. Raw XML
is excluded. A new report returns 201, an identical replay 200 and a
conflicting report ID 409. Assessments are retained independently of
patch history. The host page shows the most recent assessment by
observation time across profiles.
