# API version 1 (development)

HTTPS required by the client. Never retry with plaintext HTTP. The server should be bound to loopback behind a TLS reverse proxy. JSON payload cap: 2 MiB. No user/host secrets in logs.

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
