# ErrataLens client

A scheduled, read-only Python collector. No remote command execution, patch installation or inbound network service.

## Install on a disposable AlmaLinux VM first

```bash
sudo install -Dm755 client/erratalens-client.py /usr/bin/erratalens-client
sudo install -Dm600 client/client.conf /etc/erratalens/client.conf
sudo vim /etc/erratalens/client.conf
```

Use the final browser-facing HTTPS server URL (server certificate validation and no HTTP redirects). Create an enrollment token on the server as documented in [server/README.md](../server/README.md), place it in the configured registration token file (mode 0600), and then:

```bash
sudo erratalens-client --register
sudo erratalens-client --upload
sudo erratalens-client --status
```

A completed registration stores a random server-issued ID, scoped repository IDs and a separate bearer credential in `/var/lib/erratalens/state.json` (mode 0600). Remove the consumed registration-token file securely. Do not send credentials, raw machine IDs or inventory dumps to GitHub. To decommission, revoke that host on the server first, then use `--unregister` locally. Local unregister alone does not revoke credentials.

To inspect locally with no server, run `sudo erratalens-client --json --repo baseos --repo appstream --repo extras` (replace IDs with the intended scope). Output includes local RPM inventory for review; only structured advisory reports and minimal OS/kernel data are uploaded. An unsupported or unrecognized collection result never implies that the system is clean.

## DNF adapter (experimental, DNF4 only)

For each explicit repository, the collector uses DNF's available security advisory list, refreshes metadata in an isolated temporary cache, disables skip-if-unavailable for that repo, and checks for updateinfo metadata and its checksum. It reads matching CVE references from XML (gzip/xz/bzip2/plain XML). Unrecognized output, unsupported compression, missing metadata, warnings or errors are not complete coverage. This is deliberately conservative; repository/cache layout and DNF versions have not yet been verified on live AlmaLinux 8/9/10. Compare output to DNF on a disposable VM before enabling the timer; do not broaden coverage based on package names or unrelated upstream versions.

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
