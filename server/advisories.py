# SPDX-License-Identifier: Apache-2.0
"""Explore reported advisories without querying external services."""
import csv
import io
import json
import re

from flask import Response
from fleet import safe_cell


def initialize_history(db):
    # Serialize the one-time backfill across Gunicorn workers.
    db.execute("BEGIN IMMEDIATE")
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='first_seen'").fetchone():
        return
    db.execute("""CREATE TABLE first_seen (
        host_id TEXT REFERENCES hosts(id), distro TEXT, version TEXT, advisory TEXT, observed TEXT NOT NULL,
        PRIMARY KEY(host_id, distro, version, advisory)) WITHOUT ROWID""")
    db.execute("""INSERT INTO first_seen
        SELECT r.host_id, json_extract(r.payload,'$.os_id'), json_extract(r.payload,'$.os_version'),
               json_extract(a.value,'$.id'), min(r.observed)
        FROM reports r, json_each(r.payload,'$.advisories') a
        WHERE r.status='complete' GROUP BY 1,2,3,4""")


def record_history(db, report):
    # Ingest only accepts strictly increasing observation times per host.
    if report["status"] == "complete":
        db.executemany("INSERT OR IGNORE INTO first_seen VALUES (?,?,?,?,?)", (
            (report["host_id"], report["os_id"], report["os_version"], a["id"], report["observed_at"])
            for a in report["advisories"]))


def vendor_link(distro, version, aid):
    if distro == "debian" and re.fullmatch(r"(?:DSA|DLA)-[0-9]+-[0-9]+", aid):
        return "https://security-tracker.debian.org/tracker/" + aid
    if distro == "fedora" and re.fullmatch(r"FEDORA-[0-9]{4}-[a-f0-9]{10}", aid):
        return "https://bodhi.fedoraproject.org/updates/" + aid
    if distro == "rocky" and re.fullmatch(r"RLSA-[0-9]{4}:[0-9]+", aid):
        return "https://errata.rockylinux.org/" + aid
    if distro == "rhel" and re.fullmatch(r"RHSA-[0-9]{4}:[0-9]+", aid):
        return "https://access.redhat.com/errata/" + aid
    major = version.split(".")[0]
    if distro == "almalinux" and major in ("8", "9", "10") and re.fullmatch(r"ALSA-[0-9]{4}:[0-9]+", aid):
        return f"https://errata.almalinux.org/{major}/{aid.replace(':', '-')}.html"
    if distro == "ubuntu" and re.fullmatch(r"USN-[0-9]+-[0-9]+", aid):
        return "https://ubuntu.com/security/notices/" + aid
    return None


def cve_link(distro, cve):
    if distro in ("sles", "sles_sap", "opensuse-leap"):
        return f"https://www.suse.com/security/cve/{cve}.html"
    if distro == "debian":
        return "https://security-tracker.debian.org/tracker/" + cve
    if distro == "ubuntu":
        return "https://ubuntu.com/security/" + cve
    if distro == "rhel":
        return "https://access.redhat.com/security/cve/" + cve
    return "https://www.cve.org/CVERecord?id=" + cve


def explorer(db, args, severities, is_stale):
    filters = {k: args[k].strip() for k in ("q", "severity", "os") if args.get(k, "").strip()}
    query = filters.get("q", "").casefold()
    systems, hosts, uncertain, cves = set(), set(), set(), set()
    groups = {}
    snapshots = db.execute("""
        SELECT h.id, h.label, last.observed, last.received, last.status, good.payload
        FROM active_hosts h
        JOIN reports last ON last.rowid = (SELECT rowid FROM reports WHERE host_id=h.id
                                           ORDER BY observed DESC LIMIT 1)
        JOIN reports good ON good.rowid = (SELECT rowid FROM reports WHERE host_id=h.id
                                            AND status='complete' ORDER BY observed DESC LIMIT 1)
        ORDER BY h.label, h.id""")
    for host in snapshots:
        report = json.loads(host["payload"])
        distro, version = report["os_id"], report["os_version"]
        system = f"{distro} {version}"
        systems.add(system)
        if filters.get("os", system) != system:
            continue
        state = "Stale" if is_stale(host) else host["status"].capitalize()
        history = None
        for item in report["advisories"]:
            aid, severity = item["id"], item["severity"]
            if filters.get("severity", severity) != severity:
                continue
            if query and not any(query in v.casefold() for v in [aid, *item["cves"], *item["packages"]]):
                continue
            if history is None:
                history = dict(db.execute("""SELECT advisory, observed FROM first_seen
                    WHERE host_id=? AND distro=? AND version=?""", (host["id"], distro, version)))
            first = history[aid]
            seen = report["observed_at"]
            hosts.add(host["id"])
            if state != "Complete":
                uncertain.add(host["id"])
            cves.update(item["cves"])
            key = (system, aid, severity)
            group = groups.setdefault(key, dict(id=aid, system=system, severity=severity, first=first,
                last=seen, link=vendor_link(distro, version, aid), hosts=[], cves={}))
            group["first"] = min(group["first"], first)
            group["last"] = max(group["last"], seen)
            group["cves"].update((c, cve_link(distro, c)) for c in item["cves"])
            group["hosts"].append(dict(id=host["id"], label=host["label"], state=state,
                                       first=first, last=seen, finding=item))
    rows = sorted(groups.values(), key=lambda g: (severities.index(g["severity"]), -len(g["hosts"]),
                                                  g["id"], g["system"]))
    return dict(rows=rows, host_count=len(hosts), uncertain=len(uncertain), cve_count=len(cves),
                filters=filters, systems=sorted(systems), severities=severities)


def export_csv(view):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["Source", "Advisory", "Severity", "OS", "Host ID", "Host", "Reporting",
                     "First seen UTC", "Last seen UTC", "CVEs", "Packages", "Vendor URL"])
    for row in view["rows"]:
        for host in row["hosts"]:
            item = host["finding"]
            writer.writerow(map(safe_cell, ["Demo" if view["demo"] else "Fleet", row["id"], row["severity"],
                row["system"], host["id"], host["label"], host["state"], host["first"], host["last"],
                ", ".join(item["cves"]), ", ".join(item["packages"]), row["link"] or ""]))
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=erratalens-advisories.csv"})
