# SPDX-License-Identifier: Apache-2.0
"""Current fleet conditions for opt-in desktop notifications."""
import hashlib
import json
from datetime import datetime, timedelta

import sla

CATEGORIES = {
    "critical": "Critical advisories",
    "soon": "SLA deadlines within 72 hours",
    "overdue": "Overdue advisories",
    "stale": "Hosts missing a fresh report",
    "failed": "Failed or partial checks",
    "reboot": "Reboots required",
}


def key(*parts):
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def snapshot(db, now, hours):
    """Omitted categories are unassessed. An empty list means confirmed clear."""
    policy = sla.load_policy(db)
    cutoff = now - timedelta(hours=hours)
    states, active = {}, []
    rows = db.execute("""
        SELECT h.id, h.label, h.registered, r.received, r.observed, r.status, r.payload
        FROM active_hosts h LEFT JOIN reports r ON r.rowid=(
            SELECT rowid FROM reports WHERE host_id=h.id ORDER BY observed DESC LIMIT 1)
        ORDER BY h.label, h.id""")
    for row in rows:
        host = row["id"]
        stale = any(datetime.fromisoformat(row[k] or row["registered"]) < cutoff
                    for k in ("observed", "received"))
        state = {"stale": ["host"] if stale else []}
        if not stale and row["status"]:
            report = json.loads(row["payload"])
            state["failed"] = [] if row["status"] == "complete" else ["host"]
            if "reboot_required" in report:
                state["reboot"] = ["host"] if report["reboot_required"] else []
            if row["status"] == "complete":
                state.update(critical=[], soon=[], overdue=[])
                if report["advisories"]:
                    os_key = (host, report["os_id"], report["os_version"])
                    seen = sla.first_seen(db, *os_key)
                    for item in report["advisories"]:
                        aid = item["id"]
                        identity = key(*os_key, aid)
                        if item["severity"] == "Critical":
                            state["critical"].append(identity)
                        _, status = sla.deadline(now, seen.get(aid), policy.get(item["severity"]))
                        if status in ("Due soon", "Overdue"):
                            state["soon" if status == "Due soon" else "overdue"].append(identity)
        states[key(host)] = state
        issues = {name: len(state[name]) for name in CATEGORIES if state.get(name)}
        if issues:
            active.append(dict(host=host, label=row["label"], issues=issues))
    return states, active
