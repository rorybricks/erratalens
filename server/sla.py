# SPDX-License-Identifier: Apache-2.0
"""Assess daily host snapshots against the current fleet patch policy."""
import json
from datetime import datetime, timedelta
from functools import lru_cache

from trends import snapshots

DEFAULTS = {"Critical": 7, "Important": 14, "Moderate": 30, "Low": 90}
SOON = timedelta(hours=72)


def counts():
    return dict(total=0, within=0, overdue=0, unknown=0)


def record(bucket, state):
    bucket["total"] += 1
    bucket[state] += 1


def load_policy(db):
    policy = DEFAULTS.copy()
    policy.update(db.execute("SELECT severity, days FROM patch_policy"))
    return policy


def first_seen(db, host_id, distro, version):
    return dict(db.execute("""SELECT advisory, observed FROM first_seen
        WHERE host_id=? AND distro=? AND version=?""", (host_id, distro, version)))


def deadline(now, seen, days):
    if not seen or not days:
        return None, "Unrated"
    due = datetime.fromisoformat(seen) + timedelta(days=days)
    if now >= due:
        return due, "Overdue"
    return due, "Due soon" if due - now <= SOON else "On track"


def dashboard(db, args, current, stale_hours):
    policy = load_policy(db)
    view, points, rows = snapshots(db, args, current, stale_hours, include_findings=True)
    latest = next(reversed(points))
    environments = {}
    tasks = []
    for point in points.values():
        point.update(counts())

    cached_seen = lru_cache(maxsize=256)(first_seen)
    for row in rows:
        at = row["at"]
        today = at == latest
        state = "unknown"
        if row["status"] == "complete" and not row["stale"]:
            report = json.loads(row["payload"])
            state = "within"
            now = datetime.fromisoformat(at)
            for item in report["advisories"]:
                seen = cached_seen(db, row["id"], report["os_id"], report["os_version"]).get(item["id"])
                due, status = deadline(now, seen, policy.get(item["severity"]))
                if status == "Overdue":
                    state = "overdue"
                elif status == "Unrated" and state != "overdue":
                    state = "unknown"
                if today:
                    tasks.append(dict(host=row["id"], label=row["label"], environment=row["environment"],
                                      advisory=item["id"], severity=item["severity"], seen=seen,
                                      deadline=due, status=status))
        record(points[at], state)
        if today:
            record(environments.setdefault(row["environment"] or "", counts()), state)

    series = list(points.values())
    for bucket in [*series, *environments.values()]:
        bucket["percent"] = round(100 * bucket["within"] / bucket["total"]) if bucket["total"] else None
    tasks.sort(key=lambda t: (t["deadline"] is None, t["deadline"], t["label"], t["advisory"]))
    oldest = min((t for t in tasks if t["seen"]), key=lambda t: t["seen"], default=None)
    return dict(view, policy=policy, series=series, today=series[-1], environments=environments,
                tasks=tasks, oldest=oldest, soon=sum(t["status"] == "Due soon" for t in tasks))


def next_deadline(db, host, policy, current, lookup=first_seen):
    """Classify a host by its earliest rated deadline from a fresh check."""
    if host["compliance"] != "Pending":
        return None, "Unknown" if host["compliance"] == "Unknown" else "Clear"
    seen = lookup(db, host["id"], host["finding_os"], host["finding_version"])
    deadlines = (deadline(current, seen.get(item["id"]), policy.get(item["severity"]))
                 for item in host["findings"])
    return min((pair for pair in deadlines if pair[0]), default=(None, "Unrated"))
