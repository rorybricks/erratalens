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


def dashboard(db, args, current, stale_hours):
    policy = DEFAULTS.copy()
    policy.update(db.execute("SELECT severity, days FROM patch_policy"))
    view, points, rows = snapshots(db, args, current, stale_hours, include_findings=True)
    latest = next(reversed(points))
    environments = {}
    tasks = []
    for point in points.values():
        point.update(counts())

    @lru_cache(maxsize=256)
    def first_seen(host_id, distro, version):
        return dict(db.execute("""SELECT advisory, observed FROM first_seen
            WHERE host_id=? AND distro=? AND version=?""", (host_id, distro, version)))

    for row in rows:
        at = row["at"]
        today = at == latest
        state = "unknown"
        if row["status"] == "complete" and not row["stale"]:
            report = json.loads(row["payload"])
            state = "within"
            now = datetime.fromisoformat(at)
            for item in report["advisories"]:
                seen = first_seen(row["id"], report["os_id"], report["os_version"]).get(item["id"])
                days = policy.get(item["severity"])
                due = datetime.fromisoformat(seen) + timedelta(days=days) if seen and days else None
                if due is None:
                    if state != "overdue":
                        state = "unknown"
                    status = "Unrated"
                elif now >= due:
                    state = "overdue"
                    status = "Overdue"
                else:
                    status = "Due soon" if due - now <= SOON else "On track"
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
