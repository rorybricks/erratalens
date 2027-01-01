# SPDX-License-Identifier: Apache-2.0
"""Reconstruct daily fleet compliance from accepted reports."""
import csv
import io
from datetime import timedelta, timezone

from flask import Response, abort
from fleet import safe_cell

RANGES = (7, 30, 90)


def compliance(status, stale, pending):
    if stale or status != "complete":
        return "Unknown"
    return "Pending" if pending else "Compliant"


def snapshots(db, args, current, stale_hours, *, include_findings=False):
    window = args.get("days", "30")
    if window not in {str(n) for n in RANGES}:
        abort(400, "Choose 7, 30 or 90 days")
    days = int(window)
    tags = db.execute("SELECT DISTINCT team, environment FROM host_tags").fetchall()
    options = {k: sorted({r[k] for r in tags if r[k]}) for k in ("team", "environment")}
    filters = {k: args[k] for k in options if args.get(k)}
    current = current.astimezone(timezone.utc)
    midnight = current.replace(hour=0, minute=0, second=0, microsecond=0)
    points = {}
    params = []
    for offset in reversed(range(days)):
        end = midnight - timedelta(days=offset - 1, microseconds=1) if offset else current
        key = end.isoformat(timespec="microseconds")
        points[key] = dict(day=key[:10], total=0)
        params.extend([key, (end - timedelta(hours=stale_hours)).isoformat(timespec="microseconds")])

    # The receipt window excludes reports that were unavailable then, and
    # those already stale. Keep a host in the denominator even without a match.
    values = ",".join(["(?,?)"] * days)
    fields = ("h.id, h.label, t.team, t.environment, r.payload" if include_findings else
              "CASE WHEN r.status='complete' THEN json_array_length(r.payload,'$.advisories') END AS pending")
    query = f"""
        WITH days(at, cutoff) AS (VALUES {values})
        SELECT d.at, r.status, r.observed < d.cutoff AS stale,
               {fields}
        FROM days d JOIN hosts h ON h.registered <= d.at
        AND NOT EXISTS (SELECT 1 FROM host_archives a WHERE a.host_id=h.id
                        AND a.archived <= d.at AND (a.restored IS NULL OR a.restored > d.at))
        LEFT JOIN host_tags t ON t.host_id=h.id
        LEFT JOIN reports r ON r.rowid=(
            SELECT rowid FROM reports WHERE host_id=h.id AND received BETWEEN d.cutoff AND d.at
            ORDER BY received DESC, observed DESC LIMIT 1)
        WHERE (? IS NULL OR t.team=?) AND (? IS NULL OR t.environment=?)"""
    for key in ("team", "environment"):
        params.extend([filters.get(key)] * 2)
    view = dict(days=days, ranges=RANGES, filters=filters, options=options,
                generated=current.strftime("%Y-%m-%d %H:%M"))
    return view, points, db.execute(query, params)


def history(db, args, current, stale_hours):
    view, points, rows = snapshots(db, args, current, stale_hours)
    for point in points.values():
        point.update(Compliant=0, Pending=0, Unknown=0)
    for row in rows:
        point = points[row["at"]]
        point["total"] += 1
        point[compliance(row["status"], row["stale"], row["pending"])] += 1

    series = list(points.values())
    for point in series:
        n = point["total"]
        point["percent"] = round(100 * point["Compliant"] / n) if n else None
    return dict(series=series, today=series[-1], peak=max(p["total"] for p in series),
                **view)


def export_csv(view):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["Date UTC", "Generated UTC", "Source", "Group", "Environment",
                     "Hosts", "Compliant", "Pending", "Unknown", "Compliance %"])
    scope = [safe_cell(view["filters"].get(k, "")) for k in ("team", "environment")]
    for p in view["series"]:
        writer.writerow([p["day"], view["generated"], "Demo" if view["demo"] else "Fleet",
                         *scope, p["total"], p["Compliant"], p["Pending"], p["Unknown"], p["percent"]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=erratalens-history.csv"})
