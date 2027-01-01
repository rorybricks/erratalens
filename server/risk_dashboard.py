# SPDX-License-Identifier: Apache-2.0
"""Reconstruct patch risk from daily snapshots using today's scoring inputs."""
import csv
import io
import json
from collections import Counter, defaultdict
from datetime import datetime
from functools import lru_cache
from xml.sax.saxutils import escape

from flask import Response
from reportlab.graphics.shapes import Circle, Drawing, Line, String
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer

import risk
import sla
import trends
from fleet import safe_cell

BANDS = (*risk.BANDS, "Unknown")
NOTE = "Reconstructed with current intelligence, exposure, SLA policy and tags. Unknown hosts are excluded from averages."


def average(total, count):
    return round(total / count, 1) if count else None


def dashboard(db, args, current, stale_hours, context):
    view, points, rows = trends.snapshots(db, args, current, stale_hours, include_findings=True)
    first, last = next(iter(points)), next(reversed(points))
    policy = sla.load_policy(db)
    lookup = lru_cache(maxsize=256)(sla.first_seen)
    distribution = Counter()
    dimensions = {name: defaultdict(Counter) for name in ("Operating system", "Group", "Environment")}
    affected = Counter()
    ranked, exposed = [], []
    endpoints = {first: {}, last: {}}
    for point in points.values():
        point.update(scored=0, score_sum=0)
    for row in rows:
        at, hid = row["at"], row["id"]
        point = points[at]
        point["total"] += 1
        report = json.loads(row["payload"]) if row["payload"] else {}
        findings = report.get("advisories", [])
        state = trends.compliance(row["status"], row["stale"], findings)
        host = dict(id=hid, findings=findings, compliance=state, finding_os=report.get("os_id"),
                    finding_version=report.get("os_version"))
        _, host["deadline"] = sla.next_deadline(db, host, policy, datetime.fromisoformat(at), lookup)
        result = risk.assess(host, context)
        score, band = result["score"], result["band"]
        if score is not None:
            point["scored"] += 1
            point["score_sum"] += score
            if at in endpoints:
                coverage = (report["os_id"], report["os_version"], report.get("arch"),
                            tuple(sorted(repo["id"] for repo in report["repos"])))
                cves = {c for a in findings for c in a["cves"]}
                endpoints[at][hid] = (coverage, cves, row["label"])
                if at == last:
                    affected.update(cves)
        if at != last:
            continue
        distribution[band] += 1
        os = f'{report["os_id"]} {report["os_version"]}' if report else "Unknown"
        for dimension, value in zip(dimensions.values(), (os, row["team"], row["environment"])):
            counts = dimension[value or "Unassigned"]
            counts["hosts"] += 1
            if score is not None:
                counts["scored"] += 1
                counts["sum"] += score
                counts["high"] += score >= 40
        if score:
            entry = (row["label"], hid, score, band)
            ranked.append(entry)
            if hid in context["exposed_hosts"]:
                critical = sum(a["severity"] == "Critical" or any(
                    context["cvss"].get(c, 0) >= 9 for c in a["cves"]) for a in findings)
                if critical:
                    exposed.append((*entry, critical))

    series = list(points.values())
    for p in series:
        p["mean"] = average(p["score_sum"], p["scored"])
    today = series[-1]
    changes = []
    compared = 0
    for hid, (coverage, now, label) in endpoints[last].items():
        previous = endpoints[first].get(hid)
        if previous and previous[0] == coverage:
            compared += 1
            for status, ids in (("New", now - previous[1]), ("Resolved", previous[1] - now)):
                changes.extend((status, cve, label, hid) for cve in ids)

    def ranking(entry):
        return -entry[2], entry[0], entry[1]

    def cve_row(cve):
        probability = context["epss"].get(cve)
        return (cve, affected[cve], context["cvss"].get(cve),
                round(probability * 100, 2) if probability is not None else None)

    kev = sorted(affected.keys() & context["known_exploited"], key=lambda c: (-affected[c], c))
    epss = sorted(affected.keys() & context["epss"].keys(), key=lambda c: (-context["epss"][c], c))
    host_columns = ("Host", "Host ID", "Risk", "Band")
    cve_columns = ("CVE", "Hosts", "CVSS", "EPSS %")
    sections = [
        ("Highest-risk hosts", host_columns, sorted(ranked, key=ranking)[:10]),
        ("Internet-facing hosts with critical advisories", (*host_columns, "Critical"), sorted(exposed, key=ranking)),
        ("Known exploited vulnerabilities", cve_columns, [cve_row(c) for c in kev]),
        ("Highest EPSS probabilities", cve_columns, [cve_row(c) for c in epss[:10]]),
        ("CVE changes", ("Change", "CVE", "Host", "Host ID"), sorted(changes)),
    ]
    for title, groups in dimensions.items():
        comparisons = [(key, c["hosts"], c["scored"], average(c["sum"], c["scored"]), c["high"])
                       for key, c in sorted(groups.items())]
        sections.append((title, (title, "Hosts", "Scored", "Average", "High or critical"), comparisons))
    sections.append(("Daily risk", ("Date UTC", "Hosts", "Scored", "Unknown", "Average"),
                     [(p["day"], p["total"], p["scored"], p["total"]-p["scored"], p["mean"])
                      for p in reversed(series)]))
    new = sum(item[0] == "New" for item in changes)
    return dict(view, series=series, today=today, sections=sections, note=NOTE,
                distribution=[(name, distribution[name]) for name in BANDS],
                compared=compared, new=new, resolved=len(changes)-new, kev=len(kev), exposed=len(exposed))


def trend_plot(series, width):
    drawing = Drawing(width, 145)
    teal = colors.HexColor("#08766f")
    for tick in (0, 25, 50, 75, 100):
        drawing.add(String(20, tick + 20, str(tick), textAnchor="end", fontSize=8))
        drawing.add(Line(25, tick + 23, width - 5, tick + 23, strokeColor=colors.HexColor("#dce4ef")))
    previous = None
    for index, point in enumerate(series):
        x = 25 + index * (width - 30) / (len(series) - 1)
        if index in (0, len(series) - 1):
            drawing.add(String(x, 6, point["day"], fontSize=9, textAnchor="end" if index else "start"))
        if point["mean"] is None:
            previous = None
            continue
        y = 23 + point["mean"]
        if previous:
            drawing.add(Line(*previous, x, y, strokeColor=teal, strokeWidth=2))
        drawing.add(Circle(x, y, 2, fillColor=teal, strokeColor=teal))
        previous = x, y
    return drawing


def export(view, fmt):
    today = view["today"]
    summary = [("Average", today["mean"]), ("Scored hosts", today["scored"]), ("Compared hosts", view["compared"]),
               ("New", view["new"] if view["compared"] else None),
               ("Resolved", view["resolved"] if view["compared"] else None), ("KEV CVEs", view["kev"]),
               ("Exposed critical hosts", view["exposed"])]
    sections = [("Summary", ("Metric", "Value"), summary),
                ("Risk distribution", ("Band", "Hosts"), view["distribution"]), *view["sections"]]
    scope = " · ".join(f"{key}={value}" for key, value in view["filters"].items()) or "All hosts"
    title = "ErrataLens / Patch risk" + (" (Demo)" if view["demo"] else "")
    if fmt == "csv":
        out = io.StringIO(newline="")
        summary.append(("Method", NOTE))
        fields = list(dict.fromkeys(key for _, columns, _ in sections for key in columns))
        writer = csv.writer(out)
        writer.writerow(["Report", "Generated UTC", "Days", "Scope", "Section", *fields])
        for name, columns, rows in sections:
            for row in rows:
                values = dict(zip(columns, row))
                writer.writerow([title, view["generated"], view["days"], safe_cell(scope), name,
                                 *(safe_cell(str(values[k])) if values.get(k) is not None else "" for k in fields)])
        data = out.getvalue()
    else:
        out = io.BytesIO()
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(out, title=title, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
        story = [Paragraph(title, styles["Title"]),
                 Paragraph(f'{view["generated"]} UTC · {view["days"]} days · {escape(scope)}', styles["BodyText"]),
                 Paragraph(NOTE, styles["BodyText"])]
        if any(p["scored"] for p in view["series"]):
            story.extend([Paragraph("Average patch risk", styles["Heading2"]), trend_plot(view["series"], doc.width)])
        for name, columns, rows in sections:
            if name in ("Highest-risk hosts", "Operating system"):
                story.append(PageBreak())
            story.append(Paragraph(name, styles["Heading2"]))
            if not rows:
                story.append(Paragraph("No matching data", styles["BodyText"]))
                continue
            table = [[Paragraph(escape(str(v)) if v is not None else "—", styles["BodyText"]) for v in row]
                     for row in [columns, *rows]]
            story.append(LongTable(table, colWidths=[doc.width / len(columns)] * len(columns), repeatRows=1,
                                   style=[("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ccece9")),
                                          ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.whitesmoke]),
                                          ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story.append(Spacer(1, 8))
        doc.build(story)
        data = out.getvalue()
    return Response(data, mimetype="text/csv" if fmt == "csv" else "application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=erratalens-risk.{fmt}"})
