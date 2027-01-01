# SPDX-License-Identifier: Apache-2.0
"""Shared fleet filtering and report rendering."""
import csv
import io
import textwrap

from risk import BANDS
from flask import abort, Response
from reportlab.pdfgen.canvas import Canvas


def fleet_view(hosts, args, severities):
    options = {
        "team": sorted({h["team"] for h in hosts if h["team"]}),
        "environment": sorted({h["environment"] for h in hosts if h["environment"]}),
        "compliance": ("Compliant", "Pending", "Unknown"),
        "reboot": ("Required", "No", "Unknown"),
        "severity": severities,
        "os": sorted({h["os"] for h in hosts}),
        "band": (*BANDS, "Unknown"),
        "deadline": ("Overdue", "Due soon", "On track", "Unrated", "Clear", "Unknown"),
        "method": ("Agent", "Ansible", "Unknown"),
    }
    filters = {k: args[k].strip() for k in (*options, "q") if args.get(k, "").strip()}
    sorts = {
        "risk": ("Highest risk", lambda h: -h["risk"]["score"] if h["risk"]["score"] is not None else 1),
        "severity": ("Highest severity", lambda h: tuple(-h["counts"][s] for s in severities)),
        "total": ("Most advisories", lambda h: -sum(h["counts"].values())),
        "due": ("Earliest deadline", lambda h: (h["due"] is None, h["due"])),
        "oldest": ("Oldest complete check", lambda h: h["good_at"] or ""),
    }
    if args.get("sort") in sorts:
        filters["sort"] = args["sort"]
    query = filters.get("q", "").casefold()
    severity = filters.get("severity")
    scope = [h for h in hosts if all(h[k] == filters.get(k, h[k]) for k in ("team", "environment"))]
    counts = {s: sum(h["counts"][s] for h in scope) for s in severities}
    compliant = sum(h["compliance"] == "Compliant" for h in scope)
    selected = []
    for h in scope:
        if any(h[k] != filters.get(k, h[k]) for k in ("reboot", "compliance", "method", "os", "deadline", "band")):
            continue
        host_match = any(query in h[k].casefold() for k in ("label", "id"))
        matches = [a for a in h["findings"]
                   if (not severity or a["severity"] == severity)
                   and (host_match or any(query in v.casefold() for v in [a["id"], *a["cves"]]))]
        if matches or (host_match and not severity):
            selected.append(dict(h, matches=matches))
    if "sort" in filters:
        selected.sort(key=sorts[filters["sort"]][1])
    return dict(hosts=selected, filters=filters, options=options, counts=counts,
                sorts={key: label for key, (label, _) in sorts.items()},
                scope={k: filters[k] for k in ("team", "environment") if k in filters},
                overdue=sum(h["deadline"] == "Overdue" for h in scope),
                soon=sum(h["deadline"] == "Due soon" for h in scope),
                total=sum(counts.values()), size=len(scope), compliant=compliant,
                percent=round(100 * compliant / len(scope)) if scope else None,
                attention=sum(h["compliance"] == "Unknown" for h in scope),
                reboots=sum(h["reboot"] == "Required" for h in scope))


def safe_cell(value):
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def csv_report(view):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["Generated UTC", "Source", "Host ID", "Host", "Group", "Environment",
                     "OS", "Collection method", "Latest status", "Freshness", "Compliance", "Reboot", "Last complete UTC",
                     "Advisory", "Severity", "CVEs", "Packages", "Host deadline status", "Next host deadline UTC",
                     "Host risk score", "Host risk band"])
    for h in view["hosts"]:
        risk = h["risk"]
        for a in h["matches"] or [{}]:
            row = [view["generated"], "Demo" if view["demo"] else "Fleet", h["id"], h["label"],
                   h["team"], h["environment"], h["os"], h["method"], h["status"],
                   "Stale / missing" if h["stale"] else "Recent", h["compliance"], h["reboot"],
                   h["good_at"] or "Never", a.get("id", ""), a.get("severity", ""),
                   ", ".join(a.get("cves", [])), ", ".join(a.get("packages", [])),
                   h["deadline"], h["due"].isoformat() if h["due"] else "",
                   str(risk["score"]) if risk["score"] is not None else "", risk["band"]]
            writer.writerow(map(safe_cell, row))
    return out.getvalue()


def pdf_report(view):
    out = io.BytesIO()
    pdf = Canvas(out, pagesize=(612, 792))
    pdf.setTitle("ErrataLens fleet report")

    def page():
        pdf.setFillColorRGB(.06, .16, .25)
        pdf.rect(0, 728, 612, 64, fill=1, stroke=0)
        pdf.setFillColorRGB(1, 1, 1)
        pdf.setFont("Helvetica-Bold", 16)
        pdf.drawString(32, 752, "ErrataLens  /  Fleet report" + ("  (Demo)" if view["demo"] else ""))
        pdf.setFont("Helvetica", 10)
        pdf.drawRightString(580, 752, f'{view["generated"]} UTC   /   {pdf.getPageNumber()}')
        return 700

    y = page()

    def line(value, bold=False):
        nonlocal y
        for part in textwrap.wrap(value, width=66 if bold else 85):
            if y < 40:
                pdf.showPage()
                y = page()
            pdf.setFillColorRGB(*((.05, .37, .39) if bold else (.1, .18, .27)))
            pdf.setFont("Helvetica-Bold" if bold else "Helvetica", 11 if bold else 9)
            pdf.drawString(32, y, part)
            y -= 15

    line(f'{len(view["hosts"])} matching hosts  /  {view["size"]} in scope', True)
    line("Filters: " + (", ".join(f"{k}={v}" for k, v in view["filters"].items()) or "All hosts"))
    line("Findings use the last complete check. Compliance requires a fresh complete check with no pending security advisories in scoped repositories.")
    for h in view["hosts"]:
        y -= 12
        if y < 110:
            pdf.showPage()
            y = page()
        line(f'{h["label"]} ({h["id"]})  /  {h["team"] or "-"}  /  {h["environment"] or "-"}', True)
        line(f'{h["os"]}  |  {h["method"]}  |  {h["status"]} {"(stale or missing)" if h["stale"] else ""}  |  Compliance: {h["compliance"]}  |  Reboot: {h["reboot"]}')
        risk = h["risk"]
        line("Patch risk: " + (f'{risk["score"]}/100 · {risk["band"]}' if risk["score"] is not None else "Unknown"))
        due = h["due"].strftime(" · %Y-%m-%d %H:%M UTC") if h["due"] else ""
        line(f'Last complete UTC: {h["good_at"] or "Never"}  |  Host deadline: {h["deadline"]}{due}')
        for a in h["matches"]:
            line(f'{a["severity"]}  |  {a["id"]}  |  {", ".join(a["cves"]) or "No CVEs reported"}')
    pdf.save()
    return out.getvalue()


def export_report(fmt, view):
    if fmt == "csv":
        data, mime = csv_report(view), "text/csv"
    elif fmt == "pdf":
        data, mime = pdf_report(view), "application/pdf"
    else:
        abort(404)
    return Response(data, mimetype=mime, headers={
        "Content-Disposition": f'attachment; filename="erratalens-fleet.{fmt}"'})
