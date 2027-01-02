# SPDX-License-Identifier: Apache-2.0
"""Store OpenSCAP assessments independently of patch reports."""
import json
from collections import Counter
from datetime import datetime, timedelta

SCHEMA = """
CREATE TABLE IF NOT EXISTS compliance_reports (
 host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
 id TEXT NOT NULL, observed TEXT NOT NULL, payload TEXT NOT NULL,
 PRIMARY KEY(host_id,id));
CREATE INDEX IF NOT EXISTS compliance_latest ON compliance_reports(host_id,observed DESC);
"""
RESULTS = ("pass", "fail", "error", "unknown", "notapplicable", "notchecked",
           "notselected", "informational", "fixed")
FIELDS = {"schema_version", "host_id", "report_id", "observed_at", "scanner",
          "profile", "content_version", "collection_method", "rules", "score"}


def text(value):
    return isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable() and value.strip()


def validate(report):
    if (not isinstance(report, dict) or set(report) != FIELDS
            or type(report["schema_version"]) is not int or report["schema_version"] != 1
            or report["scanner"] != "openscap" or report["collection_method"] != "ansible"
            or not all(text(report[k]) for k in ("host_id", "report_id", "profile", "content_version"))
            or not isinstance(report["rules"], list) or not 1 <= len(report["rules"]) <= 10000):
        raise ValueError("Invalid compliance report")
    score = report["score"]
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 100):
        raise ValueError("Invalid OpenSCAP score")
    for rule in report["rules"]:
        if (not isinstance(rule, dict) or set(rule) != {"id", "title", "result", "severity"}
                or not text(rule["id"]) or not text(rule["title"])
                or rule["result"] not in RESULTS or rule["severity"] not in ("unknown", "info", "low", "medium", "high")):
            raise ValueError("Invalid XCCDF rule")


def store(db, host, report):
    validate(report)
    payload = json.dumps(report, sort_keys=True, separators=(",", ":"))
    identity = host["id"], report["report_id"]
    with db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM hosts WHERE id=? AND token_hash=?",
                          (host["id"], host["token_hash"])).fetchone():
            return "unauthorized", 401
        old = db.execute("SELECT payload FROM compliance_reports WHERE host_id=? AND id=?", identity).fetchone()
        if old:
            return ("duplicate", 200) if old["payload"] == payload else ("conflict", 409)
        db.execute("INSERT INTO compliance_reports VALUES (?,?,?,?)", (*identity, report["observed_at"], payload))
    return "stored", 201


def latest(db, host_id):
    row = db.execute("SELECT payload FROM compliance_reports WHERE host_id=? ORDER BY observed DESC, rowid DESC LIMIT 1",
                     (host_id,)).fetchone()
    if row:
        report = json.loads(row["payload"])
        report["counts"] = Counter(rule["result"] for rule in report["rules"])
        report["rules"].sort(key=lambda rule: rule["result"] not in ("fail", "error", "unknown"))
        return report


STATUSES = ("Failed", "Incomplete", "Never scanned", "Passed")


def dashboard(db, args, current):
    """Summarize only the most recent assessment of each active host."""
    hosts = db.execute("""
        SELECT h.id,h.label,t.team,t.environment,c.observed,c.payload
        FROM active_hosts h LEFT JOIN host_tags t ON t.host_id=h.id
        LEFT JOIN compliance_reports c ON c.rowid=(
            SELECT r.rowid FROM compliance_reports r WHERE r.host_id=h.id
            ORDER BY r.observed DESC,r.rowid DESC LIMIT 1)
    """)
    choices = {k: set() for k in ("team", "environment", "profile")}
    filters = {k: args.get(k, "").strip() for k in (*choices, "q", "status", "age", "rule")}
    totals = Counter()
    failures = Counter()
    titles = {}
    rows = []
    for host in hosts:
        report = json.loads(host["payload"]) if host["payload"] else {}
        rules = report.get("rules", [])
        counts = Counter(rule["result"] for rule in rules)
        unresolved = sum(counts[k] for k in ("error", "unknown", "notchecked"))
        if not report:
            status = "Never scanned"
        elif counts["fail"]:
            status = "Failed"
        elif unresolved or not counts["pass"]:
            status = "Incomplete"
        else:
            status = "Passed"
        totals[status] += 1
        age = ""
        if report:
            older = datetime.fromisoformat(host["observed"]) < current - timedelta(days=7)
            age = "Over 7 days" if older else "Last 7 days"
        row = dict(id=host["id"], label=host["label"], team=host["team"], environment=host["environment"],
                   observed=host["observed"], profile=report.get("profile"), version=report.get("content_version"),
                   score=report.get("score"), failed=counts["fail"], passed=counts["pass"],
                   unresolved=unresolved, status=status, age=age)
        for key in choices:
            if row[key]:
                choices[key].add(row[key])
        if any(filters[k] and filters[k] != row[k] for k in (*choices, "status", "age")):
            continue
        if filters["q"].casefold() not in (host["label"] + " " + host["id"]).casefold():
            continue
        failed = {rule["id"]: rule["title"] for rule in rules if rule["result"] == "fail"}
        if filters["rule"] and filters["rule"] not in failed:
            continue
        rows.append(row)
        failures.update(failed.keys())
        titles.update(failed)
    rows.sort(key=lambda r: (STATUSES.index(r["status"]), -r["failed"], r["label"].casefold(), r["id"]))
    common = [(key, titles[key], count) for key, count in failures.most_common(5)]
    return dict(rows=rows, total=sum(totals.values()), totals=totals, filters=filters, common=common,
                choices={k: sorted(v) for k, v in choices.items()}, statuses=STATUSES)
