# SPDX-License-Identifier: Apache-2.0
"""Evaluate declarative health rules over reported facts. No host commands."""
import hashlib
import json
import operator
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from inventory import describe

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisor_reviews (
 host_id TEXT REFERENCES hosts(id) ON DELETE CASCADE, rule_id TEXT, revision TEXT,
 first_seen TEXT, actor TEXT, reason TEXT, expires TEXT,
 PRIMARY KEY(host_id,rule_id));
"""
LEVELS = ("Critical", "High", "Medium", "Low")
OPERATORS = dict(eq=operator.eq, ne=operator.ne, gt=operator.gt, gte=operator.ge,
                 lt=operator.lt, lte=operator.le)
FACTS = {**dict.fromkeys(("root_used_percent", "root_inode_percent", "failed_services",
                         "certificate_days", "support_days", "patch_age", "uptime_seconds", "memory_bytes",
                         "cpu_count", "package_count"), int),
         **dict.fromkeys(("kernel_mismatch", "reboot_required", "repository_complete",
                         "firewalld_active", "ssh_root_login", "ssh_password_auth", "time_synced"), bool),
         **dict.fromkeys(("selinux", "crypto_policy", "virtualization", "os_id", "os_version"), str)}


def load_rules(path=None):
    rules = {}
    for file in [Path(__file__).with_suffix(".yaml")] + ([Path(path)] if path else []):
        raw = file.read_text(encoding="utf-8")
        if len(raw) > 262144:
            raise ValueError("Advisor rule file too large")
        items = yaml.safe_load(raw)
        if not isinstance(items, list) or len(items) > 100:
            raise ValueError("Expected a list of up to 100 Advisor rules")
        for rule in items:
            if not isinstance(rule, dict) or set(rule) != {"id","title","severity","fact","op","value","impact","remediation"}:
                raise ValueError("Invalid Advisor fields")
            if any(type(v) is not str or not v.strip() or len(v) > 1000 for k,v in rule.items() if k != "value"):
                raise ValueError("Invalid Advisor rule text")
            key, fact, op = rule["id"], rule["fact"], rule["op"]
            if (not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", key) or key in rules or rule["severity"] not in LEVELS
                    or fact not in FACTS or type(rule["value"]) is not FACTS[fact] or op not in OPERATORS
                    or (FACTS[fact] is not int and op not in ("eq", "ne"))):
                raise ValueError(f"Invalid or duplicate Advisor rule {key}")
            revision = hashlib.sha256(json.dumps(rule, sort_keys=True).encode()).hexdigest()
            rules[key] = dict(rule, revision=revision)
    return rules


def evidence(row, at):
    observed = datetime.fromisoformat(row["observed"])
    report = dict(os_id=row["os"], os_version=row["version"], inventory=json.loads(row["facts"] or "{}"))
    facts = describe(report, observed, at)
    facts.update(os_id=row["os"], os_version=row["version"], repository_complete=row["status"] == "complete")
    if row["reboot"] is not None:
        facts["reboot_required"] = bool(row["reboot"])
    if "certificate_expiry" in facts:
        facts["certificate_days"] = (datetime.fromtimestamp(facts["certificate_expiry"], at.tzinfo) - at).days
    if "lifecycle" in facts:
        facts["support_days"] = facts["lifecycle"]["days"]
    if "latest_kernel" in facts and row["kernel"] not in (None, "unknown"):
        facts["kernel_mismatch"] = row["kernel"] != facts["latest_kernel"]
    if "root_disk" in facts:
        disk = facts["root_disk"]
        facts["root_used_percent"] = 100 * disk["used"] // disk["total"]
    return facts


def matches(rule, facts):
    value = facts.get(rule["fact"])
    if value is not None:
        return OPERATORS[rule["op"]](value, rule["value"])


def evaluate(db, rules, now, hours, host_id=None):
    cutoff = now - timedelta(hours=hours)
    rows = db.execute("""SELECT h.id,h.label,t.team,t.environment FROM active_hosts h
        LEFT JOIN host_tags t ON t.host_id=h.id WHERE (? IS NULL OR h.id=?) ORDER BY h.label,h.id""",
                      (host_id, host_id))
    reviews = {(r["host_id"], r["rule_id"]): r for r in db.execute("SELECT * FROM advisor_reviews")}
    findings = []
    counts = Counter()
    coverage = []
    for host in rows:
        reports = db.execute("""SELECT observed,received,status,json_extract(payload,'$.inventory') facts,
            json_extract(payload,'$.running_kernel') kernel,json_extract(payload,'$.os_id') os,
            json_extract(payload,'$.os_version') version,json_extract(payload,'$.reboot_required') reboot
            FROM reports WHERE host_id=? ORDER BY observed DESC""", (host["id"],))
        latest = next(reports, None)
        fresh = latest and min(datetime.fromisoformat(latest[k]) for k in ("observed","received")) >= cutoff
        facts = evidence(latest, now) if fresh else {}
        pending = {}
        missing = []
        for key, rule in rules.items():
            state = matches(rule, facts)
            if state is None:
                missing.append(rule["title"])
            elif state:
                pending[key] = dict(rule=rule, host=host, value=facts[rule["fact"]],
                                    first=latest["observed"], last=latest["observed"])
        coverage.append(dict(host=host, missing=missing, fresh=fresh, issues=len(pending)))
        # Walk backwards only while current findings still need an onset date.
        active = pending.copy()
        while active:
            prior = next(reports, None)
            if not prior:
                break
            before = evidence(prior, datetime.fromisoformat(prior["observed"]))
            for key, finding in list(active.items()):
                state = matches(finding["rule"], before)
                if state is False:
                    del active[key]
                elif state:
                    finding["first"] = prior["observed"]
        for key, finding in pending.items():
            review = reviews.get((host["id"], key))
            if review and (review["revision"] != rules[key]["revision"] or review["first_seen"] != finding["first"]
                           or (review["expires"] and datetime.fromisoformat(review["expires"]) <= now)):
                review = None
            status = "Open" if not review else "Exception" if review["expires"] else "Acknowledged"
            counts[status] += 1
            findings.append(dict(finding, status=status, review=review))
    findings.sort(key=lambda f: (f["status"] != "Open", LEVELS.index(f["rule"]["severity"]), f["first"]))
    return dict(findings=findings, coverage=coverage, counts=counts, levels=LEVELS,
                affected=len({f["host"]["id"] for f in findings}), rules=rules,
                unknown=sum(bool(c["missing"]) for c in coverage))
