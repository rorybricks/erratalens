# SPDX-License-Identifier: Apache-2.0
# Original starter portions: MIT; see LICENSES/MIT-starter.txt.
"""ErrataLens: a deliberately narrow, advisory-snapshot dashboard."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import accounts
import advisor
import advisories
import alerts
import backup
import compliance
import trends
import sla
import risk
import rpm_vendor
import risk_dashboard as risk_views
import intelligence
from inventory import describe, validate_inventory
from fleet import fleet_view, export_report
import click
from flask import Flask, abort, g, jsonify, render_template, request, Response, redirect, send_file, url_for

UTC = timezone.utc
ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SEVERITIES = ("Critical", "Important", "Moderate", "Low", "Unknown")
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS patch_policy (
 severity TEXT PRIMARY KEY, days INTEGER NOT NULL CHECK(days BETWEEN 1 AND 3650));
CREATE TABLE IF NOT EXISTS hosts (
 id TEXT PRIMARY KEY, label TEXT NOT NULL, repos TEXT NOT NULL, token_hash TEXT,
 registered TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host_archives (
 host_id TEXT NOT NULL REFERENCES hosts(id), archived TEXT NOT NULL, restored TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS current_archive ON host_archives(host_id) WHERE restored IS NULL;
CREATE INDEX IF NOT EXISTS archive_history ON host_archives(host_id, archived, restored);
CREATE VIEW IF NOT EXISTS active_hosts AS
 SELECT * FROM hosts WHERE id NOT IN (SELECT host_id FROM host_archives WHERE restored IS NULL);
CREATE TABLE IF NOT EXISTS host_tags (
 host_id TEXT PRIMARY KEY REFERENCES hosts(id), team TEXT NOT NULL, environment TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS submitted_host_forms (
 digest TEXT PRIMARY KEY, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS enrollments (
 token_hash TEXT PRIMARY KEY, host_id TEXT UNIQUE NOT NULL REFERENCES hosts(id),
 expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports (
 host_id TEXT NOT NULL REFERENCES hosts(id),
 id TEXT NOT NULL, observed TEXT NOT NULL, received TEXT NOT NULL,
 status TEXT NOT NULL, payload TEXT NOT NULL, fingerprint TEXT NOT NULL,
 PRIMARY KEY (host_id,id));
CREATE INDEX IF NOT EXISTS reports_receipt ON reports(host_id,received DESC,observed DESC);
CREATE INDEX IF NOT EXISTS reports_latest ON reports(host_id,observed DESC);
"""

def now():
    return datetime.now(UTC)

def stamp(t):
    return t.astimezone(UTC).isoformat(timespec="microseconds")

def parse_time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("Invalid observed_at")
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("observed_at needs time zone")
    return d.astimezone(UTC)

def string(value, label, size=128):
    if not isinstance(value, str) or not value.strip() or len(value) > size:
        raise ValueError(f"Invalid {label}")
    return value.strip()

def identifier(value, label):
    value = string(value, label)
    if not ID.fullmatch(value):
        raise ValueError(f"Invalid {label}")
    return value

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

def validate(raw, required, current):
    if not isinstance(raw, dict) or type(raw.get("schema_version")) is not int or raw["schema_version"] != 1:
        raise ValueError("Expected schema_version 1")
    if set(raw)-{"schema_version","host_id","report_id","observed_at","os_id","os_version","arch","running_kernel","reboot_required","collection_method","inventory","status","repos","advisories","rpms"}:
        raise ValueError("Unexpected report fields")
    host = identifier(raw.get("host_id"), "host_id")
    report = identifier(raw.get("report_id"), "report_id")
    observed = parse_time(raw.get("observed_at"))
    if observed > current + timedelta(minutes=5):
        raise ValueError("observed_at is too far in the future")
    os_id = identifier(raw.get("os_id"), "os_id")
    os_version = string(raw.get("os_version"), "os_version", 32)
    arch = identifier(raw.get("arch"), "arch")
    kernel = string(raw.get("running_kernel", "unknown"), "running_kernel", 256)
    if "reboot_required" in raw and type(raw["reboot_required"]) is not bool:
        raise ValueError("Invalid reboot hint")
    if raw.get("collection_method", "agent") not in ("agent", "ansible"):
        raise ValueError("Invalid collection method")
    declared = raw.get("status")
    if declared not in ("complete", "partial", "failed"):
        raise ValueError("Invalid status")
    repos = raw.get("repos")
    if not isinstance(repos, list) or len(repos)>100:
        raise ValueError("Invalid repos")
    by_repo = {}
    for item in repos:
        if not isinstance(item, dict):
            raise ValueError("Invalid repository entry")
        name = identifier(item.get("id"), "repo id")
        state = item.get("state")
        if state not in ("fresh", "skipped", "stale", "no_advisory_metadata", "failed"):
            raise ValueError("Invalid repository state")
        if name in by_repo:
            raise ValueError("Duplicate repository")
        by_repo[name] = state
    complete_coverage = bool(required) and all(by_repo.get(r) == "fresh" for r in required) and all(v=="fresh" for v in by_repo.values())
    status = declared if declared != "complete" or complete_coverage else "partial"
    findings = raw.get("advisories")
    if not isinstance(findings, list) or len(findings)>10000:
        raise ValueError("Invalid advisories")
    normalized = {}
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Invalid advisory")
        aid = identifier(item.get("id"), "advisory id")
        severity = item.get("severity", "Unknown")
        if severity not in SEVERITIES:
            raise ValueError("Invalid vendor severity")
        pkgs, cves = item.get("packages", []), item.get("cves", [])
        if not isinstance(pkgs, list) or len(pkgs)>1000 or not isinstance(cves,list) or len(cves)>4096:
            raise ValueError("Invalid packages or CVEs")
        p = {string(x,"package",256) for x in pkgs}
        c = {string(x,"CVE",64) for x in cves}
        if any(not CVE.fullmatch(v) for v in c):
            raise ValueError("Invalid CVE")
        parsed = normalized.setdefault(aid, {"id":aid, "severity":severity,"packages":set(),"cves":set()})
        if parsed["severity"] != severity:
            raise ValueError("Conflicting severity for advisory")
        parsed["packages"].update(p); parsed["cves"].update(c)
    advisories = [dict(x,packages=sorted(x["packages"]),cves=sorted(x["cves"])) for x in sorted(normalized.values(),key=lambda x:x["id"])]
    # Preserve the stored fingerprint for retries of legacy reports.
    optional = {k: raw[k] for k in ("reboot_required", "collection_method") if k in raw}
    if "rpms" in raw:
        optional["rpms"] = rpm_vendor.validate(raw["rpms"])
    if "inventory" in raw:
        optional["inventory"] = validate_inventory(raw["inventory"])
    return dict(**optional, schema_version=1,host_id=host,report_id=report,observed_at=stamp(observed),os_id=os_id,os_version=os_version,arch=arch,running_kernel=kernel,status=status,declared_status=declared,repos=[{"id":k,"state":v} for k,v in sorted(by_repo.items())],advisories=advisories)

def connect(path):
    conn=sqlite3.connect(path, timeout=10)
    conn.row_factory=sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn

def initialize(path):
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    with connect(path) as db:
        # Concurrent workers upgrading a new database to WAL can get
        # SQLITE_BUSY immediately, even with a busy timeout configured.
        deadline = time.monotonic() + 10
        while True:
            try:
                db.execute("PRAGMA journal_mode=WAL").fetchone()
                break
            except sqlite3.OperationalError as exc:
                if getattr(exc, "sqlite_errorcode", 0) != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        db.executescript(SCHEMA + compliance.SCHEMA + advisor.SCHEMA + accounts.SCHEMA + intelligence.SCHEMA + rpm_vendor.SCHEMA)
        advisories.initialize_history(db)

def latest(db, host_id, complete=False, limit=1):
    return db.execute("SELECT * FROM reports WHERE host_id=?"+(" AND status='complete'" if complete else "")+" ORDER BY observed DESC LIMIT ?",(host_id,limit)).fetchall()

def ingest(db, host, raw, current):
    required=json.loads(host["repos"])
    report=validate(raw, required, current)
    if report["host_id"] != host["id"]:
        raise ValueError("Report host does not match enrolled host")
    payload=json.dumps(report,sort_keys=True,separators=(",",":"))
    fingerprint=digest(payload)
    with db:
        db.execute("BEGIN IMMEDIATE")
        # Credentials may have changed during report validation.
        if not db.execute("SELECT 1 FROM hosts WHERE id=? AND token_hash IS ?",
                          (host["id"], host["token_hash"])).fetchone():
            return "unauthorized", 401
        old=db.execute("SELECT fingerprint FROM reports WHERE host_id=? AND id=?",(host["id"],report["report_id"])).fetchone()
        if old:
            if old["fingerprint"] != fingerprint:
                return "conflict",409
            return "duplicate",200
        prev=latest(db,host["id"])
        if prev and report["observed_at"] <= prev[0]["observed"]:
            return "out_of_order",409
        db.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?)",(host["id"],report["report_id"],report["observed_at"],stamp(current),report["status"],payload,fingerprint))
        advisories.record_history(db, report)
    return report["status"],201

def collection_method(report):
    if not report:
        return "Unknown"
    return "Ansible" if report.get("collection_method") == "ansible" else "Agent"


def is_stale(attempt, current, stale_hours):
    cutoff = current - timedelta(hours=stale_hours)
    return not attempt or any(parse_time(attempt[k]) < cutoff for k in ("received", "observed"))


def summary(db,host,current,stale_hours, vendor_sources=None):
    attempt=latest(db,host["id"])
    goods=latest(db,host["id"],True,2)
    a=attempt[0] if attempt else None
    good=goods[0] if goods else None
    complete=json.loads(good["payload"]) if good else {}
    findings=complete.get("advisories", [])
    detail=json.loads(a["payload"]) if a else {}
    coverage={x["id"]:x["state"] for x in detail.get("repos",[])}
    for r in json.loads(host["repos"]):
        coverage.setdefault(r,"not_reported")
    stale = is_stale(a, current, stale_hours)
    prior=json.loads(goods[1]["payload"])["advisories"] if len(goods)>1 else []
    prior_ids={x["id"] for x in prior}; current_ids={x["id"] for x in findings}
    tags = db.execute("SELECT team, environment FROM host_tags WHERE host_id=?", (host["id"],)).fetchone()
    compliance = trends.compliance(a["status"] if a else None, stale, findings)
    hint = detail.get("reboot_required") if not stale else None
    vendor = rpm_vendor.assessment(db, detail, stale, vendor_sources) if vendor_sources is not None else None
    return dict(vendor=vendor, inventory=describe(detail, parse_time(a["observed"]), current) if a else {},
        method=collection_method(detail), team=tags["team"] if tags else "", environment=tags["environment"] if tags else "",
        compliance=compliance, reboot={True:"Required", False:"No", None:"Unknown"}[hint], id=host["id"],label=host["label"],status=a["status"] if a else "never",
        stale=stale,observed=a["observed"] if a else None,received=a["received"] if a else None,
        good_at=good["observed"] if good else None,good_received=good["received"] if good else None,
        zypp=detail.get("os_id") in ("sles", "sles_sap", "opensuse-leap"),
        apt_based=detail.get("os_id") in ("debian", "ubuntu"), os=detail.get("os_id","unknown")+" "+detail.get("os_version",""),arch=detail.get("arch","unknown"),
        running_kernel=detail.get("running_kernel","unknown"),coverage=coverage,findings=findings,
        finding_os=complete.get("os_id"), finding_version=complete.get("os_version"),
        counts={s:sum(1 for x in findings if x["severity"]==s) for s in SEVERITIES},
        added=sorted(current_ids-prior_ids) if len(goods)>1 else [],resolved=sorted(prior_ids-current_ids) if len(goods)>1 else [])

def create_app(config=None):
    app=Flask(__name__)
    app.config.from_mapping(DATABASE=os.environ.get("ERRATALENS_DB","data/erratalens.sqlite3"),
        ADMIN_PASSWORD=os.environ.get("ERRATALENS_ADMIN_PASSWORD",""),DEMO=os.environ.get("ERRATALENS_DEMO")=="1",
        FEEDS=os.environ.get("ERRATALENS_FEEDS", "1") != "0",
        ADVISOR_RULES=os.environ.get("ERRATALENS_ADVISOR_RULES"),
        RPM_SOURCES=os.environ.get("ERRATALENS_RPM_SOURCES"),
        RISK_FILE=os.environ.get("ERRATALENS_RISK_FILE"),
        STALE_HOURS=24,MAX_CONTENT_LENGTH=2*1024*1024,NOW=now)
    if config: app.config.update(config)
    if not app.config["DEMO"] and len(app.config["ADMIN_PASSWORD"])<16:
        raise RuntimeError("Set ERRATALENS_ADMIN_PASSWORD (16+ characters), or use local demo mode")
    app.config["RPM_CHANNELS"] = rpm_vendor.load_config(app.config["RPM_SOURCES"])
    rules = advisor.load_rules(app.config["ADVISOR_RULES"])
    local_context = risk.load_context(app.config["RISK_FILE"], CVE, ID)
    initialize(app.config["DATABASE"])
    def db():
        if "db" not in g: g.db=connect(app.config["DATABASE"])
        return g.db
    @app.teardown_appcontext
    def close(_error):
        if "db" in g: g.db.close()
    @app.context_processor
    def notification_script():
        g.script_nonce = secrets.token_urlsafe(24)
        return {"script_nonce": g.script_nonce}

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "public, max-age=86400" if request.endpoint == "site_icon" else "no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        scripts = f"'nonce-{g.script_nonce}'" if "script_nonce" in g else "'none'"
        response.headers["Content-Security-Policy"]=f"default-src 'self'; style-src 'self'; script-src {scripts}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response
    # Browsers may fetch site icons separately without dashboard credentials.
    @app.get("/favicon.ico", defaults={"filename": "favicon.ico"})
    @app.get("/favicon.png", defaults={"filename": "favicon.png"})
    @app.get("/apple-touch-icon.png", defaults={"filename": "apple-touch-icon.png"})
    def site_icon(filename):
        return app.send_static_file(filename)

    @app.get("/health")
    def health():
        db().execute("SELECT 1")
        return {"status":"ok"}
    signing_key = secrets.token_bytes(32) if app.config["DEMO"] else app.config["ADMIN_PASSWORD"].encode()

    accounts.register(app, db, signing_key)

    def tag_token(host_id):
        return hmac.new(signing_key, ("tags/" + host_id).encode(), "sha256").hexdigest()

    @app.post("/hosts/<host_id>/tags")
    def save_tags(host_id):
        if not hmac.compare_digest(request.form.get("token", "").encode(), tag_token(host_id).encode()):
            abort(403)
        if not db().execute("SELECT 1 FROM hosts WHERE id=?", (host_id,)).fetchone():
            abort(404)
        tags = [request.form.get(key, "").strip() for key in ("team", "environment")]
        if any(len(value) > 48 or not value.isprintable() for value in tags):
            abort(400)
        exposure = request.form.get("exposure")
        if exposure not in (None, "inherit", "0", "1"):
            abort(400)
        with db():
            db().execute("INSERT OR REPLACE INTO host_tags VALUES (?,?,?)", (host_id, *tags))
            if exposure == "inherit":
                db().execute("DELETE FROM exposure WHERE host_id=?", (host_id,))
            elif exposure is not None:
                db().execute("INSERT OR REPLACE INTO exposure VALUES (?,?)", (host_id, int(exposure)))
        return redirect(url_for("host_detail", host_id=host_id), code=303)

    def risk_context():
        context = intelligence.cached(db(), local_context)
        if app.config["DEMO"]:
            context["known_exploited"].add("CVE-2099-0010")
            context["exposed_hosts"].add("demo-web")
            context["cvss"].update({"CVE-2099-0010": 9.8, "CVE-2099-0011": 7.5})
            context["epss"].update({"CVE-2099-0010": .823, "CVE-2099-0011": .156, "CVE-2099-0012": .032})
        return context

    @app.get("/risk")
    @app.get("/risk.<any(csv,pdf):fmt>")
    def risk_dashboard(fmt=None):
        view = risk_views.dashboard(db(), request.args, app.config["NOW"](), app.config["STALE_HOURS"], risk_context())
        view["demo"] = app.config["DEMO"]
        if fmt:
            return risk_views.export(view, fmt)
        return render_template("risk_dashboard.html", **view)

    def assessed_host(row, current, policy, context):
        host = summary(db(), row, current, app.config["STALE_HOURS"], app.config["RPM_CHANNELS"])
        host["due"], host["deadline"] = sla.next_deadline(db(), host, policy, current)
        host["risk"] = risk.assess(host, context)
        host["exposure"] = context["overrides"].get(host["id"])
        host["band"] = host["risk"]["band"]
        return host

    @app.get("/")
    @app.get("/reports/<fmt>")
    def dashboard(fmt=None):
        current = app.config["NOW"]()
        rows = db().execute("SELECT * FROM active_hosts ORDER BY label, id")
        policy = sla.load_policy(db())
        context = risk_context()
        hosts = [assessed_host(row, current, policy, context) for row in rows]
        view = fleet_view(hosts, request.args, SEVERITIES)
        view.update(demo=app.config["DEMO"], generated=stamp(current)[:16].replace("T", " "))
        if fmt:
            return export_report(fmt, view)
        history_view = trends.history(db(), dict(view["scope"], days="7"), current, app.config["STALE_HOURS"])
        matches = len(view["hosts"])
        per_page = 25
        pages = max(1, (matches + per_page - 1) // per_page)
        page = min(pages, max(1, request.args.get("page", 1, type=int)))
        view["hosts"] = view["hosts"][(page - 1) * per_page:page * per_page]
        return render_template("dashboard.html", **view, series=history_view["series"],
                               matches=matches, pages=pages, page=page)

    @app.get("/history")
    @app.get("/history.csv", endpoint="history_csv", defaults={"download": True})
    def history(download=False):
        view = trends.history(db(), request.args, app.config["NOW"](), app.config["STALE_HOURS"])
        view["demo"] = app.config["DEMO"]
        if download:
            return trends.export_csv(view)
        return render_template("history.html", **view)

    @app.get("/advisories")
    @app.get("/advisories.csv", endpoint="advisory_csv", defaults={"download": True})
    def advisory_explorer(download=False):
        current = app.config["NOW"]()
        view = advisories.explorer(db(), request.args, SEVERITIES,
                                   lambda row: is_stale(row, current, app.config["STALE_HOURS"]))
        view["demo"] = app.config["DEMO"]
        if download:
            return advisories.export_csv(view)
        return render_template("advisories.html", **view)

    @app.get("/vendor")
    def vendor_overview():
        current = app.config["NOW"]()
        hosts = []
        for row, report in rpm_vendor.active_reports(db()):
            stale = is_stale(row, current, app.config["STALE_HOURS"])
            result = rpm_vendor.assessment(db(), report, stale, app.config["RPM_CHANNELS"])
            hosts.append(dict(id=row["host_id"], label=row["label"], os=report["os_id"]+" "+report["os_version"],
                              compliance=trends.compliance(row["status"], stale, report["advisories"]),
                              count=result["count"], state=result["state"], updates=len(result["findings"]),
                              gaps=result["gaps"]))
        return render_template("vendor.html", hosts=hosts)

    @app.cli.command("sync-rpm")
    def sync_rpm():
        """Update trusted RPM channels, including offline files."""
        if app.config["DEMO"]:
            raise click.ClickException("Disabled in demo mode")
        failed = False
        for source in rpm_vendor.active_sources(db(), app.config["RPM_CHANNELS"]):
            if not app.config["FEEDS"] and not source.startswith("/"):
                continue
            rpm_vendor.sync(db(), source)
            error = db().execute("SELECT error FROM rpm_channels WHERE source=?", (source,)).fetchone()[0]
            failed = failed or bool(error)
            click.echo(f"{source} · {error or 'OK'}")
        if failed:
            raise click.ClickException("RPM metadata refresh incomplete")

    @app.get("/compliance")
    def compliance_dashboard():
        return render_template("compliance.html", **compliance.dashboard(db(), request.args, app.config["NOW"]()))

    @app.get("/hosts/<host_id>")
    def host_detail(host_id):
        host=db().execute("SELECT * FROM hosts WHERE id=?",(host_id,)).fetchone()
        if not host: abort(404)
        context = risk_context()
        item = assessed_host(host, app.config["NOW"](), sla.load_policy(db()), context)
        rows = db().execute(
            """SELECT observed, received, status,
                      json_extract(payload, '$.collection_method') AS collection_method,
                      json_extract(payload, '$.reboot_required') AS reboot,
                      CASE WHEN status='complete' THEN json_array_length(payload, '$.advisories') END AS pending
               FROM reports WHERE host_id=? ORDER BY observed DESC LIMIT 20""", (host_id,))
        history = []
        for row in rows:
            attempt = dict(row)
            attempt["method"] = collection_method(attempt)
            history.append(attempt)
        packages = {}
        for advisory in item["findings"]:
            advisory["url"] = advisories.vendor_link(item["finding_os"], item["finding_version"], advisory["id"])
            for name in advisory["packages"]:
                packages.setdefault(name, []).append(advisory["id"])
        return render_template("host.html", h=item, assessment=compliance.latest(db(), host_id), intel=context, packages=packages, token=tag_token(host_id), history=history, demo=app.config["DEMO"])
    @app.post("/api/v1/register")
    def register_api():
        # One-time, expiring credential is issued by an administrator.
        if app.config["DEMO"]: abort(403)
        if not request.is_json: return jsonify(error="JSON required"),415
        raw=request.get_json(silent=True)
        if not isinstance(raw,dict) or set(raw)!={"schema_version","agent_version"} or type(raw.get("schema_version")) is not int or raw["schema_version"]!=1:
            return jsonify(error="Invalid registration"),400
        try:
            identifier(raw.get("agent_version"), "agent_version")
        except ValueError:
            return jsonify(error="Invalid agent version"), 400
        auth=request.authorization
        token=auth.token if auth and auth.type=="bearer" else None
        if not token: return jsonify(error="Unauthorized"),401
        with db():
            db().execute("BEGIN IMMEDIATE")
            enrollment=db().execute("SELECT * FROM enrollments WHERE token_hash=?",(digest(token),)).fetchone()
            if not enrollment or enrollment["expires"]<=stamp(app.config["NOW"]()):
                return jsonify(error="Unauthorized"),401
            host=db().execute("SELECT * FROM hosts WHERE id=?",(enrollment["host_id"],)).fetchone()
            report_token=secrets.token_urlsafe(32)
            db().execute("UPDATE hosts SET token_hash=? WHERE id=?",(digest(report_token),host["id"]))
            db().execute("DELETE FROM enrollments WHERE token_hash=?",(digest(token),))
        return jsonify(system_id=host["id"],token=report_token,required_repos=json.loads(host["repos"])),201
    @app.post("/api/v1/compliance/reports", defaults={"kind": "compliance"})
    @app.post("/api/v1/reports", defaults={"kind": "patch"})
    def report_api(kind):
        # Demo is fixture-only. Live endpoint requires an individually enrolled host token.
        if app.config["DEMO"]: abort(403)
        if not request.is_json: return jsonify(error="JSON required"),415
        raw=request.get_json(silent=True)
        if not isinstance(raw,dict) or not isinstance(raw.get("host_id"),str): return jsonify(error="Invalid report"),400
        host=db().execute("SELECT * FROM hosts WHERE id=?",(raw["host_id"],)).fetchone()
        auth=request.authorization
        token=auth.token if auth and auth.type=="bearer" else None
        if not host or not host["token_hash"] or not token or not hmac.compare_digest(host["token_hash"],digest(token)):
            return jsonify(error="Unauthorized"),401
        try:
            current = app.config["NOW"]()
            if kind == "compliance":
                observed = parse_time(raw.get("observed_at"))
                if observed > current + timedelta(minutes=5):
                    raise ValueError("Future compliance observation")
                raw["observed_at"] = stamp(observed)
                result, code = compliance.store(db(), host, raw)
            else:
                result, code = ingest(db(), host, raw, current)
        except (ValueError, TypeError, OverflowError):
            return jsonify(error="Invalid compliance report" if kind == "compliance" else "Invalid report"), 400
        return jsonify(status=result),code
    def issue_enrollment(label, repo_ids, hours, form_key=None):
        label = string(label, "label", 120)
        if not label.isprintable():
            raise ValueError("Invalid label")
        if not isinstance(repo_ids, (list, tuple)) or not 1 <= len(repo_ids) <= 100:
            raise ValueError("Provide 1 to 100 repository IDs")
        repos = sorted({identifier(r, "repo") for r in repo_ids})
        if type(hours) is not int or not 1 <= hours <= 168:
            raise ValueError("hours must be an integer from 1 to 168")
        host_id = str(uuid.uuid4())
        token = secrets.token_urlsafe(32)
        clock = app.config["NOW"]()
        expires = stamp(clock + timedelta(hours=hours))
        with db():
            # Claim the web form in the same transaction as host creation.
            if form_key:
                deadline = form_key.split("|", 1)[0]
                db().execute("DELETE FROM submitted_host_forms WHERE expires <= ?", (stamp(clock),))
                if deadline <= stamp(clock) or not db().execute(
                        "INSERT OR IGNORE INTO submitted_host_forms VALUES (?,?)",
                        (digest(form_key), deadline)).rowcount:
                    return None
            db().execute("INSERT INTO hosts VALUES (?,?,?,?,?)",
                         (host_id, label, json.dumps(repos), None, stamp(clock)))
            db().execute("INSERT INTO enrollments VALUES (?,?,?)",
                         (digest(token), host_id, expires))
        return dict(host_id=host_id, registration_token=token, expires_at=expires,
                    required_repos=repos)

    def management_token(action, host_id=""):
        # Reject immediate-revoke forms from tabs opened before the confirmation step.
        purpose = "confirm-revoke" if action == "revoke" else action
        message = json.dumps(["management", purpose, host_id]).encode()
        return hmac.new(signing_key, message, "sha256").hexdigest()

    def check_management(action, host_id=""):
        expected = management_token(action, host_id)
        if app.config["DEMO"] or not hmac.compare_digest(
                request.form.get("token", "").encode(), expected.encode()):
            abort(403)

    def health_view(host_id=None):
        return advisor.evaluate(db(), rules, app.config["NOW"](), app.config["STALE_HOURS"], host_id)

    def review_key(finding):
        return [finding["host"]["id"], finding["rule"]["revision"], finding["first"], finding["status"]]

    @app.get("/advisor")
    def health_advisor():
        view = health_view()
        host_id = request.args.get("host")
        severity = request.args.get("severity")
        status = request.args.get("status")
        view["visible"] = [f for f in view["findings"]
                           if (not host_id or f["host"]["id"] == host_id)
                           and (not severity or f["rule"]["severity"] == severity)
                           and (not status or f["status"] == status)]
        for finding in view["visible"]:
            finding["token"] = management_token("advisor", review_key(finding))
        return render_template("advisor.html", **view)

    @app.post("/advisor/<host_id>/<rule_id>")
    def review_finding(host_id, rule_id):
        action = request.form.get("action")
        reason = request.form.get("reason", "").strip()
        days = request.form.get("days", type=int)
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            finding = next((f for f in health_view(host_id)["findings"] if f["rule"]["id"] == rule_id), None)
            if not finding:
                abort(409)
            check_management("advisor", review_key(finding))
            if action == "reopen":
                conn.execute("DELETE FROM advisor_reviews WHERE host_id=? AND rule_id=?", (host_id, rule_id))
            else:
                if action not in ("ack", "exception") or not reason.isprintable() or not 1 <= len(reason) <= 300:
                    abort(400)
                expires = None
                if action == "exception":
                    if not days or not 1 <= days <= 365:
                        abort(400)
                    expires = stamp(app.config["NOW"]() + timedelta(days=days))
                conn.execute("INSERT OR REPLACE INTO advisor_reviews VALUES(?,?,?,?,?,?,?)",
                             (host_id, rule_id, rules[rule_id]["revision"], finding["first"], g.username, reason, expires))
        return redirect(url_for("health_advisor", host=host_id), code=303)

    @app.route("/intelligence", methods=["GET", "POST"])
    def feed_admin():
        if app.config["DEMO"]:
            abort(403)
        if request.method == "POST":
            check_management("feed-refresh")
            if not app.config["FEEDS"]:
                abort(403)
            intelligence.start(app, connect, manual=True)
            return redirect(url_for("feed_admin", requested=1), code=303)
        return render_template("intelligence.html", token=management_token("feed-refresh"),
                               **intelligence.status(db(), app.config["RPM_CHANNELS"]))

    @app.get("/notifications")
    @app.get("/notifications.json", endpoint="notification_state", defaults={"poll": True})
    def notifications(poll=False):
        now_at = app.config["NOW"]()
        states, active = alerts.snapshot(db(), now_at, app.config["STALE_HOURS"])
        if poll:
            return jsonify(states=states, user=g.get("username", ""))
        return render_template("notifications.html", active=active, categories=alerts.CATEGORIES,
                               generated=stamp(now_at)[:16].replace("T", " "), demo=app.config["DEMO"])

    @app.get("/backup")
    def backup_page(error=None):
        if app.config["DEMO"]:
            abort(403)
        can_import = backup.empty(db())
        counts = {table: db().execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                  for table in ("hosts", "reports")}
        return render_template("backup.html", can_import=can_import, counts=counts,
                               token=management_token, error=error)

    @app.post("/backup/export")
    def export_backup():
        check_management("backup-export")
        output = tempfile.TemporaryFile()
        try:
            backup.export_data(db(), output)
            length = output.tell()
            output.seek(0)
            filename = app.config["NOW"]().strftime("erratalens-%Y%m%d-%H%M%S.elbackup")
            response = send_file(output, mimetype="application/octet-stream", as_attachment=True,
                                 download_name=filename, conditional=False)
            response.content_length = length
            return response
        except Exception:
            output.close()
            raise

    @app.post("/backup/import")
    def import_backup():
        if app.config["DEMO"]:
            abort(403)
        request.max_content_length = backup.WEB_LIMIT
        check_management("backup-import")
        upload = request.files.get("backup")
        if not upload or request.form.get("confirm") != "yes":
            return backup_page("Select a trusted backup and confirm the import."), 400
        try:
            backup.import_data(db(), upload.stream)
        except backup.NotEmpty:
            return backup_page("Import requires an empty database. No changes were made."), 409
        except backup.INVALID:
            return backup_page("Invalid, damaged or incompatible backup. No changes were made."), 400
        return redirect(url_for("backup_page", imported=1), code=303)

    @app.cli.command("export-backup")
    def export_backup_cli():
        """Write a full migration backup to standard output."""
        if app.config["DEMO"]:
            raise click.ClickException("Backup disabled in demo mode")
        backup.export_data(db(), click.get_binary_stream("stdout"))

    @app.cli.command("import-backup")
    def import_backup_cli():
        """Restore a trusted backup from standard input into an empty database."""
        if app.config["DEMO"]:
            raise click.ClickException("Import disabled in demo mode")
        try:
            counts = backup.import_data(db(), click.get_binary_stream("stdin"))
        except backup.NotEmpty:
            raise click.ClickException("Import requires an empty database") from None
        except backup.INVALID:
            raise click.ClickException("Invalid, damaged or incompatible backup") from None
        click.echo(f"Imported {counts['hosts']} hosts and {counts['reports']} reports.")

    @app.route("/sla", methods=["GET", "POST"])
    def patch_sla():
        if request.method == "POST":
            check_management("patch-policy")
            values = []
            for severity in sla.DEFAULTS:
                value = request.form.get(severity, "")
                if not re.fullmatch(r"[0-9]{1,4}", value) or not 1 <= int(value) <= 3650:
                    abort(400, "Deadlines must be whole days from 1 to 3650")
                values.append((severity, int(value)))
            with db():
                db().executemany("INSERT OR REPLACE INTO patch_policy VALUES (?,?)", values)
            scope = {k: request.args[k] for k in ("days", "team", "environment") if k in request.args}
            return redirect(url_for("patch_sla", saved=1, **scope), code=303)
        view = sla.dashboard(db(), request.args, app.config["NOW"](), app.config["STALE_HOURS"])
        return render_template("sla.html", **view, demo=app.config["DEMO"],
                               token=management_token("patch-policy"))

    @app.get("/hosts")
    def manage_hosts(error=None):
        rows = db().execute("""
            SELECT h.id, h.label, a.host_id IS NOT NULL AS archived,
                   CASE WHEN h.token_hash IS NOT NULL THEN 'Enabled'
                        WHEN e.expires > ? THEN 'Awaiting registration'
                        WHEN e.host_id IS NOT NULL THEN 'Registration expired'
                        ELSE 'Revoked' END AS reporting
            FROM hosts h LEFT JOIN enrollments e ON e.host_id=h.id
            LEFT JOIN host_archives a ON a.host_id=h.id AND a.restored IS NULL
            ORDER BY archived, h.label, h.id""", (stamp(app.config["NOW"]()),))
        deadline = stamp(app.config["NOW"]() + timedelta(hours=24))
        form_key = deadline + "|" + secrets.token_urlsafe(16)
        return render_template("manage.html", hosts=rows, token=management_token,
                               form_key=form_key, error=error,
                               demo=app.config["DEMO"])

    @app.post("/hosts")
    def add_host():
        form_key = request.form.get("form_key") or abort(403)
        check_management("add", form_key)
        try:
            result = issue_enrollment(request.form.get("label"),
                                      request.form.get("repos", "").split(","), 24, form_key)
        except ValueError as exc:
            return manage_hosts(str(exc)), 400
        if result is None:
            return redirect(url_for("manage_hosts", notice="submitted"), code=303)
        return render_template("registration.html", **result), 201

    @app.get("/hosts/<host_id>/<any(delete,revoke):action>")
    def confirm_host(host_id, action):
        if app.config["DEMO"]:
            abort(403)
        host = db().execute("SELECT id,label FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not host:
            abort(404)
        return render_template("confirm_host.html", host=host, action=action,
                               token=management_token(action, host_id))

    @app.post("/hosts/<host_id>/<action>")
    def change_host(host_id, action):
        if action not in ("archive", "restore", "revoke", "delete"):
            abort(404)
        check_management(action, host_id)
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not conn.execute("SELECT 1 FROM hosts WHERE id=?", (host_id,)).fetchone():
                abort(404)
            current = stamp(app.config["NOW"]())
            if action == "archive":
                conn.execute("INSERT OR IGNORE INTO host_archives VALUES (?,?,NULL)", (host_id, current))
            elif action == "restore":
                conn.execute("UPDATE host_archives SET restored=? WHERE host_id=? AND restored IS NULL",
                             (current, host_id))
            elif action == "revoke":
                revoke_credentials(conn, host_id)
            else:
                for table in ("first_seen", "reports", "host_tags", "enrollments", "host_archives"):
                    conn.execute(f"DELETE FROM {table} WHERE host_id=?", (host_id,))
                conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        return redirect(url_for("manage_hosts"), code=303)

    def revoke_credentials(conn, host_id):
        if conn.execute("UPDATE hosts SET token_hash=NULL WHERE id=?", (host_id,)).rowcount != 1:
            raise click.ClickException("Unknown host")
        conn.execute("DELETE FROM enrollments WHERE host_id=?", (host_id,))

    @app.post("/api/v1/enrollments")
    def enrollment_api():
        # Keep this under the dashboard's admin authentication guard.
        if app.config["DEMO"]:
            return jsonify(error="Enrollment disabled in demo mode"), 403
        if not request.is_json:
            return jsonify(error="JSON required"), 415
        raw = request.get_json(silent=True)
        if not isinstance(raw, dict) or set(raw) - {"label", "repos", "hours"}:
            return jsonify(error="Expected label, repos and optional hours"), 400
        try:
            result = issue_enrollment(raw.get("label"), raw.get("repos"), raw.get("hours", 24))
        except ValueError:
            return jsonify(error="Invalid enrollment label, repositories or expiration"), 400
        return jsonify(result), 201

    @app.cli.command("create-enrollment")
    @click.option("--label",required=True)
    @click.option("--repo",multiple=True,required=True,help="Required repository ID; repeat as needed")
    @click.option("--hours",type=click.IntRange(1,168),default=24,show_default=True)
    def create_enrollment(label,repo,hours):
        """Generate a one-time registration credential for a new host."""
        if app.config["DEMO"]: raise click.ClickException("Enrollment disabled in demo mode")
        try:
            result = issue_enrollment(label, repo, hours)
        except ValueError as exc:
            raise click.ClickException(str(exc))
        click.echo("Host ID: " + result["host_id"])
        click.echo("Registration token (shown once): " + result["registration_token"])

    @app.cli.command("enroll")
    @click.option("--host-id",required=True)
    @click.option("--label",required=True)
    @click.option("--repo",multiple=True,required=True,help="Required repository ID; repeat as needed")
    def enroll(host_id,label,repo):
        try:
            host_id=identifier(host_id,"host_id")
            label=string(label,"label",120)
            repos=sorted(set(identifier(r,"repo") for r in repo))
        except ValueError as e: raise click.ClickException(str(e))
        token=secrets.token_urlsafe(32)
        try:
            with db():
                db().execute("INSERT INTO hosts VALUES (?,?,?,?,?)",(host_id,label,json.dumps(repos),digest(token),stamp(now())))
        except sqlite3.IntegrityError: raise click.ClickException("Host already exists")
        click.echo("Token (shown only once; store securely): "+token)
    @app.cli.command("rotate-token")
    @click.argument("host_id")
    def rotate_token(host_id):
        if app.config["DEMO"]: raise click.ClickException("Token rotation disabled in demo mode")
        token=secrets.token_urlsafe(32)
        with db():
            if db().execute("UPDATE hosts SET token_hash=? WHERE id=?",(digest(token),host_id)).rowcount!=1:
                raise click.ClickException("Unknown host")
            db().execute("DELETE FROM enrollments WHERE host_id=?",(host_id,))
        click.echo("New token (shown only once; store securely): "+token)
    @app.cli.command("revoke")
    @click.argument("host_id")
    def revoke(host_id):
        with db():
            revoke_credentials(db(), host_id)
        click.echo("Token revoked; historical reports retained.")
    @app.cli.command("import-report")
    @click.argument("path",type=click.Path(exists=True,dir_okay=False))
    def import_report(path):
        try:
            with open(path,encoding="utf-8") as f: raw=json.load(f)
            host=db().execute("SELECT * FROM hosts WHERE id=?",(raw["host_id"],)).fetchone()
            if not host: raise ValueError("Unknown host; enroll first")
            result,code=ingest(db(),host,raw,app.config["NOW"]())
            if code>=400: raise ValueError(result)
        except (ValueError,TypeError,KeyError) as e: raise click.ClickException(str(e))
        click.echo(result)
    @app.cli.command("seed-demo")
    def seed_demo():
        if not app.config["DEMO"]: raise click.ClickException("Set ERRATALENS_DEMO=1")
        current=app.config["NOW"]()
        specs=[("demo-web","Web VM","complete",0,True),("demo-db","Database VM","partial",0,True),
               ("demo-worker","Worker VM","complete",2,True),("demo-lab","Lab VM","complete",0,False)]
        for number, (hid,label,status,days,pending) in enumerate(specs, start=10):
            with db():
                db().execute("INSERT OR IGNORE INTO hosts VALUES (?,?,?,?,?)",(hid,label,json.dumps(["baseos","appstream"]),None,stamp(current-timedelta(days=30))))
            if latest(db(),hid): continue
            host=db().execute("SELECT * FROM hosts WHERE id=?",(hid,)).fetchone()
            t=current-timedelta(days=days,minutes=20)
            raw=dict(schema_version=1,host_id=hid,report_id=str(uuid.uuid4()),observed_at=stamp(t),os_id="almalinux",os_version="10",arch="x86_64",running_kernel="demo-kernel",status="complete",repos=[{"id":"baseos","state":"fresh"},{"id":"appstream","state":"fresh"}],advisories=[{"id":"ALSA:DEMO-001","severity":"Important","packages":["demo-package-1.0-2.x86_64"],"cves":["CVE-2099-0001"]}] if pending else [])
            with db():
                db().execute("INSERT OR IGNORE INTO host_tags VALUES (?,?,?)",
                    (hid, "Platform" if hid in ("demo-db","demo-worker") else "Apps",
                     "Staging" if hid == "demo-lab" else "Production"))
            raw["collection_method"] = "ansible" if hid in ("demo-db", "demo-lab") else "agent"
            raw["reboot_required"] = hid == "demo-web"
            raw["running_kernel"] = "6.12.0-55.el10.x86_64"
            raw["inventory"] = dict(
                hostname=hid+".example.org", addresses=["192.0.2."+str(number)],
                cpu_count=8, memory_bytes=16*2**30, root_disk=dict(used=48*2**30, total=100*2**30),
                virtualization="kvm", uptime_seconds=3636000, selinux="Enforcing", package_count=1246,
                latest_kernel="6.12.0-60.el10.x86_64" if raw["reboot_required"] else raw["running_kernel"],
                last_upgrade=int((t-timedelta(days=12)).timestamp()), collector_version="0.1.0")
            raw["inventory"].update(root_inode_percent=24, time_synced=True, failed_services=0,
                                    firewalld_active=True, crypto_policy="DEFAULT", ssh_root_login=False,
                                    ssh_password_auth=hid=="demo-db", certificate_expiry=int(t.timestamp())+8640000)
            if hid == "demo-db":
                raw["inventory"]["root_disk"]["used"] = 94*2**30
                raw["inventory"]["failed_services"] = 2
            if pending:
                for index, severity in enumerate(SEVERITIES[:4]):
                    if index < {"demo-web":4, "demo-db":3, "demo-worker":2}[hid]:
                        raw["advisories"].append(dict(id=f"ALSA:DEMO-01{index}", severity=severity,
                            packages=["demo-library"], cves=[f"CVE-2099-001{index}"]))
            if hid != "demo-worker":
                checks = [("audit", "Enable the audit service", "high"),
                          ("password", "Disable SSH password authentication", "medium"),
                          ("clock", "Synchronize the system clock", "medium"),
                          ("logs", "Restrict access to system logs", "low")]
                results = {"demo-web": ["fail", "pass", "pass", "pass"],
                           "demo-db": ["fail", "fail", "pass", "notchecked"],
                           "demo-lab": ["pass"] * 4}[hid]
                assessment = dict(schema_version=1, host_id=hid, report_id="demo-scan",
                    observed_at=stamp(t - timedelta(hours=number)), scanner="openscap", collection_method="ansible",
                    profile="cis_server_l1" if pending else "standard", content_version="demo",
                    score={"demo-web": 75, "demo-db": 33.3, "demo-lab": 100}[hid],
                    rules=[dict(id=key, title=title, severity=level, result=result)
                           for (key, title, level), result in zip(checks, results)])
                compliance.validate(assessment)
                with db():
                    db().execute("INSERT INTO compliance_reports VALUES (?,?,?,?)",
                                 (hid, assessment["report_id"], assessment["observed_at"], json.dumps(assessment)))
            # Seed a month of synthetic daily checks before the latest snapshot.
            for age in range(29, days, -1):
                when = current - timedelta(days=age)
                prior = dict(raw, report_id=str(uuid.uuid4()), observed_at=stamp(when))
                prior.pop("inventory")
                prior.pop("reboot_required")
                if age == 29 and hid == "demo-web":
                    prior["advisories"] = raw["advisories"][:2] + [
                        dict(id="ALSA:DEMO-099", severity="Low", packages=["demo-old"], cves=["CVE-2099-0099"])]
                elif (age + number) % 13 == 0:
                    prior.update(status="failed", repos=[], advisories=[])
                elif (age // 3 + number) % 5 < 2:
                    prior["advisories"] = []
                ingest(db(), host, prior, when)
            ingest(db(),host,raw,t)
            if status=="partial":
                raw.update(report_id=str(uuid.uuid4()),observed_at=stamp(t+timedelta(minutes=10)),repos=[{"id":"baseos","state":"fresh"},{"id":"appstream","state":"skipped"}],advisories=[])
                ingest(db(),host,raw,t+timedelta(minutes=10))
        click.echo("Synthetic demonstration hosts loaded. No systems were scanned.")
    return app
