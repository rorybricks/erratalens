# SPDX-License-Identifier: Apache-2.0
"""Bulk vulnerability data for CVEs in active hosts' latest complete reports."""
import csv
import gzip
import io
import json
import re
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from urllib.request import Request, urlopen

import ijson
import rpm_vendor

SCHEMA = """
CREATE TABLE IF NOT EXISTS exposure (
 host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
 exposed INTEGER NOT NULL CHECK(exposed IN (0,1)));
CREATE TABLE IF NOT EXISTS intelligence (
 source TEXT, cve TEXT, value REAL NOT NULL, PRIMARY KEY(source,cve));
CREATE TABLE IF NOT EXISTS feed_status (
 source TEXT PRIMARY KEY, success INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS feed_job (
 id INTEGER PRIMARY KEY CHECK(id=1), started INTEGER, finished INTEGER);
"""
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS = "https://epss.cyentia.com/epss_scores-current.csv.gz"
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
DAY = 86400
LEASE = 3600


def download(url):
    return urlopen(Request(url, headers={"User-Agent": "ErrataLens/1.0"}), timeout=45)


def kev(wanted):
    with download(KEV) as stream:
        catalog = json.loads(stream.read(16 * 1024 * 1024))
    records = catalog["vulnerabilities"]
    if not records or len(records) != catalog["count"]:
        raise ValueError("Incomplete KEV catalog")
    return {entry["cveID"]: 1 for entry in records if entry["cveID"] in wanted}


def epss(wanted):
    result = {}
    with download(EPSS) as stream, gzip.GzipFile(fileobj=stream) as raw:
        lines = io.TextIOWrapper(raw, encoding="utf-8")
        rows = csv.DictReader(line for line in lines if not line.startswith("#"))
        if not {"cve", "epss"}.issubset(rows.fieldnames or []):
            raise ValueError("Invalid EPSS header")
        count = 0
        for row in rows:
            value = float(row["epss"])
            if not 0 <= value <= 1:
                raise ValueError("Invalid EPSS value")
            count += 1
            if row["cve"] in wanted:
                result[row["cve"]] = value
        if not count:
            raise ValueError("Empty EPSS feed")
    return result


def nvd(wanted):
    result = {}
    # NVD groups CVEs before 2002 into its first annual file.
    years = {max(2002, int(cve[4:8])) for cve in wanted}
    for year in sorted(years):
        count = 0
        with download(NVD.format(year)) as stream, gzip.GzipFile(fileobj=stream) as raw:
            for entry in ijson.items(raw, "vulnerabilities.item", use_float=True):
                count += 1
                item = entry["cve"]
                if item["id"] not in wanted:
                    continue
                metrics = item.get("metrics", {})
                for version in ("V40", "V31", "V30", "V2"):
                    ratings = metrics.get("cvssMetric" + version, [])
                    if ratings:
                        primary = next((r for r in ratings if r["type"] == "Primary"), ratings[0])
                        value = primary["cvssData"]["baseScore"]
                        if type(value) not in (int, float) or not 0 <= value <= 10:
                            raise ValueError("Invalid CVSS score")
                        result[item["id"]] = value
                        break
        if not count:
            raise ValueError("Empty NVD feed")
    return result


SOURCES = {"CISA KEV": kev, "FIRST EPSS": epss, "NVD CVSS": nvd}


def targets(db, configured=None):
    rows = db.execute("""SELECT r.payload FROM active_hosts h JOIN reports r ON r.rowid=(
        SELECT rowid FROM reports WHERE host_id=h.id AND status='complete'
        ORDER BY observed DESC LIMIT 1)""")
    year = datetime.now(timezone.utc).year
    wanted = {cve for row in rows for a in json.loads(row[0])["advisories"] for cve in a["cves"]}
    for _, report in rpm_vendor.active_reports(db):
        assessment = rpm_vendor.assessment(db, report, False, configured or {})
        wanted.update(cve for f in assessment["findings"] for cve in f["cves"])
    return {cve for cve in wanted if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve)
            and 1999 <= int(cve[4:8]) <= year}


def cached(db, local):
    scores = {}
    exploited = set(local["known_exploited"])
    probabilities = {}
    for source, cve, value in db.execute("SELECT source,cve,value FROM intelligence"):
        if source == "NVD CVSS":
            scores[cve] = value
        elif source == "CISA KEV":
            exploited.add(cve)
        elif source == "FIRST EPSS":
            probabilities[cve] = value
    scores.update(local["cvss"])
    exposed = set(local["exposed_hosts"])
    overrides = dict(db.execute("SELECT host_id, exposed FROM exposure"))
    for host_id, enabled in overrides.items():
        (exposed.add if enabled else exposed.discard)(host_id)
    return dict(cvss=scores, known_exploited=exploited, epss=probabilities,
                exposed_hosts=exposed, overrides=overrides)


def running(job, now):
    return bool(job and job["finished"] is None and job["started"] > now - LEASE)


def refresh(db, manual=False, configured=None):
    now = int(time.time())
    with db:
        db.execute("BEGIN IMMEDIATE")
        job = db.execute("SELECT * FROM feed_job").fetchone()
        if running(job, now) or (not manual and job and (job["finished"] or 0) > now - DAY):
            return
        db.execute("INSERT OR REPLACE INTO feed_job VALUES(1,?,NULL)", (now,))
    try:
        channels = rpm_vendor.active_sources(db, configured or {})
        for source in channels:
            rpm_vendor.sync(db, source)
        wanted = targets(db, configured)
        if not wanted and channels:
            return
        if not wanted:
            with db:
                db.execute("DELETE FROM feed_job WHERE started=?", (now,))
            return
        for name, fetch in SOURCES.items():
            try:
                values = fetch(wanted)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    if not db.execute("SELECT 1 FROM feed_job WHERE started=?", (now,)).fetchone():
                        return
                    db.execute("DELETE FROM intelligence WHERE source=?", (name,))
                    db.executemany("INSERT INTO intelligence VALUES(?,?,?)",
                                   ((name, key, value) for key, value in values.items()))
                    db.execute("INSERT OR REPLACE INTO feed_status VALUES(?,?,NULL)", (name, int(time.time())))
            except Exception as exc:
                # A bad download never replaces the last successful snapshot.
                error = f"HTTP {exc.code}" if hasattr(exc, "code") else type(exc).__name__
                with db:
                    db.execute("""INSERT INTO feed_status(source,error)
                        SELECT ?,? FROM feed_job WHERE started=?
                        ON CONFLICT(source) DO UPDATE SET error=excluded.error""", (name, error, now))
    finally:
        with db:
            db.execute("UPDATE feed_job SET finished=? WHERE started=?", (int(time.time()), now))


def start(app, connect, manual=False):
    if app.config["DEMO"] or not app.config["FEEDS"]:
        return

    def worker():
        while True:
            try:
                with closing(connect(app.config["DATABASE"])) as db:
                    refresh(db, manual, app.config["RPM_CHANNELS"])
            except Exception:
                app.logger.exception("Feed refresh failed")
            if manual:
                return
            time.sleep(300)

    threading.Thread(target=worker, daemon=True, name="feed-refresh").start()


def status(db, configured=None):
    now = int(time.time())
    job = db.execute("SELECT * FROM feed_job").fetchone()
    rows = {r["source"]: r for r in db.execute("SELECT * FROM feed_status")}
    counts = dict(db.execute("SELECT source,count(*) FROM intelligence GROUP BY source"))
    feeds = []
    for name in SOURCES:
        record = rows.get(name)
        last = record and record["success"]
        feeds.append(dict(name=name, count=counts.get(name, 0), error=record and record["error"],
                          stale=last and now - last > DAY + 600,
                          last=datetime.fromtimestamp(last, timezone.utc).strftime("%Y-%m-%d %H:%M") if last else "Never"))
    return dict(feeds=feeds, running=running(job, now), target_count=len(targets(db, configured)),
                channels=rpm_vendor.channel_status(db, configured or {}))
