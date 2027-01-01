# SPDX-License-Identifier: Apache-2.0
"""Independent comparisons against trusted RPM-MD security updateinfo."""
import bz2
import ctypes
import gzip
import hashlib
import io
import json
import lzma
import re
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

from defusedxml import ElementTree
import zstandard

SCHEMA = """
CREATE TABLE IF NOT EXISTS rpm_channels (
 source TEXT PRIMARY KEY, checksum TEXT, success INTEGER, error TEXT, skipped INTEGER);
CREATE TABLE IF NOT EXISTS rpm_fixes (
 source TEXT, name TEXT, arch TEXT, advisory TEXT, epoch INTEGER, version TEXT,
 release TEXT, severity TEXT, cves TEXT);
CREATE INDEX IF NOT EXISTS rpm_lookup ON rpm_fixes(source,name,arch);
"""
FIELDS = {"name", "epoch", "version", "release", "arch"}
LIMIT = 128 * 1024 * 1024


def validate(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 15000:
        raise ValueError("Invalid RPM list")
    for p in rows:
        if (not isinstance(p, dict) or p.keys() != FIELDS or type(p["epoch"]) is not int
                or not 0 <= p["epoch"] <= 4294967295 or any(
                    not isinstance(p[k], str) or not 1 <= len(p[k]) <= 256
                    or not p[k].isascii() or not p[k].isprintable() for k in FIELDS - {"epoch"})):
            raise ValueError("Invalid RPM entry")
    return rows


@lru_cache(maxsize=1)
def comparator():
    for soname in ("librpmio.so.10", "librpmio.so.9", "librpmio.so.11", "librpmio.so"):
        try:
            compare = ctypes.CDLL(soname).rpmvercmp
        except (OSError, AttributeError):
            continue
        compare.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        compare.restype = ctypes.c_int
        return compare
    return None


def compare_evr(a, b):
    compare = comparator()
    if not compare:
        raise RuntimeError("Install librpmio for native RPM comparison")
    return (a["epoch"] - b["epoch"] or compare(a["version"].encode(), b["version"].encode())
            or compare(a["release"].encode(), b["release"].encode()))


def load_config(path):
    data = json.loads(Path(path).read_text()) if path else {}
    if not isinstance(data, dict):
        raise ValueError("Expected RPM source mapping")
    for key, sources in data.items():
        if not isinstance(sources, list) or len(key.split("/")) != 3:
            raise ValueError("Invalid RPM channel configuration")
        for source in sources:
            if not isinstance(source, str):
                raise ValueError("Invalid RPM source")
            url = urlsplit(source)
            if not (Path(source).is_absolute() or (url.scheme == "https" and url.hostname
                    and not url.username and not url.password and not url.query and not url.fragment)):
                raise ValueError("Use HTTPS repository roots or absolute local updateinfo files")
    return data


def sources(os_id, version, arch, configured):
    # Never construct a download target from an arbitrary client-supplied URL.
    major = version.split(".")[0]
    for v in (version, major):
        key = f"{os_id}/{v}/{arch}"
        if key in configured:
            return configured[key]
    if arch not in ("x86_64", "aarch64", "ppc64le", "s390x"):
        return []
    if major in ("8", "9", "10"):
        bases = {"almalinux": "https://repo.almalinux.org/almalinux",
                 "rocky": "https://dl.rockylinux.org/pub/rocky"}
        if os_id in bases:
            return [f"{bases[os_id]}/{major}/{repo}/{arch}/os" for repo in ("BaseOS", "AppStream")]
        if os_id == "ol" and arch in ("x86_64", "aarch64"):
            return [f"https://yum.oracle.com/repo/OracleLinux/OL{major}/{repo}/{arch}"
                    for repo in ("baseos/latest", "appstream")]
    if os_id == "fedora" and re.fullmatch(r"[4-9][0-9]", major):
        return [f"https://dl.fedoraproject.org/pub/fedora/linux/updates/{major}/Everything/{arch}"]
    return []


def read(url, limit):
    with urlopen(url, timeout=60) as response:
        if urlsplit(response.geturl()).scheme != "https":
            raise ValueError("HTTPS required")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Metadata too large")
    return data


def metadata(source, previous):
    if source.startswith("/"):
        with open(source, "rb") as stream:
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("Metadata too large")
        digest = hashlib.sha256(data).hexdigest()
    else:
        root = source.rstrip("/") + "/"
        index = ElementTree.fromstring(read(root + "repodata/repomd.xml", 4 * 1024 * 1024))
        record = index.find("{*}data[@type='updateinfo']")
        if record is None:
            raise ValueError("Missing updateinfo")
        location = record.find("{*}location").attrib["href"]
        check = record.find("{*}checksum")
        algorithm = check.attrib["type"]
        if (algorithm not in ("sha256", "sha384", "sha512") or
                not re.fullmatch(r"repodata/[a-zA-Z0-9_.+-]+", location)):
            raise ValueError("Invalid updateinfo metadata")
        digest = check.text.strip().lower()
        if digest == previous:
            return digest, None
        data = read(root + location, LIMIT)
        if hashlib.new(algorithm, data).hexdigest() != digest:
            raise ValueError("Updateinfo checksum mismatch")
    if digest == previous:
        return digest, None
    raw = io.BytesIO(data)
    if data.startswith(b"\x1f\x8b"):
        raw = gzip.GzipFile(fileobj=raw)
    elif data.startswith(b"BZh"):
        raw = bz2.BZ2File(raw)
    elif data.startswith(b"\xfd7zXZ"):
        raw = lzma.LZMAFile(raw)
    elif data.startswith(b"\x28\xb5\x2f\xfd"):
        raw = zstandard.ZstdDecompressor().stream_reader(raw)
    return digest, raw


def parse(stream):
    fixes = []
    skipped = 0
    for _, update in ElementTree.iterparse(stream):
        if update.tag.split("}")[-1] != "update":
            continue
        if update.get("type") == "security" and update.get("status", "final") not in ("withdrawn", "retracted"):
            advisory = update.findtext("{*}id").strip()
            severity = update.findtext("{*}severity") or "Unknown"
            cves = sorted({r.get("id") for r in update.findall("{*}references/{*}reference")
                           if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", r.get("id", ""))})
            for group in update.findall("{*}pkglist/{*}collection"):
                if group.find("{*}module") is not None:
                    skipped += 1
                    continue
                for p in group.findall("{*}package"):
                    a = p.attrib
                    if ".module" in a["release"]:
                        skipped += 1
                        continue
                    fixes.append((a["name"], a["arch"], advisory, int(a.get("epoch") or 0),
                                  a["version"], a["release"], severity, json.dumps(cves)))
        update.clear()
    if not fixes:
        raise ValueError("No non-modular security records")
    return fixes, skipped


def sync(db, source):
    old = db.execute("SELECT checksum FROM rpm_channels WHERE source=?", (source,)).fetchone()
    try:
        digest, raw = metadata(source, old[0] if old else None)
        if raw is not None:
            with raw:
                fixes, skipped = parse(raw)
        with db:
            if raw is not None:
                db.execute("DELETE FROM rpm_fixes WHERE source=?", (source,))
                db.executemany("INSERT INTO rpm_fixes VALUES(?,?,?,?,?,?,?,?,?)",
                               ((source, *fix) for fix in fixes))
                db.execute("INSERT OR REPLACE INTO rpm_channels(source,checksum,skipped) VALUES(?,?,?)",
                           (source, digest, skipped))
            db.execute("UPDATE rpm_channels SET success=?,error=NULL WHERE source=?", (int(time.time()), source))
    except Exception as exc:
        error = str(exc) if type(exc) is ValueError else type(exc).__name__
        with db:
            db.execute("""INSERT INTO rpm_channels(source,error) VALUES(?,?)
                          ON CONFLICT(source) DO UPDATE SET error=excluded.error""", (source, error[:100]))


def active_sources(db, configured):
    active = {}
    for _, report in active_reports(db):
        key = report["os_id"], report["os_version"], report["arch"]
        for source in sources(*key, configured):
            active.setdefault(source, set()).add(" ".join(key))
    return active


def evr(p):
    return f'{p["epoch"]}:{p["version"]}-{p["release"]}'


def assessment(db, report, stale, configured):
    result = dict(state="No RPM inventory", findings=[], gaps=None, count=len(report.get("rpms", [])),
                  skipped=False)
    if not result["count"]:
        return result
    if stale:
        return dict(result, state="Stale inventory")
    urls = sources(report["os_id"], report["os_version"], report["arch"], configured)
    if not urls:
        return dict(result, state="No vendor channel")
    if not comparator():
        return dict(result, state="Missing librpmio")
    packages = {}
    for p in report["rpms"]:
        key = p["name"], p["arch"]
        if ".module" in p["release"]:
            result["skipped"] = True
        elif key not in packages or compare_evr(p, packages[key]) > 0:
            packages[key] = p
    known = {a["id"] for a in report["advisories"]}
    known_cves = {c for a in report["advisories"] for c in a["cves"]}
    findings = {}
    incomplete = False
    for source in urls:
        channel = db.execute("SELECT * FROM rpm_channels WHERE source=?", (source,)).fetchone()
        if not channel or not channel["success"]:
            incomplete = True
            continue
        if channel["error"] or time.time()-channel["success"] > 48*3600:
            incomplete = True
        if channel["skipped"]:
            result["skipped"] = True
        rows = db.execute("""SELECT f.* FROM json_each(?) p CROSS JOIN rpm_fixes f
            WHERE f.source=? AND f.name=json_extract(p.value,'$[0]') AND f.arch=json_extract(p.value,'$[1]')""",
            (json.dumps(list(packages)), source))
        for fix in rows:
            key = fix["name"], fix["arch"]
            installed = packages[key]
            if compare_evr(installed, fix) >= 0:
                continue
            cves = json.loads(fix["cves"])
            if fix["advisory"] in known:
                status = "Reported"
            elif cves and known_cves.issuperset(cves):
                status = "CVEs reported"
            else:
                status = "Potential gap" if report["status"] == "complete" else "Unknown"
            findings[key, fix["advisory"], evr(fix)] = dict(name=fix["name"], arch=fix["arch"],
                installed=evr(installed), fixed=evr(fix), advisory=fix["advisory"],
                severity=fix["severity"], cves=cves, status=status)
    result["findings"] = [findings[k] for k in sorted(findings)]
    result["state"] = ("Incomplete vendor data" if incomplete else "Updates found" if findings
                       else "Limited coverage" if result["skipped"] else "No matches")
    if not incomplete and report["status"] == "complete":
        result["gaps"] = sum(f["status"] == "Potential gap" for f in findings.values())
    return result


def active_reports(db):
    rows = db.execute("""SELECT h.label, r.* FROM active_hosts h JOIN reports r ON r.rowid=(
        SELECT rowid FROM reports WHERE host_id=h.id ORDER BY observed DESC LIMIT 1)
        WHERE json_type(r.payload,'$.rpms')='array' ORDER BY h.label""")
    for row in rows:
        yield row, json.loads(row["payload"])


def channel_status(db, configured):
    results = []
    for source, platforms in active_sources(db, configured).items():
        row = db.execute("SELECT * FROM rpm_channels WHERE source=?", (source,)).fetchone()
        last = row and row["success"]
        results.append(dict(source=source, platforms=sorted(platforms), error=row and row["error"],
                            last=time.strftime("%Y-%m-%d %H:%M", time.gmtime(last)) if last else "Never",
                            stale=last and time.time()-last > 48*3600))
    return results
