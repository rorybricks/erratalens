#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only ErrataLens collector. DNF4/5, Zypper and APT adapters."""
import argparse
from email.utils import parsedate_to_datetime
from contextlib import closing
import ipaddress
import shutil
import sqlite3
import bz2
import configparser
import datetime
import fcntl
from functools import lru_cache
import gzip
import hashlib
import http.client
import io
import json
import lzma
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

VERSION = "0.1.0"
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
ROW = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\s+(Critical|Important|Moderate|Low|Unknown)/Sec\.\s+(\S+)$")
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
LIMIT = 64 * 1024 * 1024


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def command(args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding="utf-8", errors="strict", timeout=300,
                          env=dict(os.environ, LC_ALL="C"), check=True)


def valid_repos(values):
    if not isinstance(values, list) or not values or len(values)>100 or any(not isinstance(r,str) or not REPO.fullmatch(r) for r in values):
        raise ValueError("Provide explicit repository IDs without globs")
    return sorted(set(values))


def parse_listing(output):
    """Parse only the documented DNF4 quiet table, never guess at other output."""
    found = {}
    for line in output.splitlines():
        if not line.strip():
            continue
        match = ROW.fullmatch(line.strip())
        if not match:
            raise ValueError("Unexpected DNF advisory output")
        add_advisory(found, *match.groups())
    return found


def add_advisory(found, aid, severity, package):
    entry = found.setdefault(aid, {"id":aid,"severity":severity,"packages":set(),"cves":set()})
    if entry["severity"] != severity:
        raise ValueError("Conflicting advisory severity")
    entry["packages"].add(package)


def parse_dnf5(output):
    """Validate DNF5 advisory list JSON before sharing the DNF4 grouping rules."""
    rows = json.loads(output)
    if not isinstance(rows, list):
        raise ValueError("Unexpected DNF5 response")
    found = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("type") != "security":
            raise ValueError("Unexpected DNF5 advisory")
        aid, package, severity = row.get("name"), row.get("nevra"), row.get("severity")
        if (not isinstance(aid, str) or not REPO.fullmatch(aid)
                or not isinstance(package, str) or not re.fullmatch(r"\S+", package)
                or not isinstance(severity, str)):
            raise ValueError("Invalid DNF5 advisory")
        if severity in ("", "None"):
            severity = "Unknown"
        severity = severity.capitalize()
        if severity not in ("Critical", "Important", "Moderate", "Low", "Unknown"):
            raise ValueError("Unexpected DNF5 severity")
        add_advisory(found, aid, severity, package)
    return found


def tag(element):
    return element.tag.rsplit("}",1)[-1]


def verify_metadata(cache):
    """Ensure this isolated DNF invocation actually acquired updateinfo, and read CVEs."""
    manifests = list(cache.rglob("repomd.xml"))
    if len(manifests)!=1:
        raise ValueError("Cannot verify repository coverage")
    manifest = manifests[0]
    root = ET.parse(manifest).getroot()
    data = [elem for elem in root if tag(elem)=="data" and elem.attrib.get("type")=="updateinfo"]
    if not data:
        return None
    if len(data)!=1:
        raise ValueError("Ambiguous updateinfo metadata")
    entry = data[0]
    loc = next((e for e in entry if tag(e)=="location"),None)
    checksum = next((e for e in entry if tag(e)=="checksum"),None)
    if loc is None or checksum is None or checksum.attrib.get("type") not in ("sha256","sha512") or not checksum.text:
        raise ValueError("Cannot verify updateinfo checksum")
    path = (manifest.parent.parent / loc.attrib.get("href","")).resolve()
    if cache.resolve() not in path.parents or not path.is_file() or path.stat().st_size>LIMIT:
        raise ValueError("Updateinfo metadata unavailable")
    raw_hash = hashlib.new(checksum.attrib["type"])
    with path.open("rb") as stream:
        for chunk in iter(lambda:stream.read(65536), b""):
            raw_hash.update(chunk)
    if raw_hash.hexdigest().lower()!=checksum.text.strip().lower():
        raise ValueError("Updateinfo checksum mismatch")
    opener = {".gz":gzip.open,".bz2":bz2.open,".xz":lzma.open,".xml":open}.get(path.suffix)
    if path.suffix == ".zst":
        with subprocess.Popen(["zstd", "-qdc", "--", str(path)], stdout=subprocess.PIPE) as proc:
            try:
                data_bytes = proc.stdout.read(LIMIT+1)
            finally:
                proc.stdout.close()
            if proc.wait(timeout=30):
                raise ValueError("Cannot decompress updateinfo")
    elif opener:
        with opener(path,"rb") as stream:
            data_bytes = stream.read(LIMIT+1)
    else:
        raise ValueError("Unsupported updateinfo compression")
    if len(data_bytes)>LIMIT:
        raise ValueError("Updateinfo metadata exceeds limit")
    root = ET.fromstring(data_bytes)
    if tag(root)!="updates":
        raise ValueError("Unexpected updateinfo root")
    refs = {}
    for update in root:
        if tag(update)!="update": continue
        aid = next((e.text for e in update if tag(e)=="id"),None)
        if not aid: continue
        cves = refs.setdefault(aid, set())
        for ref in update.iter():
            if tag(ref) != "reference":
                continue
            kind = ref.get("type", "").lower()
            if kind == "cve" and CVE.fullmatch(ref.get("id", "")):
                cves.add(ref.get("id"))
            elif kind == "bugzilla" and aid.startswith("FEDORA-"):
                # Bodhi often identifies a CVE only in the linked bug title.
                cves.update(re.findall(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", ref.get("title", "")))
    return refs


def check_repo(repo, runner=command, *, dnf5=False):
    """Run DNF for one explicit repo with a fresh private cache; errors are not empty results."""
    if not REPO.fullmatch(repo):
        raise ValueError("Invalid repository ID")
    with tempfile.TemporaryDirectory(prefix="erratalens-dnf-") as directory:
        cache=Path(directory)
        args=["dnf","-q","--refresh","--setopt=color=never","--setopt=cacheonly=False",
              "--setopt=cachedir="+str(cache),"--disablerepo=*","--enablerepo="+repo,
              "--setopt="+repo+".skip_if_unavailable=False",
              "updateinfo","list","--security","--available"]
        if dnf5:
            args = ["dnf5", "-q", "--refresh", "--repo=" + repo,
                    "--setopt=system_cachedir=" + str(cache), "--setopt=cachedir=" + str(cache),
                    "--setopt=zchunk=False", "--setopt=" + repo + ".skip_if_unavailable=False",
                    "advisory", "list", "--security", "--available", "--json"]
        try:
            result=runner(args)
            # Quiet mode should emit only rows on stdout. Unexpected warnings can
            # indicate incomplete metadata or plugins; do not mark as complete.
            if result.stderr.strip():
                return "failed", []
            refs=verify_metadata(cache)
            if refs is None:
                return "no_advisory_metadata", []
            found=parse_dnf5(result.stdout) if dnf5 else parse_listing(result.stdout)
            for aid,item in found.items():
                if aid not in refs:
                    raise ValueError("Listed advisory missing from checked metadata")
                item["cves"].update(refs[aid])
            return "fresh", [dict(item,packages=sorted(item["packages"]),cves=sorted(item["cves"])) for _,item in sorted(found.items())]
        except (OSError,ValueError,subprocess.SubprocessError,ET.ParseError,EOFError):
            return "failed", []


def os_info():
    info={}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key,value=line.split("=",1)
            info[key]=value.strip('"\'')
    return info


APT_SUITES = {
    "debian": {"12": "bookworm-security", "13": "trixie-security"},
    "ubuntu": {"22.04": "jammy-security", "24.04": "noble-security", "26.04": "resolute-security"},
}


def debian_packages(with_source=False):
    fields = r"${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n"
    rows = []
    for line in command(["dpkg-query", "-W", "-f", fields]).stdout.splitlines():
        status, name, version, arch, source, source_version = line.split("\t")
        if status not in ("installed", "not-installed", "config-files"):
            raise ValueError("Incomplete dpkg transaction")
        if status == "installed":
            package = dict(name=name, version=version, arch=arch)
            if with_source:
                package.update(source=source, source_version=source_version)
            rows.append(package)
    if not rows:
        raise ValueError("No installed dpkg packages")
    return rows


def deb_newer(version, installed):
    if version == installed:
        return False
    try:
        command(["dpkg", "--compare-versions", version, "gt", installed])
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 1:
            return False
        raise
    return True


def deb_records(text):
    for paragraph in text.strip().split("\n\n"):
        if paragraph.strip():
            yield dict(line.split(": ", 1) for line in paragraph.splitlines()
                       if not line.startswith((" ", "\t")) and ": " in line)


def security_index(target, suite, expected):
    # Use APT's trusted local indexes only. Never refresh or change system APT state.
    if target.get("Trusted") != "yes" or target.get("Origin") != expected["Origin"]:
        raise ValueError("Untrusted APT index")
    prefix, marker, _ = target["Filename"].rpartition("_dists_" + suite + "_")
    if not marker:
        raise ValueError("Unexpected APT path")
    release = Path(prefix + marker + "InRelease").read_text()
    headers = next(deb_records(release.split("\n\n", 1)[1]))
    if any(headers[key] != value for key, value in expected.items()):
        raise ValueError("Wrong suite")
    now = datetime.datetime.now(datetime.timezone.utc)
    issued = parsedate_to_datetime(headers["Date"])
    # Ubuntu security releases normally omit Valid-Until.
    if expected["Origin"] == "Ubuntu" and issued <= now - datetime.timedelta(days=7):
        return None
    if ("Valid-Until" in headers or expected["Origin"] == "Debian") and parsedate_to_datetime(headers["Valid-Until"]) <= now:
        return None
    if issued > now + datetime.timedelta(minutes=5):
        raise ValueError("Future APT release")
    data = command(["/usr/lib/apt/apt-helper", "cat-file", target["Filename"]]).stdout
    encoded = data.encode()
    digest = hashlib.sha256(encoded).hexdigest()
    if not any(line.split() == [digest, str(len(encoded)), target["MetaKey"]]
               for line in release.splitlines() if digest in line):
        raise ValueError("APT index checksum mismatch")
    return data


# The feeds supply notice metadata only. APT remains authoritative for updates.
APT_CACHE = Path("/var/cache/erratalens")
FEED_LIMIT = 16 * 1024 * 1024
FIX_VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~-]*")
NOTICE = re.compile(r"(?:DSA|DLA|USN)-[0-9]+-[0-9]+")


def debian_notices(data, release):
    """Debian security tracker's DSA and DLA lists contain source versions."""
    for block in re.split(r"(?m)(?=^\[)", data.decode("utf-8")):
        header = re.match(r"\[[^\n]+?\]\s+((?:DSA|DLA)-[0-9]+-[0-9]+)\s", block)
        if not header:
            continue
        refs = re.search(r"\{([^}]*)\}", block)
        cves = sorted({c for c in refs[1].split() if CVE.fullmatch(c)}) if refs else []
        for line in block.splitlines():
            parts = line.split()
            if len(parts) == 4 and parts[:2] == [f"[{release}]", "-"] and FIX_VERSION.fullmatch(parts[3]):
                yield parts[2], [], parts[3], header[1], "Unknown", cves


def ubuntu_notices(data, release):
    """Resolve Canonical USN patch criteria to binary lists and fixed versions."""
    patches, tests, objects, states, variables = [], {}, {}, {}, {}
    severity = {"Critical": "Critical", "High": "Important", "Medium": "Moderate", "Low": "Low"}
    parser = ET.XMLPullParser(events=("end",))
    with bz2.BZ2File(io.BytesIO(data)) as stream:
        size = 0
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > 2 * LIMIT:
                raise ValueError("Oversized USN feed")
            parser.feed(chunk)
            for _, node in parser.read_events():
                kind, key = tag(node), node.get("id", "")
                if not key:
                    continue
                if kind == "definition" and node.get("class") == "patch":
                    refs = node.findall("{*}metadata/{*}reference")
                    usns = [r.get("ref_id", "") for r in refs if r.get("source") == "USN"]
                    if len(usns) == 1 and re.fullmatch(r"USN-[0-9]+-[0-9]+", usns[0]):
                        cves = sorted({r.get("ref_id") for r in refs if r.get("source") == "CVE"
                                       and CVE.fullmatch(r.get("ref_id", ""))})
                        level = node.findtext("{*}metadata/{*}advisory/{*}severity")
                        for criterion in node.findall(".//{*}criterion"):
                            # Only the standard release pocket, excluding ESM and kernel runtime tests.
                            source, sep, pocket = criterion.get("comment", "").partition(" source package in ")
                            if sep and pocket.startswith(release + ",") and criterion.get("negate") not in ("true", "1"):
                                patches.append((source, criterion.get("test_ref"), usns[0],
                                                severity.get(level, "Unknown"), cves))
                elif kind == "dpkginfo_test":
                    obj, state = node.find("{*}object"), node.find("{*}state")
                    if obj is not None and state is not None:
                        tests[key] = obj.get("object_ref"), state.get("state_ref")
                elif kind == "dpkginfo_object":
                    name = node.find("{*}name")
                    if name is not None:
                        objects[key] = name.get("var_ref")
                elif kind == "dpkginfo_state":
                    evr = node.find("{*}evr")
                    if evr is not None and evr.get("operation") == "less than" and FIX_VERSION.fullmatch(evr.text or ""):
                        states[key] = evr.text
                elif kind == "constant_variable":
                    variables[key] = [v.text for v in node.findall("{*}value") if v.text]
                node.clear()
    parser.close()
    for source, test, aid, level, cves in patches:
        obj, state = tests.get(test, (None, None))
        binaries = variables.get(objects.get(obj))
        if binaries and state in states:
            yield source, binaries, states[state], aid, level, cves


def notice_feed(url, parser, release, cache):
    try:
        age = datetime.datetime.now().timestamp() - cache.stat().st_mtime
        if 0 <= age < 86400 and cache.stat().st_size <= LIMIT:
            cached = json.loads(cache.read_text())
            if isinstance(cached, list):
                return cached
    except (OSError, ValueError):
        pass
    with urllib.request.urlopen(url, timeout=15) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("Insecure advisory feed")
        data = response.read(FEED_LIMIT + 1)
    if len(data) > FEED_LIMIT:
        raise ValueError("Oversized advisory feed")
    records = list(parser(data, release))
    if records:
        try:
            save(cache, records)
        except OSError:
            pass  # An unprivileged preview may not be able to populate the cache.
    return records


def apt_notices(distro, suite):
    release = suite.removesuffix("-security")
    if distro == "debian":
        base = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data"
        feeds = [(key, f"{base}/{key}/list", debian_notices) for key in ("DSA", "DLA")]
    else:
        feeds = [("USN", f"https://security-metadata.canonical.com/oval/com.ubuntu.{release}.usn.oval.xml.bz2",
                  ubuntu_notices)]
    index = {}
    for key, url, parser in feeds:
        try:
            records = notice_feed(url, parser, release, APT_CACHE / f"{release}-{key}.json")
            for source, binaries, fixed, aid, level, cves in records:
                if (NOTICE.fullmatch(aid) and aid.startswith(key + "-") and FIX_VERSION.fullmatch(fixed)
                        and level in ("Critical", "Important", "Moderate", "Low", "Unknown")
                        and isinstance(binaries, list) and isinstance(cves, list) and len(cves) <= 4096
                        and all(len(c) <= 64 and CVE.fullmatch(c) for c in cves)):
                    index.setdefault(source, []).append((binaries, fixed, aid, level, cves))
        except (OSError, ValueError, TypeError, LookupError, EOFError, ET.ParseError, http.client.HTTPException):
            # A missing feed never clears a pending package or changes APT coverage.
            continue
    return index


def apt_findings(updates, prefix, notices):
    # Multiple binaries often share the same source versions and notices.
    newer = lru_cache(maxsize=4096)(deb_newer)
    findings = {}
    for source, name, package, old, target in updates:
        matched = False
        for binaries, fixed, aid, severity, cves in notices.get(source, []):
            if not old or (binaries and name not in binaries):
                continue
            try:
                if not newer(fixed, old) or newer(fixed, target):
                    continue
            except (OSError, subprocess.SubprocessError):
                continue
            row = findings.setdefault(aid, dict(id=aid, severity=severity, packages=set(), cves=cves))
            row["packages"].add(package)
            matched = True
        if not matched:
            aid = prefix + source.replace("+", "_")
            row = findings.setdefault(aid, dict(id=aid, severity="Unknown", packages=set(), cves=[]))
            row["packages"].add(package)
    return [dict(row, packages=sorted(row["packages"])) for _, row in sorted(findings.items())]


def check_apt(repo, distro, suite, vendor_advisories=True):
    if repo != distro + "-security":
        return "failed", []
    if distro == "ubuntu":
        expected = dict(Origin="Ubuntu", Label="Ubuntu", Suite=suite, Codename=suite.removesuffix("-security"))
        prefix = "UBUNTU:"
    else:
        expected = dict(Origin="Debian", Label="Debian-Security", Codename=suite)
        prefix = "DEB:"
    try:
        native = command(["dpkg", "--print-architecture"]).stdout.strip()
        installed = {(p["name"], p["arch"]): p for p in debian_packages(with_source=True)}
        arches = {a for _, a in installed if a != "all"} | {native}
        covered = set()
        updates = set()
        targets = command(["apt-get", "indextargets", "Identifier: Packages"])
        if targets.stderr.strip():
            return "failed", []
        for target in deb_records(targets.stdout):
            if any(target.get(key) != value for key, value in expected.items()):
                continue
            data = security_index(target, suite, expected)
            if data is None:
                return "stale", []
            if target["Component"] == "main" and data.strip():
                covered.add(target["Architecture"])
            for row in deb_records(data):
                name, arch, version = row["Package"], row["Architecture"], row["Version"]
                old = installed.get((name, arch))
                if old and deb_newer(version, old["version"]):
                    source, _, revision = row.get("Source", name).partition(" ")
                    target = revision.strip("()") if revision else version
                    # Debian notices refer to source versions, including for binary-only rebuilds.
                    previous = old["source_version"] if distro == "debian" else old["version"]
                    if old["source"] != source:
                        previous = None
                    updates.add((source, name, f"{name}:{arch}={version}", previous,
                                 target if distro == "debian" else version))
        if not arches.issubset(covered):
            return "no_advisory_metadata", []
        notices = apt_notices(distro, suite) if updates and vendor_advisories else {}
        return "fresh", apt_findings(updates, prefix, notices)
    except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration,
            OverflowError, subprocess.SubprocessError):
        return "failed", []


def debian_kernel(packages):
    latest = None
    for package in packages:
        if re.fullmatch(r"linux-image-[0-9][A-Za-z0-9.+~-]*", package["name"]):
            if not latest or deb_newer(package["version"], latest["version"]):
                latest = package
    if latest:
        return latest["name"][len("linux-image-"):]


def debian_upgrade():
    # dpkg logs in local time. Count upgrades only after successful configuration.
    pending = set()
    last = None
    for name in ("dpkg.log.1", "dpkg.log"):
        path = Path("/var/log") / name
        if not path.exists():
            continue
        with path.open() as log:
            for line in log:
                parts = line.split()
                if len(parts) != 6:
                    continue
                if parts[2] == "upgrade":
                    pending.add((parts[3], parts[5]))
                elif parts[2:4] == ["status", "installed"] and (parts[4], parts[5]) in pending:
                    pending.remove((parts[4], parts[5]))
                    last = int(datetime.datetime.fromisoformat(" ".join(parts[:2])).timestamp())
    return last


SUSE_IDS = ("sles", "sles_sap", "opensuse-leap")


def zypper_xml(args):
    result = command(args)
    root = ET.fromstring(result.stdout)
    if result.stderr.strip() or root.tag != "stream" or root.find(".//prompt") is not None:
        raise ValueError("Incomplete Zypper output")
    for message in root.iter("message"):
        if message.get("type") in ("error", "warning"):
            raise ValueError("Zypper reported a problem")
    return root


def check_zypp(repo):
    """Ask libzypp to evaluate patch applicability against the installed RPMs."""
    try:
        with tempfile.TemporaryDirectory(prefix="erratalens-zypp-") as cache:
            args = ["zypper", "--non-interactive", "--xmlout", "--cache-dir", cache]
            zypper_xml(args + ["refresh", "--force", repo])
            root = zypper_xml(args + ["--no-refresh", "list-patches", "--all", "--repo", repo])
        status = root.find("update-status")
        if status is None or status.find("update-list") is None:
            raise ValueError("Missing patch list")
        rows = []
        patches = status.findall("update-list/update") + status.findall("blocked-update-list/update")
        if not patches:
            return "no_advisory_metadata", []
        for patch in patches:
            source = patch.find("source")
            if patch.get("kind") != "patch" or source is None or source.get("alias") != repo:
                raise ValueError("Wrong patch source")
            if patch.attrib["category"].lower() != "security":
                continue
            state = patch.attrib["status"]
            if state in ("applied", "not-needed", "retracted"):
                continue
            # Locked security patches ("unwanted") still affect installed packages.
            name = patch.attrib["name"]
            if state not in ("needed", "unwanted") or not REPO.fullmatch(name):
                raise ValueError("Unknown patch status or ID")
            severity = patch.get("severity", "").capitalize()
            if severity not in ("Critical", "Important", "Moderate", "Low"):
                severity = "Unknown"
            cves = {issue.attrib["id"] for issue in patch.findall("issue-list/issue")
                    if issue.get("type", "").lower() == "cve" and CVE.fullmatch(issue.get("id", ""))}
            rows.append(dict(id=name, severity=severity, packages=[], cves=sorted(cves)))
        return "fresh", rows
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, ET.ParseError):
        return "failed", []


def zypp_reboot():
    try:
        command(["zypper", "--non-interactive", "--no-refresh", "needs-rebooting"])
    except subprocess.CalledProcessError as exc:
        return {"reboot_required": True} if exc.returncode == 102 else {}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    return {"reboot_required": False}


def default_repos(info, arch):
    if info.get("ID") in SUSE_IDS:
        if info["ID"] == "opensuse-leap":
            if info.get("VERSION_ID", "").startswith("16."):
                return ["openSUSE:repo-oss"]
            return ["repo-update", "repo-sle-update", "repo-backports-update"]
        raise ValueError("Specify SLES update aliases with --repo (see zypper lr -E)")
    if info.get("ID") in APT_SUITES:
        return [info["ID"] + "-security"]
    if info.get("ID") == "fedora":
        return ["updates"]
    if info.get("ID") == "ol":
        major = info.get("VERSION_ID", "").split(".")[0]
        return ["ol"+major+"_baseos_latest", "ol"+major+"_appstream"]
    if info.get("ID") in ("rocky", "centos"):
        return ["baseos", "appstream"]
    if info.get("ID") == "rhel":
        major = info.get("VERSION_ID", "").split(".")[0]
        return ["rhel-"+major+"-for-"+arch+"-"+name+"-rpms" for name in ("baseos", "appstream")]
    return ["baseos", "appstream", "extras"]


def reboot_hint():
    """Only trust explicit DNF reboot hints. Other errors also exit with 1."""
    try:
        try:
            result = command(["needs-restarting", "-r"])
        except FileNotFoundError:
            result = command(["dnf", "needs-restarting", "-r"])
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 1 and "Reboot is required" in (exc.stdout or ""):
            return {"reboot_required": True}
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        pass
    else:
        if "Reboot should not be necessary" in result.stdout:
            return {"reboot_required": False}
    return {}


def last_upgrade(path="/var/lib/dnf/history.sqlite"):
    """DNF4 history: successful transaction and item, action 6 = Upgrade."""
    with closing(sqlite3.connect("file:" + path + "?mode=ro", uri=True, timeout=1)) as db:
        return db.execute("""
            SELECT max(t.dt_end) FROM trans t JOIN trans_item i ON t.id=i.trans_id
            JOIN rpm r ON r.item_id=i.item_id
            WHERE t.state=1 AND i.state=1 AND i.action=6 AND t.dt_end>0
        """).fetchone()[0]


def latest_kernel():
    # Let DNF compare RPM versions. Lexical ordering misorders kernel releases.
    rows = command(["dnf", "-q", "--cacheonly", "--disablerepo=*", "repoquery",
                    "--installed", "--latest-limit=1", "--arch=" + platform.machine(),
                    "--qf", "%{version}-%{release}.%{arch}", "kernel-core"]).stdout.splitlines()
    if len(rows) == 1 and REPO.fullmatch(rows[0]):
        return rows[0]


def network_addresses():
    interfaces = json.loads(command(["ip", "-j", "address", "show", "scope", "global"]).stdout)
    addresses = set()
    for interface in interfaces:
        for entry in interface.get("addr_info", []):
            if entry.get("scope") == "global":
                address = ipaddress.ip_address(entry["local"])
                if not (address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified):
                    addresses.add(str(address))
    return sorted(addresses)[:32]


def virtualization():
    try:
        value = command(["systemd-detect-virt"]).stdout.strip()
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 1 and (exc.stdout or "").strip() == "none":
            return "none"
        raise
    if REPO.fullmatch(value):
        return value


def health_facts(certificate=""):
    """Read only summary values. Never transmit service lists or configuration files."""
    data = {}

    def output(*args):
        try:
            return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  encoding="utf-8", timeout=5, check=True,
                                  env=dict(os.environ, LC_ALL="C")).stdout.strip()
        except (OSError, UnicodeError, subprocess.SubprocessError):
            return None

    try:
        disk = os.statvfs("/")
        if 0 <= disk.f_ffree <= disk.f_files and disk.f_files:
            data["root_inode_percent"] = 100 * (disk.f_files - disk.f_ffree) // disk.f_files
    except OSError:
        pass
    units = output("systemctl", "list-units", "--type=service", "--state=failed", "--no-legend", "--plain", "--no-pager")
    if units is not None:
        data["failed_services"] = len(units.splitlines())
    state = output("systemctl", "show", "firewalld.service", "-p", "LoadState", "-p", "ActiveState")
    values = dict(line.split("=", 1) for line in (state or "").splitlines() if "=" in line)
    if values.get("LoadState") == "loaded" and values.get("ActiveState") in ("active", "inactive", "failed"):
        data["firewalld_active"] = values["ActiveState"] == "active"
    sync = output("timedatectl", "show", "-p", "NTPSynchronized", "--value")
    if sync in ("yes", "no"):
        data["time_synced"] = sync == "yes"
    policy = output("update-crypto-policies", "--show")
    if policy and re.fullmatch(r"[a-zA-Z0-9_:.-]{1,128}", policy):
        data["crypto_policy"] = policy.split(":")[0]
    for line in (output("sshd", "-T") or "").splitlines():
        key, _, value = line.partition(" ")
        if key == "permitrootlogin" and value in ("yes", "no", "prohibit-password", "without-password", "forced-commands-only"):
            data["ssh_root_login"] = value != "no"
        if key == "passwordauthentication" and value in ("yes", "no"):
            data["ssh_password_auth"] = value == "yes"
    if certificate and Path(certificate).is_absolute():
        expiry = output("openssl", "x509", "-in", certificate, "-noout", "-enddate")
        if expiry and expiry.startswith("notAfter="):
            try:
                instant = parsedate_to_datetime(expiry.split("=", 1)[1])
                if instant.tzinfo and 0 <= instant.timestamp() <= 2**34:
                    data["certificate_expiry"] = int(instant.timestamp())
            except (ValueError, OverflowError, OSError):
                pass
    return data


def inventory(include_network=False, apt_based=False, zypp=False, dnf5=False):
    """Probe independently so unavailable tools never affect advisory coverage."""
    data = {"collector_version": VERSION}

    def probe(key, read):
        try:
            value = read()
        except (OSError, ValueError, IndexError, KeyError, TypeError, AttributeError, OverflowError,
                subprocess.SubprocessError, sqlite3.Error):
            return
        if value is not None:
            data[key] = value

    def memory():
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024

    def disk():
        usage = shutil.disk_usage("/")
        return {"used": usage.used, "total": usage.total}

    probe("cpu_count", os.cpu_count)
    probe("memory_bytes", memory)
    probe("root_disk", disk)
    probe("uptime_seconds", lambda: int(float(Path("/proc/uptime").read_text().split()[0])))
    probe("virtualization", virtualization)
    probe("selinux", lambda: {"Enforcing": "Enforcing", "Permissive": "Permissive",
                             "Disabled": "Disabled"}[command(["getenforce"]).stdout.strip()])
    if apt_based:
        probe("latest_kernel", lambda: debian_kernel(debian_packages()))
        probe("last_upgrade", debian_upgrade)
        probe("package_count", lambda: len(debian_packages()))
    else:
        if not zypp:
            probe("latest_kernel", latest_kernel)
            if not dnf5:
                probe("last_upgrade", last_upgrade)
        probe("package_count", lambda: command(["rpm", "-qa", "--qf", "1\\n"]).stdout.count("1"))
    if include_network:
        probe("hostname", lambda: platform.node()[:253] or None)
        probe("addresses", network_addresses)
    return data


def build_report(host_id, repos, checker=None, *, collect_inventory=True, include_network=False, vendor_advisories=True, include_rpms=False,
                 include_health=False, health_certificate=""):
    repos=valid_repos(repos)
    info=os_info()
    coverage=[]; findings=[]
    distro = info.get("ID")
    major = info.get("VERSION_ID", "").split(".")[0]
    fedora = distro == "fedora" and bool(re.fullmatch(r"[0-9]{2}", major)) and int(major) >= 42
    supported = (fedora or (distro in ("almalinux", "rhel", "rocky", "ol") and major in ("8", "9", "10"))
                 or (distro == "centos" and major in ("9", "10")))
    zypp = distro in SUSE_IDS and info.get("VERSION_ID", "").split(".")[0] in ("15", "16")
    suite = APT_SUITES.get(distro, {}).get(info.get("VERSION_ID"))
    for repo in repos:
        if zypp:
            state, rows = check_zypp(repo)
        elif suite:
            state, rows = check_apt(repo, distro, suite, vendor_advisories)
        elif supported:
            state, rows = checker(repo) if checker else check_repo(repo, dnf5=fedora)
        else:
            state, rows = "failed", []
        coverage.append({"id":repo,"state":state})
        findings.extend(rows)
    fresh=sum(r["state"]=="fresh" for r in coverage)
    status="complete" if fresh==len(repos) else ("partial" if fresh else "failed")
    # Conflicting vendor severity across repos is incomplete, not a clean report.
    merged={}
    for item in findings:
        row=merged.setdefault(item["id"],{"id":item["id"],"severity":item["severity"],"packages":set(),"cves":set()})
        if item["severity"] != row["severity"]:
            status="partial"; row["severity"]="Unknown"
        row["packages"].update(item["packages"]); row["cves"].update(item["cves"])
    if status=="partial" and fresh==len(repos):
        # Server respects declared partial status even when every repo was contacted.
        pass
    report = dict(schema_version=1,host_id=host_id,report_id=str(uuid.uuid4()),
                observed_at=timestamp(),os_id=info.get("ID","unknown"),
                os_version=info.get("VERSION_ID","unknown"),arch=platform.machine(),
                running_kernel=platform.release(),status=status,repos=coverage,
                **({"inventory": inventory(include_network, distro in APT_SUITES, zypp, fedora)} if collect_inventory else {}),
                **(reboot_hint() if supported else {}),
                **(zypp_reboot() if zypp else {}),
                **({"reboot_required": True} if suite and Path("/run/reboot-required").is_file() else {}),
                advisories=[dict(row,packages=sorted(row["packages"]),cves=sorted(row["cves"])) for _,row in sorted(merged.items())])

    if collect_inventory and include_health:
        report["inventory"].update(health_facts(health_certificate))
    if collect_inventory and include_rpms and (supported or zypp):
        try:
            packages = [p for p in installed_packages() if p["name"] != "gpg-pubkey"]
            if packages and len(packages) <= 15000:
                report["rpms"] = packages
                if len(json.dumps(report)) > 2 * 1024 * 1024 - 512:
                    del report["rpms"]
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
        if "rpms" not in report:
            print("RPM inventory unavailable or exceeds report limit", file=sys.stderr)
    return report


def installed_packages():
    if os_info().get("ID") in APT_SUITES:
        return debian_packages()
    result=command(["rpm","-qa","--qf","%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n"])
    rows=[]
    for line in result.stdout.splitlines():
        name,epoch,version,release,arch=line.split("\t")
        rows.append(dict(name=name,epoch=0 if epoch=="(none)" else int(epoch),version=version,release=release,arch=arch))
    return rows


def request(base,endpoint,payload,token):
    parsed=urllib.parse.urlsplit(base)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Server must be an HTTPS URL without credentials, query or fragment")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    req=urllib.request.Request(base.rstrip("/")+endpoint,data=json.dumps(payload).encode(),
        headers={"Content-Type":"application/json","Authorization":"Bearer "+token},method="POST")
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=60) as response:
        raw=response.read(1048577)
        if len(raw)>1048576: raise ValueError("Response too large")
        return json.loads(raw) if raw else {}


def read_private(path):
    if stat.S_IMODE(path.stat().st_mode)&0o077:
        raise ValueError("Credential/state file must not be group/world accessible")
    return path.read_text()


def save(path,data):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=str(path.parent))
    try:
        with os.fdopen(fd,"w") as stream:
            json.dump(data,stream); stream.flush(); os.fsync(stream.fileno())
        os.replace(tmp,str(path))
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def enroll(base,registration_token):
    result=request(base,"/api/v1/register",{"schema_version":1,"agent_version":VERSION},registration_token)
    if not isinstance(result.get("token"),str) or not result["token"] or not isinstance(result.get("system_id"),str) or not REPO.fullmatch(result["system_id"]):
        raise ValueError("Invalid registration response")
    return {"token":result["token"],"system_id":result["system_id"],"server":base,"required_repos":valid_repos(result.get("required_repos"))}


def register_once(path, base, token_path):
    """Serialize first contact so the timer and a manual run cannot race."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (path.parent / ".enrollment.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.exists():
            raise ValueError("Already registered")
        if token_path.is_symlink() or not token_path.is_file():
            raise ValueError("Missing registration token file")
        token = read_private(token_path).strip()
        if not token:
            raise ValueError("Empty registration token")
        state = enroll(base, token)
        # Registration is single-use. Persist before attempting collection.
        save(path, state)
        try:
            if read_private(token_path).strip() == token:
                token_path.unlink()
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            # ProtectSystem=full can make /etc read-only in the timer service.
            print("Remove the consumed registration token file", file=sys.stderr)
        return state


def upload(state,checker=check_repo, **options):
    payload=build_report(state["system_id"],state["required_repos"],checker, **options)
    result=request(state["server"],"/api/v1/reports",payload,state["token"])
    if result.get("status") not in ("complete","partial","failed","duplicate"):
        raise ValueError("Unexpected upload response")
    return payload,result["status"]


def main():
    parser=argparse.ArgumentParser(description="ErrataLens advisory agent")
    parser.add_argument("--config",default="/etc/erratalens/client.conf")
    parser.add_argument("--state",default="/var/lib/erratalens/state.json")
    parser.add_argument("--repo",action="append",help="Required repository for local JSON preview; repeat")
    group=parser.add_mutually_exclusive_group(required=True)
    for action in ("register","upload","status","unregister","json"):
        group.add_argument("--"+action,action="store_true")
    group.add_argument("--version",action="version",version=VERSION)
    args=parser.parse_args()
    path=Path(args.state)
    registered = path.exists()
    state=json.loads(read_private(path)) if registered else {}
    if args.status:
        print(json.dumps({k:v for k,v in state.items() if k!="token"},indent=2) if state else "Not registered")
        return
    if args.unregister:
        if path.exists(): path.unlink()
        print("Local registration removed. Administrator must revoke the server token separately.")
        return
    cfg=configparser.ConfigParser(interpolation=None)
    cfg.read(args.config)
    options = dict(vendor_advisories=cfg.getboolean("apt", "vendor_advisories", fallback=True),
                   collect_inventory=cfg.getboolean("inventory", "enabled", fallback=True),
                   include_health=cfg.getboolean("inventory", "include_health", fallback=False),
                   health_certificate=cfg.get("inventory", "health_certificate", fallback=""),
                   include_rpms=cfg.getboolean("inventory", "include_rpms", fallback=False),
                   include_network=cfg.getboolean("inventory", "include_network", fallback=False))
    if args.json:
        repos=args.repo or state.get("required_repos") or default_repos(os_info(), platform.machine())
        report=build_report(state.get("system_id","local-preview"),repos, **options)
        # The local preview has a stable key. The upload API accepts only booleans.
        report.setdefault("reboot_required", None)
        # The local preview wrapper is never uploaded.
        print(json.dumps({"report":report,"local_installed_packages":installed_packages()},indent=2))
        return
    base=cfg.get("server","url")
    if args.register or not registered:
        state = register_once(path, base, Path(cfg.get("server", "registration_token_file")))
        print("Registered")
        if args.register:
            return
    if not state or state["server"] != base:
        raise ValueError("Register with configured server first")
    payload,status=upload(state, **options)
    state["last_upload"]=payload["observed_at"]
    state["last_report_status"]=status
    save(path,state)
    print("Report uploaded: "+status)
    if status in ("partial","failed"): sys.exit(2)


if __name__=="__main__":
    try: main()
    except (OSError,ValueError,KeyError,configparser.Error,subprocess.SubprocessError) as exc:
        # Keep server URLs, credentials and captured DNF output out of logs.
        print("ErrataLens: "+type(exc).__name__+" (check configuration or collection status)",file=sys.stderr)
        sys.exit(1)
