# SPDX-License-Identifier: Apache-2.0
"""Portable, line-oriented ErrataLens snapshots. No SQL comes from the file."""
import hashlib
import json
import re
import sqlite3
from datetime import datetime

# Format v1. Keep parent tables before children and the column order stable.
V1_TABLES = {
    "hosts": "id,label,repos,token_hash,registered",
    "host_tags": "host_id,team,environment",
    "host_archives": "host_id,archived,restored",
    "enrollments": "token_hash,host_id,expires",
    "reports": "host_id,id,observed,received,status,payload,fingerprint",
    "first_seen": "host_id,distro,version,advisory,observed",
    "patch_policy": "severity,days",
    "submitted_host_forms": "digest,expires",
}
V2_TABLES = {
    **V1_TABLES,
    "users": "username,password_hash,role,enabled",
    "user_events": "created,actor,action,target",
}
V3_TABLES = {**V2_TABLES, "exposure": "host_id,exposed"}
V4_TABLES = {**V3_TABLES, "advisor_reviews": "host_id,rule_id,revision,first_seen,actor,reason,expires"}
TABLES = {**V4_TABLES, "compliance_reports": "host_id,id,observed,payload"}
V1_HEADER = b'{"erratalens_backup":1}\n'
V2_HEADER = b'{"erratalens_backup":2}\n'
V3_HEADER = b'{"erratalens_backup":3}\n'
V4_HEADER = b'{"erratalens_backup":4}\n'
HEADER = b'{"erratalens_backup":5}\n'
VERSIONS = {V1_HEADER: V1_TABLES, V2_HEADER: V2_TABLES, V3_HEADER: V3_TABLES, V4_HEADER: V4_TABLES, HEADER: TABLES}
MAX_LINE = 32 * 1024 * 1024
WEB_LIMIT = 512 * 1024 * 1024
INVALID = (ValueError, RecursionError, OverflowError, sqlite3.IntegrityError)
HASH = re.compile(r"[a-f0-9]{64}")


class NotEmpty(Exception):
    pass


def empty(db):
    return not any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in TABLES)


def export_data(db, output):
    """One SQLite read transaction includes committed WAL data across all tables."""
    checksum = hashlib.sha256()

    def write(line):
        if len(line) > MAX_LINE:
            raise ValueError("Backup row too large")
        checksum.update(line)
        output.write(line)

    with db:
        db.execute("BEGIN")
        # Standalone exports can run inside older containers.
        names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        header = next(h for h in reversed(VERSIONS) if names.issuperset(VERSIONS[h]))
        write(header)
        tables = VERSIONS[header]
        for table, columns in tables.items():
            write(json.dumps(table).encode() + b"\n")
            for row in db.execute(f"SELECT {columns} FROM {table}"):
                write(json.dumps(tuple(row), separators=(",", ":")).encode() + b"\n")
            write(b"null\n")
        output.write(json.dumps({"sha256": checksum.hexdigest()}).encode() + b"\n")


def validate_row(table, row):
    for key, value in row.items():
        if value is None and table == "advisor_reviews" and key == "expires":
            continue
        if value is None and key in ("token_hash", "restored") and table != "enrollments":
            continue
        if key in ("enabled", "exposed"):
            if type(value) is not int or value not in (0, 1):
                raise ValueError
        elif key == "days":
            if type(value) is not int or not 1 <= value <= 3650:
                raise ValueError
        elif not isinstance(value, str):
            raise ValueError
        elif key in ("first_seen", "created", "registered", "archived", "restored", "expires", "observed", "received"):
            if datetime.fromisoformat(value).tzinfo is None:
                raise ValueError
        elif key in ("revision", "fingerprint", "token_hash", "digest") and not HASH.fullmatch(value):
            raise ValueError
    if table == "users":
        if (row["username"] == "admin" or not re.fullmatch(r"[a-z][a-z0-9._-]{0,47}", row["username"])
                or row["role"] not in ("admin", "viewer")
                or not re.fullmatch(r"scrypt:32768:8:1\$[a-zA-Z0-9]{16}\$[a-f0-9]{128}", row["password_hash"])):
            raise ValueError
    elif table == "hosts":
        repos = json.loads(row["repos"])
        if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
            raise ValueError
    elif table == "compliance_reports":
        import compliance
        report = json.loads(row["payload"])
        compliance.validate(report)
        if (report["host_id"], report["report_id"], report["observed_at"]) != (row["host_id"], row["id"], row["observed"]):
            raise ValueError
    elif table == "reports":
        payload = row["payload"]
        if hashlib.sha256(payload.encode()).hexdigest() != row["fingerprint"]:
            raise ValueError
        report = json.loads(payload)
        if (not isinstance(report, dict) or report.get("schema_version") != 1
                or report.get("report_id") != row["id"] or row["status"] not in ("complete", "partial", "failed")
                or any(report.get(k) != row[k] for k in ("host_id", "status"))
                or report.get("observed_at") != row["observed"]):
            raise ValueError
    elif table == "patch_policy" and row["severity"] not in ("Critical", "Important", "Moderate", "Low"):
        raise ValueError


def import_data(db, source):
    """Reserve the writer before testing emptiness. Commit only after the footer."""
    checksum = hashlib.sha256()

    def read():
        line = source.readline(MAX_LINE + 1)
        if not line.endswith(b"\n") or len(line) > MAX_LINE:
            raise ValueError
        checksum.update(line)
        return line

    counts = {}
    with db:
        db.execute("BEGIN IMMEDIATE")
        if not empty(db):
            raise NotEmpty
        header = read()
        if header not in VERSIONS:
            raise ValueError
        tables = VERSIONS[header]
        for table, columns in tables.items():
            if json.loads(read()) != table:
                raise ValueError
            names = columns.split(",")
            sql = f"INSERT INTO {table} ({columns}) VALUES ({','.join('?' for _ in names)})"
            counts[table] = 0
            while True:
                values = json.loads(read())
                if values is None:
                    break
                if not isinstance(values, list) or len(values) != len(names):
                    raise ValueError
                validate_row(table, dict(zip(names, values)))
                db.execute(sql, values)
                counts[table] += 1
        expected = {"sha256": checksum.hexdigest()}
        footer = source.readline(128)
        if not footer.endswith(b"\n") or json.loads(footer) != expected or source.read(1):
            raise ValueError
    return counts


if __name__ == "__main__":
    # Run via stdin in an existing container that predates the backup commands.
    import os
    import sys
    from contextlib import closing
    from pathlib import Path

    path = Path(os.environ["ERRATALENS_DB"]).resolve()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        export_data(conn, sys.stdout.buffer)
