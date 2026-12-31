# SPDX-License-Identifier: Apache-2.0
"""Portable, line-oriented ErrataLens snapshots. No SQL comes from the file."""
import hashlib
import json
import re
import sqlite3
from datetime import datetime

# Format v1. Keep parent tables before children and the column order stable.
TABLES = {
    "hosts": "id,label,repos,token_hash,registered",
    "host_tags": "host_id,team,environment",
    "host_archives": "host_id,archived,restored",
    "enrollments": "token_hash,host_id,expires",
    "reports": "host_id,id,observed,received,status,payload,fingerprint",
    "first_seen": "host_id,distro,version,advisory,observed",
    "patch_policy": "severity,days",
    "submitted_host_forms": "digest,expires",
}
HEADER = b'{"erratalens_backup":1}\n'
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
        write(HEADER)
        for table, columns in TABLES.items():
            write(json.dumps(table).encode() + b"\n")
            for row in db.execute(f"SELECT {columns} FROM {table}"):
                write(json.dumps(tuple(row), separators=(",", ":")).encode() + b"\n")
            write(b"null\n")
        output.write(json.dumps({"sha256": checksum.hexdigest()}).encode() + b"\n")


def validate_row(table, row):
    for key, value in row.items():
        if value is None and key in ("token_hash", "restored") and table != "enrollments":
            continue
        if key == "days":
            if type(value) is not int or not 1 <= value <= 3650:
                raise ValueError
        elif not isinstance(value, str):
            raise ValueError
        elif key in ("registered", "archived", "restored", "expires", "observed", "received"):
            if datetime.fromisoformat(value).tzinfo is None:
                raise ValueError
        elif key in ("fingerprint", "token_hash", "digest") and not HASH.fullmatch(value):
            raise ValueError
    if table == "hosts":
        repos = json.loads(row["repos"])
        if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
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
        if read() != HEADER:
            raise ValueError
        for table, columns in TABLES.items():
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
