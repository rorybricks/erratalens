# SPDX-License-Identifier: Apache-2.0
import gzip
import io
import json
import re
import tempfile
import time
import unittest
from unittest.mock import patch

import backup
import intelligence as feeds
import risk
from app import connect, create_app


CVE = "CVE-2023-12345"
ADMIN = ("admin", "local-test-password")


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name + "/db"
        self.app = create_app(dict(DATABASE=self.path, ADMIN_PASSWORD=ADMIN[1], TESTING=True,
                                   FEEDS=True, DEMO=False))
        self.client = self.app.test_client()
        self.db = connect(self.path)
        self.addCleanup(self.db.close)

    def test_bulk_readers(self):
        kev = {"count": 1, "vulnerabilities": [{"cveID": CVE}]}
        epss = f"#model_version:v4\ncve,epss,percentile\n{CVE},0.81,0.999\n"
        metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8}}]}
        nvd = {"vulnerabilities": [{"cve": {"id": CVE, "metrics": metrics}}]}
        files = [io.BytesIO(json.dumps(kev).encode()), io.BytesIO(gzip.compress(epss.encode())),
                 io.BytesIO(gzip.compress(json.dumps(nvd).encode()))]
        with patch.object(feeds, "download", side_effect=files) as download:
            self.assertEqual(feeds.kev({CVE}), {CVE: 1})
            self.assertEqual(feeds.epss({CVE}), {CVE: .81})
            self.assertEqual(feeds.nvd({CVE}), {CVE: 9.8})
            for call in download.call_args_list:
                self.assertNotIn(CVE, call.args[0])

    def test_automatic_schedule_and_disabled_mode(self):
        with patch.object(feeds.threading, "Thread") as thread:
            self.app.config["FEEDS"] = False
            feeds.start(self.app, connect)
            thread.assert_not_called()
            self.app.config["FEEDS"] = True
            feeds.start(self.app, connect)
            thread.return_value.start.assert_called_once()
            worker = thread.call_args.kwargs["target"]
            with patch.object(feeds.time, "sleep", side_effect=StopIteration), patch.object(
                    feeds, "targets", return_value={CVE}), patch.dict(
                    feeds.SOURCES, {key: lambda _: {} for key in feeds.SOURCES}):
                with self.assertRaises(StopIteration):
                    worker()
                self.assertEqual(self.db.execute("SELECT count(*) FROM feed_status").fetchone()[0], 3)
                with self.db:
                    self.db.execute("UPDATE feed_job SET finished=finished-86401")
                with patch.object(feeds, "targets", return_value=set()) as targets:
                    feeds.refresh(self.db)
                    targets.assert_called_once()

    def test_daily_refresh_and_independent_failure(self):
        with patch.object(feeds, "targets", return_value={CVE}), patch.dict(
                feeds.SOURCES, {"FIRST EPSS": lambda _: {CVE: .8}, "CISA KEV": lambda _: {},
                                "NVD CVSS": lambda _: {CVE: 9.8}}):
            feeds.refresh(self.db)
            host = dict(id="lab", compliance="Pending", deadline="On track",
                        findings=[dict(severity="Low", cves=[CVE])])
            local = dict(cvss={}, known_exploited=set(), exposed_hosts=set())

            def score():
                return risk.assess(host, feeds.cached(self.db, local))["score"]

            self.assertEqual(score(), 59 + 8)
            feeds.SOURCES["CISA KEV"] = lambda _: {CVE: 1}
            feeds.SOURCES["NVD CVSS"] = lambda _: {}["invalid"]
            feeds.refresh(self.db)
            self.assertEqual(score(), 67)
            feeds.refresh(self.db, manual=True)
            self.assertEqual(score(), 59 + 20)
            self.assertIn("KeyError", self.client.get("/intelligence", auth=ADMIN).text)
            local["cvss"][CVE] = 5
            self.assertEqual(score(), 30 + 20)
            with self.db:
                self.db.execute("UPDATE feed_job SET started=?,finished=NULL", (int(time.time()),))
            with patch.object(feeds, "targets") as targets:
                feeds.refresh(self.db, manual=True)
                targets.assert_not_called()

    def test_admin_refresh_guard(self):
        self.assertEqual(self.client.get("/intelligence").status_code, 401)
        self.assertEqual(self.client.post("/intelligence", auth=ADMIN).status_code, 403)
        page = self.client.get("/intelligence", auth=ADMIN)
        token = re.search(r'name="token" value="([^"]+)"', page.text)[1]
        with patch.object(feeds, "start") as start:
            self.assertEqual(self.client.post("/intelligence", auth=ADMIN, data=dict(token=token)).status_code, 303)
            start.assert_called_once()
            self.app.config["FEEDS"] = False
            self.assertEqual(self.client.post("/intelligence", auth=ADMIN, data=dict(token=token)).status_code, 403)
            self.app.config["DEMO"] = True
            self.assertEqual(self.client.get("/intelligence").status_code, 403)

    def test_legacy_account_backup(self):
        with self.db:
            self.db.execute("DROP TABLE exposure")
        data = io.BytesIO()
        backup.export_data(self.db, data)
        self.assertTrue(data.getvalue().startswith(backup.V2_HEADER))
        self.db.executescript(feeds.SCHEMA)
        data.seek(0)
        self.assertIn("users", backup.import_data(self.db, data))
