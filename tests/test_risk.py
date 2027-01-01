# SPDX-License-Identifier: Apache-2.0
import json
import tempfile
import unittest
from pathlib import Path

import risk
from app import CVE, ID


class RiskTests(unittest.TestCase):
    def score(self, severity, count=1, deadline="On track", **extra):
        host = dict(id="lab", compliance="Pending", deadline=deadline,
                    findings=[dict(id=str(n), severity=severity, cves=["CVE-2099-0001"])
                              for n in range(count)])
        context = risk.load_context(None, CVE, ID)
        context.update(extra)
        return risk.assess(host, context)

    def test_vendor_baseline_and_deadlines(self):
        for severity, points, band in (("Critical", 60, "High"), ("Important", 40, "High"),
                                       ("Moderate", 20, "Medium"), ("Low", 5, "Low"),
                                       ("Unknown", 20, "Medium")):
            result = self.score(severity)
            self.assertEqual((result["score"], result["band"]), (points, band))
        self.assertEqual(self.score("Critical", deadline="Due soon")["score"], 65)
        self.assertEqual(self.score("Critical", deadline="Overdue")["band"], "Critical")
        self.assertEqual(self.score("Important", count=100)["score"], 50)

    def test_context_counted_once_and_capped(self):
        cve = "CVE-2099-0001"
        context = dict(known_exploited={cve}, cvss={cve: 9.8}, exposed_hosts={"lab"})
        result = self.score("Moderate", count=2, **context)
        self.assertEqual(result["score"], 59 + 2 + 20 + 10)
        self.assertEqual(result["exploited"], [cve])
        self.assertEqual(self.score("Critical", count=8, deadline="Overdue", **context)["score"], 100)
        self.assertEqual(self.score("Important", cvss={cve: 3.5})["score"], 40)
        self.assertEqual(self.score("Low", known_exploited={"CVE-2099-0002"}, exposed_hosts={"x"})["score"], 5)

    def test_reject_bad_context(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "risk.json"
            for data in ([], {"other": True}, {"known_exploited": ["bad"]}, {"exposed_hosts": "lab"},
                         {"cvss": {"CVE-2099-0001": 11}}, {"cvss": {"CVE-2099-0001": True}}):
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    risk.load_context(path, CVE, ID)
