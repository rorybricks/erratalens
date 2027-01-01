# SPDX-License-Identifier: Apache-2.0
import gzip
import json
from datetime import datetime, timezone
from unittest.mock import Mock
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import connect, create_app, digest, initialize
import intelligence
import rpm_vendor as vendor


XML = b"""<updates>
<update type="security"><id>ALSA-2025:1</id><severity>Important</severity>
<references><reference type="cve" id="CVE-2025-1234"/></references>
<pkglist><collection>
<package name="test" epoch="0" version="1.10" release="1.el9" arch="x86_64"/>
<package name="test" epoch="2" version="1.10" release="1.el9" arch="i686"/>
</collection><collection><module name="test" stream="2"/>
<package name="test" epoch="2" version="2" release="2" arch="x86_64"/>
</collection></pkglist></update>
<update type="bugfix"><id>OTHER</id></update></updates>"""


def package(version="1.9", **kw):
    return dict(dict(name="test", epoch=0, version=version, release="1.el9", arch="x86_64"), **kw)


class VendorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "updateinfo.xml.gz"
        self.file.write_bytes(gzip.compress(XML))
        self.path = dbpath = tmp.name + "/db"
        initialize(dbpath)
        self.db = connect(dbpath)
        self.addCleanup(self.db.close)
        self.config = {"almalinux/9/x86_64": [str(self.file)]}
        self.report = dict(os_id="almalinux", os_version="9.5", arch="x86_64", rpms=[package()],
                           status="complete", advisories=[])
        vendor.sync(self.db, str(self.file))

    def assess(self, **kw):
        return vendor.assessment(self.db, dict(self.report, **kw), False, self.config)

    def test_inventory_and_sources(self):
        for invalid in [[], [package(epoch=True)], [package(epoch=-1)], [package(version="a\0b")],
                        [package(extra=True)], [package()] * 15001]:
            with self.assertRaises(ValueError):
                vendor.validate(invalid)
        self.assertEqual(vendor.validate([package()]), [package()])
        self.assertEqual(vendor.sources("rhel", "9", "x86_64", self.config), [])
        self.assertEqual(vendor.sources("fedora", "43", "../", {}), [])
        self.assertEqual(self.assess(os_id="rhel")["state"], "No vendor channel")
        self.assertEqual(self.assess(rpms=[])["state"], "No RPM inventory")
        self.assertIsNone(vendor.assessment(self.db, self.report, True, self.config)["gaps"])

    def test_metadata_checksum(self):
        data = self.file.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        index = f"""<repomd xmlns="https://example.org">
        <data type="updateinfo"><checksum type="sha256">{digest}</checksum>
        <location href="repodata/updateinfo.xml.gz"/></data></repomd>""".encode()
        with patch.object(vendor, "read", side_effect=[index, data, index.replace(digest.encode(), b"0"*64), b"wrong"]):
            url = "https://example.org/repo"
            vendor.sync(self.db, url)
            vendor.sync(self.db, url)
        row = self.db.execute("SELECT * FROM rpm_channels WHERE source=?", (url,)).fetchone()
        self.assertEqual(row["checksum"], digest)
        self.assertIn("checksum", row["error"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM rpm_fixes WHERE source=?", (url,)).fetchone()[0], 2)

    @unittest.skipUnless(vendor.comparator(), "Install librpmio")
    def test_native_version_comparison(self):
        for a,b in (("1.9", "1.10"), ("1.0~rc1", "1.0"), ("1.0", "1.0^git")):
            self.assertLess(vendor.compare_evr(package(a), package(b)), 0)
        self.assertGreater(vendor.compare_evr(package("1", epoch=1), package("99")), 0)
        self.assertGreater(vendor.compare_evr(package(release="10"), package(release="2")), 0)
        self.assertEqual(self.assess(rpms=[package(), package("1.10")])["findings"], [])
        self.assertEqual(self.assess(rpms=[package(arch="aarch64")])["findings"], [])
        self.assertEqual(self.assess(rpms=[package(release="1.module_el9")])["findings"], [])

    @unittest.skipUnless(vendor.comparator(), "Install librpmio")
    def test_independent_comparison(self):
        result = self.assess()
        self.assertEqual(result["gaps"], 1)
        self.assertEqual(result["findings"][0]["cves"], ["CVE-2025-1234"])
        self.assertTrue(result["skipped"])
        self.assertEqual(self.assess(advisories=[dict(id="ALSA-2025:1", cves=[])])["gaps"], 0)
        self.assertEqual(self.assess(status="failed")["findings"][0]["status"], "Unknown")
        self.assertIsNone(self.assess(status="partial")["gaps"])
        self.file.write_bytes(b"broken")
        vendor.sync(self.db, str(self.file))
        self.assertEqual(self.assess()["state"], "Incomplete vendor data")
        self.assertEqual(len(self.assess()["findings"]), 1)
        self.assertIsNone(self.assess()["gaps"])

    @unittest.skipUnless(vendor.comparator(), "Install librpmio")
    def test_agentless_report_with_clean_repo_and_vendor_gap(self):
        path = self.file.with_name("channels.json")
        path.write_text(json.dumps(self.config))
        admin = ("admin", "local-test-password")
        app = create_app(dict(DATABASE=self.path, RPM_SOURCES=path, ADMIN_PASSWORD=admin[1],
                              TESTING=True, DEMO=False, FEEDS=False))
        client = app.test_client()
        timestamp = datetime.now(timezone.utc).isoformat()
        with self.db:
            self.db.execute("INSERT INTO hosts VALUES(?,?,?,?,?)",
                            ("lab", "DMZ", '["baseos"]', digest("test-token"), timestamp))
        report = dict(self.report, host_id="lab", report_id="check", schema_version=1,
                      collection_method="ansible", observed_at=timestamp,
                      repos=[dict(id="baseos", state="fresh")])
        headers = {"Authorization": "Bearer test-token"}
        self.assertEqual(client.post("/api/v1/reports", headers=headers,
                                     json=dict(report, rpms=[package(epoch=True)])).status_code, 400)
        self.assertEqual(client.post("/api/v1/reports", headers=headers, json=report).status_code, 201)
        self.assertEqual(client.post("/api/v1/reports", headers=headers, json=report).status_code, 200)
        self.assertEqual(client.get("/vendor").status_code, 401)
        self.assertEqual(app.test_cli_runner().invoke(args=["sync-rpm"]).exit_code, 0)
        page = client.get("/vendor", auth=admin).text
        self.assertIn("Compliant", page)
        self.assertIn("Updates found", page)
        self.assertIn("Potential gap", client.get("/hosts/lab", auth=admin).text)
        self.assertIn("Vendor · Updates found", client.get("/", auth=admin).text)
        self.assertIn(str(self.file), client.get("/intelligence", auth=admin).text)
        fetch = Mock(return_value={})
        with patch.dict(intelligence.SOURCES, {"test": fetch}, clear=True):
            intelligence.refresh(self.db, configured=self.config)
            fetch.assert_called_once_with({"CVE-2025-1234"})
