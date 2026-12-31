# SPDX-License-Identifier: Apache-2.0
import hashlib
import importlib.util
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("agent", Path(__file__).resolve().parents[1]/"client"/"erratalens-client.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class DebianTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        prefix = Path(temp.name) / "mirror_dists_bookworm-security_InRelease"
        self.release = prefix
        self.packages = "Package: sample\nArchitecture: amd64\nVersion: 1:1.0-1\nSource: libsample++ (1:1.0-1)\n"
        self.target = dict(Codename="bookworm-security", Label="Debian-Security", Origin="Debian",
                           Trusted="yes", Architecture="amd64", Component="main",
                           MetaKey="main/binary-amd64/Packages",
                           Filename=str(prefix).replace("InRelease", "main_binary-amd64_Packages.lz4"))
        self.write_release()
        self.original = agent.command

    def write_release(self, until="Thu, 01 Jan 2099 00:00:00 UTC"):
        data = self.packages.encode()
        self.release.write_text(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
            "Codename: bookworm-security\nLabel: Debian-Security\nDate: Wed, 01 Jan 2025 00:00:00 UTC\n"
            f"Valid-Until: {until}\nSHA256:\n {hashlib.sha256(data).hexdigest()} {len(data)} main/binary-amd64/Packages\n")

    def run_command(self, args):
        if "--compare-versions" in args:
            return self.original(args)
        result = {
            "dpkg": "amd64\n",
            "dpkg-query": "installed\tsample\t2.0-1\tamd64\nconfig-files\tignored\t1\tamd64\n",
            "apt-get": "\n".join(f"{k}: {v}" for k, v in self.target.items()),
            "/usr/lib/apt/apt-helper": self.packages,
        }[args[0]]
        return subprocess.CompletedProcess(args, 0, stdout=result, stderr="")

    def report(self):
        info = {"ID": "debian", "VERSION_ID": "12"}
        with patch.object(agent, "os_info", return_value=info), patch.object(agent, "command", side_effect=self.run_command):
            return agent.build_report("test", agent.default_repos(info, "amd64"), collect_inventory=False)

    @unittest.skipUnless(shutil.which("dpkg"), "requires Debian version comparison")
    def test_security_update_uses_debian_epoch_and_source(self):
        report = self.report()
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["advisories"], [dict(id="DEB:libsample__", severity="Unknown",
                                                     packages=["sample:amd64=1:1.0-1"], cves=[])])
        self.packages = self.packages.replace("1:1.0-1", "2.0-1~beta")
        self.write_release()
        self.assertEqual(self.report()["advisories"], [])
        self.assertEqual(self.report()["status"], "complete")

    def test_coverage_fails_closed(self):
        for key, value in (("Trusted", "no"), ("Codename", "trixie-security"), ("Label", "Debian"),
                           ("Component", "contrib"), ("Architecture", "arm64")):
            with patch.dict(self.target, {key: value}):
                self.assertNotEqual(self.report()["status"], "complete")
        self.write_release("Thu, 02 Jan 2025 00:00:00 UTC")
        self.assertEqual(self.report()["repos"][0]["state"], "stale")
        self.write_release()
        self.packages += "corrupt"
        self.assertEqual(self.report()["status"], "failed")
        self.release.unlink()
        self.assertEqual(self.report()["status"], "failed")

    def test_debian_inventory_avoids_rpm(self):
        with patch.object(agent, "command", side_effect=FileNotFoundError), \
                patch.object(agent, "debian_packages", return_value=[dict(name="linux-image-6.1-amd64",version="1")]):
            inv = agent.inventory(debian=True)
        self.assertEqual(inv["latest_kernel"], "6.1-amd64")
        self.assertEqual(inv["package_count"], 1)
