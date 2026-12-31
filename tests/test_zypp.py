# SPDX-License-Identifier: Apache-2.0
import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("agent", Path(__file__).resolve().parents[1]/"client"/"erratalens-client.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

PATCH = """<update kind="patch" name="SUSE-SLE-TEST-1" status="needed" category="security" severity="important">
<source alias="SLE:Updates"/><issue-list><issue type="cve" id="CVE-2099-1234"/>
<issue type="bugzilla" id="123"/></issue-list></update>"""


def result(xml):
    return subprocess.CompletedProcess([], 0, stdout="<stream>" + xml + "</stream>", stderr="")


class ZyppTests(unittest.TestCase):
    def report(self, patches, distro="sles", version="15.7", blocked=""):
        responses = [result(""), result("<update-status><update-list>" + patches +
                     "</update-list><blocked-update-list>" + blocked + "</blocked-update-list></update-status>"),
                     subprocess.CalledProcessError(102, "zypper")]
        with patch.object(agent, "os_info", return_value=dict(ID=distro, VERSION_ID=version)), \
                patch.object(agent, "command", side_effect=responses) as run:
            report = agent.build_report("test", ["SLE:Updates"], collect_inventory=False)
        self.assertEqual(run.call_args_list[0][0][0][-3:], ["refresh", "--force", "SLE:Updates"])
        self.assertEqual(run.call_args_list[1][0][0][-4:], ["list-patches", "--all", "--repo", "SLE:Updates"])
        self.assertTrue(report["reboot_required"])
        return report

    def test_security_and_locked_patches(self):
        for state in ("needed", "unwanted"):
            report = self.report(PATCH.replace("needed", state))
            self.assertEqual(report["status"], "complete")
            self.assertEqual(report["advisories"], [dict(id="SUSE-SLE-TEST-1", severity="Important",
                                                         cves=["CVE-2099-1234"], packages=[])])

    def test_leap_and_blocked_patches(self):
        self.assertEqual(agent.default_repos(dict(ID="opensuse-leap", VERSION_ID="16.0"), "x86_64"),
                         ["openSUSE:repo-oss"])
        other = PATCH.replace("security", "recommended")
        report = self.report(other, "opensuse-leap", "16.0", blocked=PATCH)
        self.assertEqual(len(report["advisories"]), 1)
        for state in ("applied", "not-needed", "retracted"):
            report = self.report(other + PATCH.replace("needed", state))
            self.assertEqual(report["advisories"], [])
            self.assertEqual(report["status"], "complete")

    def test_incomplete_coverage(self):
        for xml in ("", PATCH.replace("SLE:Updates", "other"), PATCH.replace("needed", "undetermined"),
                    PATCH.replace('status="needed"', ''), "<broken>"):
            self.assertEqual(self.report(xml)["status"], "failed")
        for value in (result('<message type="warning"/>'), FileNotFoundError(), subprocess.CalledProcessError(106, "zypper")):
            with patch.object(agent, "command", side_effect=[value]):
                self.assertEqual(agent.check_zypp("updates"), ("failed", []))
        with patch.object(agent, "command", side_effect=subprocess.CalledProcessError(1, "zypper")):
            self.assertEqual(agent.zypp_reboot(), {})
