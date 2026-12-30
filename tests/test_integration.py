# SPDX-License-Identifier: Apache-2.0
import gzip
import io
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from app import create_app, connect, summary

spec=importlib.util.spec_from_file_location("agent",Path(__file__).resolve().parents[1]/"client"/"erratalens-client.py")
agent=importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)
OS={"ID":"almalinux","VERSION_ID":"10"}
AID="ALSA-2099:0001"
PKG="example-1:2.3-4.x86_64"
CVE="CVE-2099-0001"

def fixture(cache, *, updateinfo=True, checksum_ok=True):
    path=cache/"baseos-test"/"repodata"
    path.mkdir(parents=True)
    data=b'<updates><update type="security"><id>ALSA-2099:0001</id><references><reference type="cve" id="CVE-2099-0001"/></references></update></updates>'
    compressed=gzip.compress(data)
    (path/"sample-updateinfo.xml.gz").write_bytes(compressed)
    checksum=hashlib.sha256(compressed).hexdigest() if checksum_ok else "0"*64
    meta=f'<data type="updateinfo"><checksum type="sha256">{checksum}</checksum><location href="repodata/sample-updateinfo.xml.gz"/></data>' if updateinfo else ""
    (path/"repomd.xml").write_text(f'<repomd xmlns="http://linux.duke.edu/metadata/repo">{meta}</repomd>')

def runner(output="",stderr="",updateinfo=True,checksum_ok=True):
    def invoke(args):
        assert "--refresh" in args
        assert "--setopt=baseos.skip_if_unavailable=False" in args
        cache=Path(next(a.split("=",2)[2] for a in args if a.startswith("--setopt=cachedir=")))
        fixture(cache,updateinfo=updateinfo,checksum_ok=checksum_ok)
        return subprocess.CompletedProcess(args,0,output,stderr)
    return invoke

class CollectorTests(unittest.TestCase):
    def test_reboot_hint(self):
        with patch.object(agent, "command") as run:
            run.return_value.stdout = "Reboot should not be necessary."
            self.assertEqual(agent.reboot_hint(), {"reboot_required": False})
            run.side_effect = subprocess.CalledProcessError(1, [], output="Reboot is required")
            self.assertEqual(agent.reboot_hint(), {"reboot_required": True})
            run.side_effect = subprocess.CalledProcessError(1, [], output="plugin failed")
            self.assertEqual(agent.reboot_hint(), {})
            run.side_effect = FileNotFoundError()
            self.assertEqual(agent.reboot_hint(), {})

    def test_reboot_plugin_fallback(self):
        result = subprocess.CompletedProcess([], 0, stdout="Reboot should not be necessary.")
        with patch.object(agent, "command", side_effect=[FileNotFoundError(), result]) as run:
            self.assertEqual(agent.reboot_hint(), {"reboot_required": False})
            run.assert_called_with(["dnf", "needs-restarting", "-r"])

    def test_json_always_includes_reboot_hint(self):
        for value in (True, False, None):
            payload = {} if value is None else {"reboot_required": value}
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp, \
                    patch("sys.argv", ["client", "--json", "--state", tmp+"/state", "--repo", "baseos"]), \
                    patch.object(agent, "build_report", return_value=payload), \
                    patch.object(agent, "installed_packages", return_value=[]), \
                    patch("sys.stdout", new_callable=io.StringIO) as output:
                agent.main()
                self.assertIs(json.loads(output.getvalue())["report"]["reboot_required"], value)

    def test_metadata_and_list(self):
        state, rows=agent.check_repo("baseos",runner(f"{AID} Important/Sec. {PKG}\n"))
        self.assertEqual(state,"fresh")
        self.assertEqual(rows,[dict(id=AID,severity="Important",packages=[PKG],cves=[CVE])])
    def test_complete_empty_requires_metadata(self):
        self.assertEqual(agent.check_repo("baseos",runner()),("fresh",[]))
        self.assertEqual(agent.check_repo("baseos",runner(updateinfo=False)),("no_advisory_metadata",[]))
        self.assertEqual(agent.check_repo("baseos",runner(checksum_ok=False)),("failed",[]))
    def test_skipped_warning_unexpected_output_and_exception(self):
        for run in (runner(stderr="Ignoring repositories: baseos"),runner("unexpected output\n"),runner("ALSA-2099:0002 Important/Sec. pkg\n")):
            self.assertEqual(agent.check_repo("baseos",run),("failed",[]))
        def error(_): raise subprocess.CalledProcessError(1,"dnf")
        self.assertEqual(agent.check_repo("baseos",error),("failed",[]))
    def test_private_machine_identifier_not_exported(self):
        with patch.object(agent,"os_info",return_value=OS):
            r=agent.build_report("opaque-1",["baseos"],lambda _:("fresh",[]))
        self.assertEqual(r["status"],"complete")
        self.assertNotIn("machine_id",r)
        self.assertNotIn("hostname",r)
        self.assertNotIn("installed_packages",r)
    def test_unsupported_system_never_complete(self):
        with patch.object(agent,"os_info",return_value={"ID":"ubuntu","VERSION_ID":"24.04"}):
            r=agent.build_report("opaque-1",["baseos"],lambda _:self.fail("DNF run on unsupported OS"))
        self.assertEqual(r["status"],"failed")
    def test_insecure_url_and_unsafe_repo_rejected(self):
        with self.assertRaises(ValueError): agent.request("http://example.test","/api/v1/reports",{},"secret")
        with self.assertRaises(ValueError): agent.valid_repos(["*"])
    def test_private_state_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"state.json"
            agent.save(p,{"token":"x"})
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
            p.chmod(0o644)
            with self.assertRaises(ValueError): agent.read_private(p)

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=str(Path(self.temp.name)/"test.sqlite")
        self.clock=datetime(2026,1,1,12,tzinfo=timezone.utc)
        self.app=create_app({"TESTING":True,"DATABASE":self.path,"ADMIN_PASSWORD":"synthetic-admin-password","NOW":lambda:self.clock})
        self.client=self.app.test_client()
        self.calls=[]
    def tearDown(self):
        self.temp.cleanup()
    def credential(self):
        cli=self.app.test_cli_runner()
        result=cli.invoke(args=["create-enrollment","--label","Synthetic host","--repo","baseos","--repo","appstream"])
        self.assertEqual(result.exit_code,0,result.output)
        host,reg=[line.split(": ",1)[1] for line in result.output.strip().splitlines()]
        return host,reg
    def transport(self,base,endpoint,payload,token):
        self.assertEqual(base,"https://erratalens.invalid")
        self.calls.append((endpoint,payload))
        result=self.client.post(endpoint,json=payload,headers={"Authorization":"Bearer "+token})
        if result.status_code not in (200,201):
            raise ValueError(f"HTTP {result.status_code}")
        return result.json
    def state(self,hid):
        with connect(self.path) as db:
            return summary(db,db.execute("SELECT * FROM hosts WHERE id=?",(hid,)).fetchone(),self.clock,24)
    def test_one_time_roundtrip_and_revoke(self):
        hid,reg=self.credential()
        with patch.object(agent,"request",side_effect=self.transport),patch.object(agent,"os_info",return_value=OS),patch.object(agent,"timestamp",side_effect=lambda:self.clock.isoformat()):
            state=agent.enroll("https://erratalens.invalid",reg)
            self.assertEqual(state["system_id"],hid)
            self.assertEqual(state["required_repos"],["appstream","baseos"])
            self.assertNotEqual(state["token"],reg)
            with self.assertRaises(ValueError): agent.enroll("https://erratalens.invalid",reg)
            # Original agent registration and full machine ID are not transmitted.
            self.assertEqual(self.calls[0][1],{"schema_version":1,"agent_version":"0.1.0"})
            rows=[dict(id=AID,severity="Important",packages=[PKG],cves=[CVE])]
            payload,status=agent.upload(state,lambda repo:("fresh",rows if repo=="baseos" else []))
            self.assertEqual(status,"complete")
            self.assertEqual(len(self.state(hid)["findings"]),1)
            self.clock+=timedelta(minutes=30)
            payload,status=agent.upload(state,lambda repo:("failed",[]) if repo=="appstream" else ("fresh",[]))
            self.assertEqual(status,"partial")
            self.assertEqual(len(self.state(hid)["findings"]),1)
            self.clock+=timedelta(minutes=30)
            _,status=agent.upload(state,lambda repo:("fresh",[]))
            self.assertEqual(status,"complete")
            self.assertEqual(len(self.state(hid)["findings"]),0)
            result=self.app.test_cli_runner().invoke(args=["revoke",hid])
            self.assertEqual(result.exit_code,0)
            self.clock+=timedelta(minutes=30)
            with self.assertRaises(ValueError): agent.upload(state,lambda repo:("fresh",[]))
        for _, body in self.calls:
            self.assertNotIn("machine_id",body)
            self.assertNotIn("local_installed_packages",body)
    def test_registration_expiry_and_unauthorized(self):
        hid,reg=self.credential()
        self.clock+=timedelta(hours=25)
        result=self.client.post("/api/v1/register",json={"schema_version":1,"agent_version":"0.1.0"},headers={"Authorization":"Bearer "+reg})
        self.assertEqual(result.status_code,401)
        self.assertEqual(self.state(hid)["status"],"never")
    def test_enrollment_revoked_before_use(self):
        hid,reg=self.credential()
        self.assertEqual(self.app.test_cli_runner().invoke(args=["revoke",hid]).exit_code,0)
        self.assertEqual(self.client.post("/api/v1/register",json={"schema_version":1,"agent_version":"0.1.0"},headers={"Authorization":"Bearer "+reg}).status_code,401)

if __name__=="__main__": unittest.main()
