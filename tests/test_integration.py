# SPDX-License-Identifier: Apache-2.0
import gzip
import io
import hashlib
import importlib.util
import json
import os
import sqlite3
import shutil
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
    def test_health_summary(self):
        outputs = ["private.service loaded failed failed", "LoadState=loaded\nActiveState=inactive",
                   "yes", "DEFAULT:LOCAL", "permitrootlogin prohibit-password\npasswordauthentication no",
                   "notAfter=Jan  1 00:00:00 2030 GMT"]
        with patch.object(agent.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout=value) for value in outputs]):
            health = agent.health_facts("/etc/demo.pem")
        health.pop("root_inode_percent", None)
        self.assertEqual(health, dict(failed_services=1, firewalld_active=False, time_synced=True,
                                      crypto_policy="DEFAULT", ssh_root_login=True, ssh_password_auth=False,
                                      certificate_expiry=1893456000))
        with patch.object(agent.subprocess, "run", side_effect=FileNotFoundError), patch.object(
                agent.os, "statvfs", side_effect=OSError):
            self.assertEqual(agent.health_facts(), {})

    def test_package_upload_opt_in(self):
        with patch.object(agent, "os_info", return_value=dict(ID="rocky", VERSION_ID="9")), \
                patch.object(agent, "inventory", return_value={}), patch.object(agent, "reboot_hint", return_value={}), \
                patch.object(agent, "installed_packages") as packages:
            args = ("lab", ["baseos"], lambda _: ("fresh", []))
            self.assertNotIn("rpms", agent.build_report(*args))
            self.assertNotIn("rpms", agent.build_report(*args, include_rpms=True, collect_inventory=False))
            packages.assert_not_called()
            rpm = dict(name="test", epoch=0, version="1", release="2", arch="x86_64")
            packages.return_value = [rpm, dict(rpm, name="gpg-pubkey")]
            self.assertEqual(agent.build_report(*args, include_rpms=True)["rpms"], [rpm])

    def test_rpm_distributions(self):
        for distro, version in (("fedora", "43"), ("rocky", "8.10"), ("rocky", "9.6"),
                                ("rocky", "10.0"), ("centos", "9"), ("centos", "10")):
            info = dict(ID=distro, VERSION_ID=version)
            repos = agent.default_repos(info, "x86_64")
            self.assertEqual(repos, ["updates"] if distro == "fedora" else ["baseos", "appstream"])
            with patch.object(agent, "os_info", return_value=info), patch.object(agent, "reboot_hint", return_value={}), \
                    patch.object(agent, "check_repo", return_value=("fresh", [])) as check:
                report = agent.build_report("lab", repos, collect_inventory=False)
                self.assertEqual(report["status"], "complete")
                self.assertEqual(report["os_id"], distro)
                self.assertEqual(check.call_count, len(repos))
                check.assert_called_with(sorted(repos)[-1], dnf5=distro == "fedora")
                check.return_value = ("no_advisory_metadata", [])
                self.assertEqual(agent.build_report("lab", repos, collect_inventory=False)["status"], "failed")

    def test_legacy_and_rolling_releases(self):
        for distro, version in (("centos", "7"), ("centos", "8"), ("fedora", "rawhide"), ("rocky", "7")):
            with patch.object(agent, "os_info", return_value=dict(ID=distro, VERSION_ID=version)):
                report = agent.build_report("lab", ["test"], lambda _: self.fail("unexpected scan"),
                                            collect_inventory=False)
                self.assertEqual(report["status"], "failed")

    def test_dnf5_metadata_and_output(self):
        row = dict(name=AID, type="security", severity="important", nevra=PKG)
        def run(args):
            self.assertEqual(args[0], "dnf5")
            self.assertIn("--repo=baseos", args)
            self.assertIn("--json", args)
            self.assertIn("--security", args)
            return runner(json.dumps([row, row]))(args)
        self.assertEqual(agent.check_repo("baseos", run, dnf5=True),
                         ("fresh", [dict(id=AID, severity="Important", packages=[PKG], cves=[CVE])]))
        for output in ("", "{}", "[null]", json.dumps([dict(row, type="bugfix")]),
                       json.dumps([dict(row, name="missing")]), json.dumps([dict(row, severity="invalid")])):
            self.assertEqual(agent.check_repo("baseos", runner(output), dnf5=True), ("failed", []))
        self.assertEqual(agent.check_repo("baseos", runner("[]"), dnf5=True), ("fresh", []))
        self.assertEqual(agent.check_repo("baseos", runner("[]", updateinfo=False), dnf5=True),
                         ("no_advisory_metadata", []))

    @unittest.skipUnless(shutil.which("zstd"), "requires zstd")
    def test_fedora_zstd_bugzilla_cves(self):
        aid = "FEDORA-2026-123456789a"
        xml = f"""<updates><update><id>{aid}</id><references>
            <reference type="bugzilla" title="{CVE} example package issue"/>
            <reference type="bugzilla" title="{CVE} repeated"/>
            <reference type="bugzilla" title="CVE-2026-1 invalid"/>
            </references></update></updates>"""
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            repo = cache / "repodata"
            repo.mkdir()
            data = subprocess.check_output(["zstd", "-qc"], input=xml.encode())
            (repo / "updateinfo.xml.zst").write_bytes(data)
            (repo / "repomd.xml").write_text(f"""<repomd><data type="updateinfo">
                <checksum type="sha256">{hashlib.sha256(data).hexdigest()}</checksum>
                <location href="repodata/updateinfo.xml.zst"/></data></repomd>""")
            self.assertEqual(agent.verify_metadata(cache), {aid: {CVE}})

    def test_rpm_vendor_links_and_lifecycle(self):
        from advisories import vendor_link
        from inventory import describe
        self.assertEqual(vendor_link("fedora", "43", "FEDORA-2026-123456789a"),
                         "https://bodhi.fedoraproject.org/updates/FEDORA-2026-123456789a")
        self.assertEqual(vendor_link("rocky", "9.6", "RLSA-2026:1234"),
                         "https://errata.rockylinux.org/RLSA-2026:1234")
        self.assertIsNone(vendor_link("centos", "9", "RLSA-2026:1234"))
        now = datetime.now(timezone.utc)
        for distro, end in (("centos", "2027-05-31"), ("rocky", "2032-05-31")):
            info = describe(dict(os_id=distro, os_version="9"), now, now)
            self.assertEqual(info["lifecycle"]["end"], end)

    def test_optional_inventory_and_privacy(self):
        def probe(args):
            if args[0] == "ip":
                interfaces = [{"address": "00:00:00:00:00:00", "addr_info": [
                    {"scope": "global", "local": "192.0.2.1"},
                    {"scope": "link", "local": "fe80::1"}]}]
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps(interfaces))
            raise FileNotFoundError()

        with patch.object(agent, "command", side_effect=probe), patch.object(agent.platform, "node", return_value="web.test"):
            private = agent.inventory()
            self.assertNotIn("hostname", private)
            self.assertNotIn("addresses", private)
            self.assertNotIn("latest_kernel", private)
            public = agent.inventory(include_network=True)
            self.assertEqual(public["addresses"], ["192.0.2.1"])
            self.assertEqual(public["hostname"], "web.test")
            self.assertNotIn("00:00:00:00:00:00", json.dumps(public))
            report = agent.build_report("lab", ["baseos"], lambda _: ("fresh", []),
                                        collect_inventory=False, include_network=True)
            self.assertNotIn("inventory", report)

    def test_upgrade_ignores_failed_transactions_and_plain_installs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory)/"history.sqlite")
            with sqlite3.connect(path) as db:
                db.executescript("""
                    CREATE TABLE trans(id, dt_end, state);
                    CREATE TABLE trans_item(trans_id, item_id, action, state);
                    CREATE TABLE rpm(item_id);
                    INSERT INTO rpm VALUES(1);
                    INSERT INTO trans VALUES(1,100,1),(2,200,1),(3,300,2),(4,400,1);
                    INSERT INTO trans_item VALUES(1,1,6,1),(2,1,1,1),(3,1,6,1),(4,1,6,2);
                """)
            self.assertEqual(agent.last_upgrade(path), 100)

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
        with patch.object(agent,"os_info",return_value={"ID":"ubuntu","VERSION_ID":"20.04"}):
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
    def run_agent(self, action="--upload"):
        root = Path(self.temp.name)
        args = ["client", action, "--state", str(root/"state.json"), "--config", str(root/"client.conf")]
        with patch("sys.argv", args), patch("sys.stdout", new_callable=io.StringIO) as output:
            agent.main()
            return output.getvalue()

    def provision(self, token):
        root = Path(self.temp.name)
        path = root/"registration.token"
        path.write_text(token + "\n")
        path.chmod(0o600)
        (root/"client.conf").write_text(
            "[server]\nurl = https://erratalens.invalid\nregistration_token_file = " + str(path) + "\n")
        return path

    def test_automatic_enrollment_and_next_upload(self):
        issued = self.client.post("/api/v1/enrollments", auth=("admin", "synthetic-admin-password"),
                                  json={"label": "Synthetic host", "repos": ["baseos", "appstream"]})
        self.assertEqual(issued.status_code, 201)
        hid, token = issued.json["host_id"], issued.json["registration_token"]
        path = self.provision(token)
        build = agent.build_report

        def collect(host, repos, checker, **options):
            self.assertEqual(host, hid)
            self.assertEqual(repos, ["appstream", "baseos"])
            return build(host, repos, lambda repo: ("fresh", []))

        with patch.object(agent, "request", side_effect=self.transport), \
                patch.object(agent, "build_report", side_effect=collect), \
                patch.object(agent, "os_info", return_value=OS), \
                patch.object(agent, "reboot_hint", return_value={}), \
                patch.object(agent, "timestamp", side_effect=lambda: self.clock.isoformat()):
            self.assertIn("Not registered", self.run_agent("--status"))
            self.assertNotIn(token, self.run_agent())
            self.assertFalse(path.exists())
            self.assertEqual(self.state(hid)["status"], "complete")
            self.clock += timedelta(minutes=10)
            self.run_agent()
        self.assertEqual([url for url, _ in self.calls], [
            "/api/v1/register", "/api/v1/reports", "/api/v1/reports"])
        state = path.with_name("state.json")
        self.assertEqual(state.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(token, state.read_text())

    def test_registration_survives_upload_failure(self):
        hid, token = self.credential()
        path = self.provision(token)
        with patch.object(agent, "request", side_effect=self.transport), \
                patch.object(agent, "upload", side_effect=OSError("offline")):
            for _ in range(2):
                with self.assertRaises(OSError):
                    self.run_agent()
        self.assertFalse(path.exists())
        self.assertIn(hid, self.run_agent("--status"))
        self.assertEqual(len(self.calls), 1)

    def test_refuse_unsafe_or_invalid_enrollment(self):
        path = self.provision("invalid")
        with patch.object(agent, "request", side_effect=self.transport):
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                self.run_agent()
            self.assertEqual(self.calls, [])
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "401"):
                self.run_agent()
            self.assertTrue(path.exists())
            self.assertFalse(path.with_name("state.json").exists())
            path.unlink()
            with self.assertRaises(ValueError):
                self.run_agent()
            self.assertEqual(len(self.calls), 1)

    def test_explicit_register_still_skips_upload(self):
        hid, token = self.credential()
        self.provision(token)
        with patch.object(agent, "request", side_effect=self.transport):
            self.run_agent("--register")
            with self.assertRaisesRegex(ValueError, "Already registered"):
                self.run_agent("--register")
        self.assertIn(hid, self.run_agent("--status"))
        self.assertEqual(len(self.calls), 1)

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
