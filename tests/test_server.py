# SPDX-License-Identifier: Apache-2.0
# Original starter portions: MIT; see LICENSES/MIT-starter.txt.
import copy
import csv
import io
import re
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from app import create_app, initialize, connect, digest, stamp, summary

class AppTests(unittest.TestCase):
    def management_post(self, path, **fields):
        page = self.client.get(path if path.endswith(("/delete", "/revoke")) else "/hosts", headers=self.admin)
        html = page.get_data(as_text=True)
        if path != "/hosts" and not path.endswith(("/delete", "/revoke")):
            html = html.split(f'action="{path}"')[1]
        if path == "/hosts":
            fields["form_key"] = re.search(r'name="form_key" value="([^"]+)"', html)[1]
        fields["token"] = re.search(r'name="token" value="([^"]+)"', html)[1]
        return self.client.post(path, headers=self.admin, data=fields)

    def backup_target(self):
        return create_app(dict(TESTING=True, DATABASE=str(Path(self.temp.name) / "new.db"),
                               ADMIN_PASSWORD=self.app.config["ADMIN_PASSWORD"], NOW=lambda: self.clock))

    def backup_token(self, client, action):
        page = client.get("/backup", headers=self.admin).get_data(as_text=True)
        form = page.split(f'action="/backup/{action}"')[1]
        return re.search(r'name="token" value="([^"]+)"', form)[1]

    def test_concurrent_database_startup(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        path = str(Path(self.temp.name) / "new.sqlite")
        ready = Barrier(4, timeout=10)
        def start(_):
            ready.wait()
            initialize(path)
        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(start, range(4)))
        with connect(path) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM advisor_reviews").fetchone()[0], 0)

    def advisor_token(self):
        page = self.client.get("/advisor", headers=self.admin).get_data(as_text=True)
        return re.search(r'name="token" value="([^"]+)"', page.split('action="/advisor/lab/root-space"')[1])[1]

    def test_advisor_review_lifecycle(self):
        from advisor import evaluate, load_rules
        rules = load_rules()
        def view():
            with connect(self.path) as db:
                return evaluate(db, rules, self.clock, 24)
        def review(action, token, days=1):
            return self.client.post("/advisor/lab/root-space", headers=self.admin,
                                    data=dict(action=action, token=token, reason="maintenance", days=days)).status_code
        self.assertEqual(self.client.get("/advisor").status_code, 401)
        self.raw["inventory"] = dict(root_disk=dict(used=90, total=100))
        self.assertEqual(self.send().status_code, 201)
        self.assertEqual(view()["counts"], {"Open": 1})
        self.assertEqual(view()["unknown"], 1)
        token = self.advisor_token()
        self.assertEqual(review("ack", "invalid"), 403)
        self.assertEqual(review("exception", token, 366), 400)
        self.assertEqual(review("ack", token), 303)
        self.assertEqual(review("ack", token), 403)
        self.send(self.next())
        self.assertEqual(view()["counts"], {"Acknowledged": 1})
        self.assertEqual(review("reopen", self.advisor_token()), 303)
        self.assertEqual(review("exception", self.advisor_token()), 303)
        self.assertEqual(view()["counts"], {"Exception": 1})
        self.clock += timedelta(days=2)
        self.assertFalse(view()["findings"])
        self.assertEqual(len(view()["coverage"][0]["missing"]), len(rules))
        self.send(self.next())
        self.assertEqual(view()["counts"], {"Open": 1})
        self.assertEqual(review("ack", self.advisor_token()), 303)
        self.send(self.next(inventory=dict(root_disk=dict(used=89, total=100))))
        self.assertFalse(view()["findings"])
        self.send(self.next())
        self.assertEqual(view()["counts"], {"Open": 1})
        self.management_post("/hosts/lab/archive")
        self.assertFalse(view()["coverage"])

    def test_advisor_rule_validation(self):
        import advisor
        path = Path(self.temp.name) / "rules.yml"
        rule = dict(id="custom", title="Review services", severity="Low", fact="failed_services",
                    op="gte", value=2, impact="Unavailable services", remediation="Check logs")
        path.write_text(json.dumps([rule]))
        loaded = advisor.load_rules(path)["custom"]
        self.assertIsNone(advisor.matches(loaded, {}))
        self.assertTrue(advisor.matches(loaded, dict(failed_services=2)))
        for change in (dict(value=True), dict(op="exec"), dict(fact="shell"), dict(id="root-space")):
            path.write_text(json.dumps([dict(rule, **change)]))
            with self.assertRaises(ValueError):
                advisor.load_rules(path)

    def compliance_report(self):
        return dict(schema_version=1, host_id="lab", report_id="check1", observed_at=stamp(self.clock),
                    collection_method="ansible", scanner="openscap", profile="example", content_version="1",
                    score=75, rules=[dict(id="rule1", severity="high", result="fail", title="Example check")])

    def test_compliance_dashboard(self):
        from compliance import dashboard

        def view(**filters):
            with connect(self.path) as db:
                return dashboard(db, filters, self.clock)

        self.assertEqual(self.client.get("/compliance").status_code, 401)
        self.assertEqual(view()["totals"], {"Never scanned": 1})
        self.assertEqual(view(age="Last 7 days")["rows"], [])
        report = self.compliance_report()
        rule = report["rules"][0]

        def submit(name, results, age=0):
            body = dict(report, report_id=name, observed_at=stamp(self.clock - timedelta(days=age)),
                        score=None, rules=[dict(rule, result=result) for result in results])
            self.assertEqual(self.client.post("/api/v1/compliance/reports", headers=self.auth, json=body).status_code, 201)

        submit("first", ["fail", "fail", "unknown"], 8)
        self.assertEqual(view()["common"], [("rule1", "Example check", 1)])
        self.assertEqual(view(age="Over 7 days")["rows"][0]["unresolved"], 1)
        self.assertIsNone(view(rule="rule1")["rows"][0]["score"])
        self.assertEqual(view(status="Passed")["rows"], [])
        submit("manual", ["pass", "notchecked", "error"], 4)
        self.assertEqual(view()["totals"], {"Incomplete": 1})
        self.assertEqual(view()["common"], [])
        submit("na", ["notapplicable", "notselected"], 3)
        self.assertEqual(view()["totals"], {"Incomplete": 1})
        submit("last", ["pass", "notapplicable"])
        submit("delayed", ["fail"], 1)
        self.assertEqual(view()["totals"], {"Passed": 1})
        self.assertEqual(view(rule="rule1")["rows"], [])
        self.assertEqual(view(q="LAB", profile="example")["rows"][0]["id"], "lab")
        self.assertEqual(view(profile="other")["rows"], [])
        self.assertIn(b'id="view-Compliance" checked', self.client.get(
            "/hosts/lab?tab=compliance", headers=self.admin).data)
        self.management_post("/hosts/lab/archive")
        self.assertEqual(view()["total"], 0)
        self.assertIn(b"No active hosts", self.client.get("/compliance", headers=self.admin).data)

    def test_api_validation_errors_are_public_messages(self):
        for endpoint, headers, body, error in (
                ("register", {}, dict(schema_version=1, agent_version=" "), "Invalid agent version"),
                ("reports", self.auth, dict(self.raw, observed_at="invalid"), "Invalid report"),
                ("compliance/reports", self.auth, dict(self.compliance_report(), score=-1),
                 "Invalid compliance report"),
                ("enrollments", self.admin, dict(label="Example", repos=[], hours=0),
                 "Invalid enrollment label, repositories or expiration")):
            with self.subTest(endpoint=endpoint):
                response = self.client.post("/api/v1/" + endpoint, headers=headers, json=body)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json, {"error": error})

    def test_compliance_is_independent(self):
        report = self.compliance_report()
        path = "/api/v1/compliance/reports"
        def send(**changes):
            return self.client.post(path, headers=self.auth, json=dict(report, **changes)).status_code
        self.assertEqual(self.client.post(path, json=report).status_code, 401)
        self.assertEqual(send(host_id="other"), 401)
        self.assertEqual(send(score=True), 400)
        self.assertEqual(send(rules=[]), 400)
        self.assertEqual(send(rules=[dict(report["rules"][0], result="good")]), 400)
        self.assertEqual(send(xml="<raw/>"), 400)
        self.assertEqual(send(observed_at=stamp(self.clock + timedelta(hours=1))), 400)
        self.assertEqual(send(), 201)
        self.assertEqual(send(), 200)
        self.assertEqual(send(score=99), 409)
        self.assertEqual(send(report_id="old", observed_at=stamp(self.clock - timedelta(days=1)), score=None), 201)
        page = self.client.get("/hosts/lab", headers=self.admin)
        self.assertIn(b"Example check", page.data)
        self.assertIn(b"Score 75", page.data)
        self.assertEqual(self.state()["status"], "never")
        self.assertEqual(self.send().status_code, 201)
        self.management_post("/hosts/lab/revoke")
        self.assertEqual(send(), 401)

    def test_backup_web_migration(self):
        self.assertEqual(self.client.post("/api/v1/compliance/reports", headers=self.auth,
                                         json=self.compliance_report()).status_code, 201)
        import backup
        self.raw["inventory"] = dict(root_disk=dict(used=95, total=100))
        self.assertEqual(self.send().status_code, 201)
        self.assertEqual(self.client.post("/advisor/lab/root-space", headers=self.admin,
                         data=dict(token=self.advisor_token(), action="ack", reason="maintenance")).status_code, 303)
        pending = self.client.post("/api/v1/enrollments", headers=self.admin,
                                   json=dict(label="Pending", repos=["baseos"])).json
        self.management_post("/hosts", label="Temporary", repos="baseos")
        self.management_post("/hosts/lab/archive")
        with connect(self.path) as db:
            db.execute("INSERT INTO host_tags VALUES ('lab','Ops','Production')")
            db.execute("INSERT INTO exposure VALUES ('lab',1)")
            db.execute("INSERT INTO patch_policy VALUES ('Critical',2)")
        token = self.backup_token(self.client, "export")
        with self.client.post("/backup/export", headers=self.admin, data=dict(token=token)) as download:
            self.assertEqual(download.status_code, 200)
            self.assertIn(".elbackup", download.headers["Content-Disposition"])
            data = download.data
            self.assertEqual(download.content_length, len(data))
        for secret in (self.token, pending["registration_token"], self.app.config["ADMIN_PASSWORD"]):
            self.assertNotIn(secret.encode(), data)

        target = self.backup_target()
        client = target.test_client()
        token = self.backup_token(client, "import")
        def restore(content, confirm="yes"):
            return client.post("/backup/import", headers=self.admin, data=dict(
                token=token, confirm=confirm, backup=(io.BytesIO(content), "move.elbackup")))

        self.assertEqual(restore(data, "no").status_code, 400)
        for invalid in (b"not a backup", data[:-1], data + b"x", data.replace(b"Lab VM", b"Bad VM")):
            self.assertEqual(restore(invalid).status_code, 400)
            with connect(target.config["DATABASE"]) as db:
                self.assertTrue(backup.empty(db))
        self.assertEqual(restore(data).status_code, 303)
        self.assertEqual(restore(data).status_code, 409)
        with connect(self.path) as src, connect(target.config["DATABASE"]) as dst:
            for table in backup.TABLES:
                query = f"SELECT * FROM {table}"
                self.assertEqual(src.execute(query).fetchall(), dst.execute(query).fetchall(), table)
        self.assertEqual(client.post("/api/v1/reports", headers=self.auth, json=self.raw).status_code, 200)
        self.assertEqual(client.post("/api/v1/reports", headers=self.auth, json=self.next()).status_code, 201)
        response = client.post("/api/v1/register", headers={"Authorization":"Bearer " + pending["registration_token"]},
                               json=dict(schema_version=1, agent_version="0.1.0"))
        self.assertEqual(response.status_code, 201)

    def test_backup_cli_and_revocation(self):
        self.assertEqual(self.send().status_code, 201)
        self.management_post("/hosts/lab/revoke")
        result = self.app.test_cli_runner().invoke(args=["export-backup"])
        self.assertEqual(result.exit_code, 0)
        target = self.backup_target()
        runner = target.test_cli_runner()
        self.assertEqual(runner.invoke(args=["import-backup"], input=result.stdout_bytes[:-20]).exit_code, 1)
        restore = runner.invoke(args=["import-backup"], input=result.stdout_bytes)
        self.assertEqual(restore.exit_code, 0, restore.output)
        self.assertEqual(runner.invoke(args=["import-backup"], input=result.stdout_bytes).exit_code, 1)
        self.assertEqual(target.test_client().post("/api/v1/reports", headers=self.auth, json=self.next()).status_code, 401)

    def test_backup_web_supports_larger_files_than_reports(self):
        target = self.backup_target().test_client()
        token = self.backup_token(target, "import")
        data = b"x" * (2 * 1024 * 1024 + 1)
        result = target.post("/backup/import", headers=self.admin, data=dict(
            token=token, confirm="yes", backup=(io.BytesIO(data), "invalid.elbackup")))
        self.addCleanup(result.request.input_stream.close)
        self.assertEqual(result.status_code, 400)
        self.assertIn(b"Invalid, damaged or incompatible backup", result.data)
        self.assertEqual(target.post("/api/v1/reports", data=data, content_type="application/json").status_code, 413)

    def test_backup_access(self):
        self.assertEqual(self.client.get("/backup").status_code, 401)
        for path in ("/backup/import", "/backup/export"):
            self.assertEqual(self.client.post(path).status_code, 401)
            self.assertEqual(self.client.post(path, headers=self.admin).status_code, 403)
        target = self.backup_target().test_client()
        token = self.backup_token(target, "export")
        self.assertEqual(target.post("/backup/import", headers=self.admin, data=dict(token=token)).status_code, 403)
        self.app.config["DEMO"] = True
        self.assertEqual(self.client.get("/backup").status_code, 403)
        self.assertEqual(self.client.post("/backup/export", data=dict(token=token)).status_code, 403)
        for action in ("import-backup", "export-backup"):
            self.assertEqual(self.app.test_cli_runner().invoke(args=[action]).exit_code, 1)

    def notifications(self):
        return self.client.get("/notifications.json", headers=self.admin).get_json()["states"]

    def test_browser_notifications_access_and_privacy(self):
        for path in ("/notifications", "/notifications.json", "/static/notifications.js"):
            self.assertEqual(self.client.get(path).status_code, 401)
        page = self.client.get("/notifications", headers=self.admin)
        nonce = re.search(r'<script defer nonce="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertIn(f"script-src 'nonce-{nonce}'", page.headers["Content-Security-Policy"])
        self.assertNotIn(nonce.encode(), self.client.get("/", headers=self.admin).data)
        self.assertIn(b"Enable notifications", page.data)
        self.assertEqual(self.send().status_code, 201)
        feed = self.client.get("/notifications.json", headers=self.admin)
        self.assertTrue(feed.cache_control.no_store)
        for text in (b"Lab VM", b"lab", b"ALSA", b"CVE-", b"package-a", self.token.encode()):
            self.assertNotIn(text, feed.data)
        self.assertIn("script-src 'none'", feed.headers["Content-Security-Policy"])

    def test_notification_conditions_and_missing_checks(self):
        host = digest(json.dumps(["lab"]))
        self.assertEqual(self.notifications()[host], {"stale": []})
        self.clock += timedelta(hours=25)
        self.assertTrue(self.notifications()[host]["stale"])
        self.assertEqual(self.send(self.next(reboot_required=True)).status_code, 201)
        state = self.notifications()[host]
        self.assertFalse(state["stale"])
        self.assertTrue(state["reboot"])
        for status in ("failed", "partial"):
            self.assertEqual(self.send(self.next(status=status, repos=[], advisories=[])).status_code, 201)
            state = self.notifications()[host]
            self.assertTrue(state["failed"])
            self.assertNotIn("reboot", state)
            self.assertNotIn("critical", state)
        self.clock += timedelta(hours=25)
        self.assertEqual(self.notifications()[host], {"stale": ["host"]})
        self.assertEqual(self.send(self.next(advisories=[], reboot_required=False)).status_code, 201)
        self.assertFalse(any(self.notifications()[host].values()))
        self.management_post("/hosts/lab/archive")
        self.assertEqual(self.notifications(), {})

    def test_notifications_use_current_sla_policy(self):
        host = digest(json.dumps(["lab"]))
        for item in self.raw["advisories"]:
            item["severity"] = "Critical"
        self.assertEqual(self.send().status_code, 201)
        state = self.notifications()[host]
        self.assertEqual(len(state["critical"]), 1)
        self.assertEqual(state["soon"], [])
        with connect(self.path) as db:
            db.execute("INSERT INTO patch_policy VALUES ('Critical',3)")
        self.assertEqual(self.notifications()[host]["soon"], state["critical"])
        self.clock += timedelta(days=3)
        self.assertEqual(self.send(self.next()).status_code, 201)
        overdue = self.notifications()[host]
        self.assertEqual(overdue["overdue"], state["critical"])
        self.assertEqual(overdue["soon"], [])
        self.assertIn(b"Overdue advisories", self.client.get("/notifications", headers=self.admin).data)

    def test_site_icons_without_dashboard_credentials(self):
        page = self.client.get("/", headers=self.admin)
        self.assertIn(b'rel="icon" type="image/png" sizes="32x32" href="/favicon.png"', page.data)
        self.assertIn(b'rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png"', page.data)
        for path, size in (("/favicon.png", 32), ("/apple-touch-icon.png", 180)):
            with self.client.get(path) as icon:
                self.assertEqual(icon.status_code, 200)
                self.assertEqual(icon.mimetype, "image/png")
                self.assertEqual(icon.data[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(icon.data[16:24], size.to_bytes(4, "big") * 2)
                self.assertTrue(icon.cache_control.public)
        with self.client.get("/favicon.ico") as icon:
            self.assertEqual(icon.status_code, 200)
            self.assertEqual(icon.data[:4], b"\x00\x00\x01\x00")
        for path in ("/", "/static/style.css", "/hosts"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 401)
            self.assertTrue(response.cache_control.no_store)

    def test_revoke_requires_confirmation(self):
        path = "/hosts/lab/revoke"
        page = self.client.get("/hosts", headers=self.admin).data
        self.assertIn(b'href="/hosts/lab/revoke"', page)
        self.assertNotIn(b'action="/hosts/lab/revoke"', page)
        self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.client.get("/hosts/missing/revoke", headers=self.admin).status_code, 404)
        confirmation = self.client.get(path, headers=self.admin).get_data(as_text=True)
        for text in ("Revoke the token for Lab VM?", "Revoke token", "Cancel", "Existing reports"):
            self.assertIn(text, confirmation)
        token = re.search(r'name="token" value="([^"]+)"', confirmation)[1]
        self.assertNotIn(token.encode(), page)
        self.assertEqual(self.client.post(path, headers=self.admin).status_code, 403)
        self.assertEqual(self.client.post("/hosts/lab/delete", data={"token": token},
                                          headers=self.admin).status_code, 403)
        self.assertEqual(self.send().status_code, 201)
        self.assertEqual(self.client.post(path, data={"token": token}, headers=self.admin).status_code, 303)
        self.assertEqual(self.send().status_code, 401)
        self.assertNotIn(b'href="/hosts/lab/revoke"', self.client.get("/hosts", headers=self.admin).data)
        self.assertIn(b"Delete permanently", self.client.get("/hosts/lab/delete", headers=self.admin).data)

    def test_revoke_pending_registration(self):
        result = self.client.post("/api/v1/enrollments", headers=self.admin,
                                  json={"label":"Waiting","repos":["baseos"]}).json
        path = "/hosts/" + result["host_id"] + "/revoke"
        self.assertEqual(self.management_post(path).status_code, 303)
        response = self.client.post("/api/v1/register", json={"schema_version":1, "agent_version":"0.1.0"},
                                    headers={"Authorization":"Bearer " + result["registration_token"]})
        self.assertEqual(response.status_code, 401)

    def test_manage_host_lifecycle(self):
        self.assertEqual(self.send().status_code, 201)
        self.assertEqual(self.client.get("/hosts").status_code, 401)
        self.assertEqual(self.client.post("/hosts/lab/delete", headers=self.admin).status_code, 403)
        self.clock += timedelta(days=1)
        self.assertEqual(self.management_post("/hosts/lab/revoke").status_code, 303)
        self.assertEqual(self.send().status_code, 401)
        self.assertEqual(self.history_rows()[-1]["Hosts"], "1")
        self.assertEqual(self.management_post("/hosts/lab/archive").status_code, 303)
        history = self.client.get("/history", headers=self.admin).data
        self.assertIn(b"Daily breakdown", history)
        self.assertNotIn(b"None%", history)
        for url in ("/", "/reports/csv", "/advisories.csv"):
            self.assertNotIn(b"Lab VM", self.client.get(url, headers=self.admin).data)
        self.assertIn(b"Lab VM", self.client.get("/hosts/lab", headers=self.admin).data)
        self.clock += timedelta(days=1)
        self.assertEqual(self.management_post("/hosts/lab/restore").status_code, 303)
        self.assertEqual([r["Hosts"] for r in self.history_rows()[-3:]], ["1", "0", "1"])
        self.assertEqual(self.send().status_code, 401)
        self.assertIn(b"Lab VM", self.client.get("/", headers=self.admin).data)
        self.assertEqual(self.management_post("/hosts/lab/delete").status_code, 303)
        with connect(self.path) as db:
            for table in ("hosts", "reports", "first_seen", "host_archives"):
                self.assertIsNone(db.execute(f"SELECT 1 FROM {table}").fetchone())

    def test_add_host_validation_and_resubmission(self):
        invalid = self.management_post("/hosts", label="<VM>", repos="bad repo")
        self.assertEqual(invalid.status_code, 400)
        self.assertIn(b'role="alert"', invalid.data)
        self.assertIn(b'value="&lt;VM&gt;"', invalid.data)
        self.assertIn(b'value="bad repo"', invalid.data)
        html = invalid.get_data(as_text=True)
        fields = {k: re.search(f'name="{k}" value="([^"]+)"', html)[1] for k in ("token", "form_key")}
        fields.update(label="New VM", repos="baseos")
        def submit():
            return self.client.post("/hosts", headers=self.admin, data=fields)
        self.assertEqual(submit().status_code, 201)
        self.assertEqual(submit().status_code, 303)
        self.clock += timedelta(days=2)
        self.assertEqual(submit().status_code, 303)
        with connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM hosts WHERE label='New VM'").fetchone()[0], 1)
        fields["form_key"] += "x"
        self.assertEqual(submit().status_code, 403)

    def test_add_host_from_web(self):
        response = self.management_post("/hosts", label="New VM", repos="baseos, appstream")
        self.assertEqual(response.status_code, 201)
        token = re.search(r"<code>([^<]+)</code>", response.get_data(as_text=True))[1]
        self.assertNotIn(token.encode(), self.client.get("/hosts", headers=self.admin).data)
        for status in (201, 401):
            result = self.client.post("/api/v1/register", headers={"Authorization": "Bearer " + token},
                                      json={"schema_version": 1, "agent_version": "0.1.0"})
            self.assertEqual(result.status_code, status)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=str(Path(self.temp.name)/"test.sqlite")
        self.clock=datetime(2026,1,1,12,tzinfo=timezone.utc)
        self.token="synthetic-host-token"
        self.app=create_app({"TESTING":True,"DATABASE":self.path,"ADMIN_PASSWORD":"synthetic-admin-password","NOW":lambda:self.clock})
        self.client=self.app.test_client()
        self.auth={"Authorization":"Bearer "+self.token}
        self.admin={"Authorization":"Basic YWRtaW46c3ludGhldGljLWFkbWluLXBhc3N3b3Jk"}
        with connect(self.path) as db:
            db.execute("INSERT INTO hosts VALUES (?,?,?,?,?)",("lab","Lab VM",json.dumps(["baseos","appstream"]),digest(self.token),stamp(self.clock)))
        self.raw={"schema_version":1,"host_id":"lab","report_id":"r1","observed_at":stamp(self.clock),"os_id":"almalinux","os_version":"10","arch":"x86_64","running_kernel":"demo","status":"complete","repos":[{"id":"baseos","state":"fresh"},{"id":"appstream","state":"fresh"}],"advisories":[{"id":"ALSA:DEMO-1","severity":"Important","packages":["package-a-1"],"cves":["CVE-2099-0001"]},{"id":"ALSA:DEMO-1","severity":"Important","packages":["package-b-1"],"cves":["CVE-2099-0001"]}]}

    def tearDown(self):
        self.temp.cleanup()
    def state(self):
        with connect(self.path) as db:
            return summary(db,db.execute("SELECT * FROM hosts WHERE id='lab'").fetchone(),self.clock,24)
    def send(self, raw=None,headers=None):
        return self.client.post("/api/v1/reports",json=raw if raw is not None else self.raw,headers=self.auth if headers is None else headers)
    def next(self, **kw):
        report=copy.deepcopy(self.raw)
        self.clock+=timedelta(minutes=30)
        report.update(report_id="r"+str(self.clock.hour)+str(self.clock.minute),observed_at=stamp(self.clock))
        report.update(kw)
        return report
    def history_rows(self, **filters):
        response = self.client.get("/history.csv", headers=self.admin, query_string=filters)
        self.assertEqual(response.status_code, 200)
        return list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))

    def sla_view(self, **filters):
        from sla import dashboard
        with connect(self.path) as db:
            return dashboard(db, filters, self.clock, 24)

    def test_sla_policy_and_access(self):
        self.assertEqual(self.client.get("/sla").status_code, 401)
        self.assertEqual(self.client.get("/sla?days=8", headers=self.admin).status_code, 400)
        self.assertEqual(self.client.post("/sla", headers=self.admin).status_code, 403)
        html = self.client.get("/sla", headers=self.admin).get_data(as_text=True)
        token = re.search(r'name="token" value="([^"]+)"', html)[1]
        defaults = dict(Critical=7, Important=14, Moderate=30, Low=90)
        self.assertEqual(self.sla_view()["policy"], defaults)
        for value in ("0", "-1", "1.5", "3651", ""):
            fields = dict(defaults, Critical=1, Low=value, token=token)
            self.assertEqual(self.client.post("/sla", headers=self.admin, data=fields).status_code, 400)
            self.assertEqual(self.sla_view()["policy"], defaults)
        fields = dict(defaults, Important=2, token=token)
        self.assertEqual(self.client.post("/sla", headers=self.admin, data=fields).status_code, 303)
        self.assertEqual(self.sla_view()["policy"]["Important"], 2)
        self.app.config["DEMO"] = True
        self.assertEqual(self.client.post("/sla", data=fields).status_code, 403)
        self.assertNotIn(b"Save fleet policy", self.client.get("/sla").data)

    def test_sla_deadline_boundaries_and_resolution(self):
        start = self.clock
        self.assertEqual(self.send().status_code, 201)
        self.assertEqual(self.sla_view()["today"]["percent"], 100)
        self.assertEqual(self.sla_view()["tasks"][0]["status"], "On track")
        for day, expected in ((11, "Due soon"), (14, "Overdue")):
            self.clock = start + timedelta(days=day)
            self.assertEqual(self.send(dict(self.raw, report_id=str(day), observed_at=stamp(self.clock))).status_code, 201)
            view = self.sla_view(days="7")
            self.assertEqual(len(view["tasks"]), 1)
            self.assertEqual(view["oldest"]["status"], expected)
            self.assertEqual(view["oldest"]["deadline"], start + timedelta(days=14))
        self.assertEqual(view["today"]["overdue"], 1)
        self.assertEqual(view["series"][-4]["within"], 1)
        self.assertEqual(view["series"][-2]["unknown"], 1)
        self.assertIn(b"Oldest outstanding advisory", self.client.get("/sla", headers=self.admin).data)
        self.assertEqual(self.send(self.next(advisories=[])).status_code, 201)
        self.assertIsNone(self.sla_view()["oldest"])
        self.assertEqual(self.sla_view()["today"]["within"], 1)
        self.assertEqual(self.send(self.next(os_version="9")).status_code, 201)
        self.assertEqual(self.sla_view()["oldest"]["status"], "On track")

    def test_sla_uncertainty_and_overdue_priority(self):
        self.assertEqual(self.sla_view()["today"]["unknown"], 1)
        self.assertEqual(self.send().status_code, 201)
        self.clock += timedelta(days=15)
        self.assertEqual(self.sla_view()["today"]["unknown"], 1)
        self.assertEqual(self.sla_view()["tasks"], [])
        unrated = dict(id="OTHER", severity="Unknown", packages=[], cves=[])
        self.assertEqual(self.send(self.next(advisories=[unrated])).status_code, 201)
        self.assertEqual(self.sla_view()["today"]["unknown"], 1)
        self.assertEqual(self.send(self.next(advisories=[unrated, *self.raw["advisories"]])).status_code, 201)
        self.assertEqual(self.sla_view()["today"]["overdue"], 1)
        for status in ("partial", "failed"):
            self.assertEqual(self.send(self.next(status=status, repos=[], advisories=[])).status_code, 201)
            self.assertEqual(self.sla_view()["today"]["unknown"], 1)
            self.assertEqual(self.sla_view()["tasks"], [])

    def test_sla_environment_and_archive_history(self):
        self.assertEqual(self.send().status_code, 201)
        with connect(self.path) as db:
            db.execute("INSERT INTO hosts VALUES (?,?,?,?,?)", ("other", "Other", "[]", None, stamp(self.clock)))
            db.executemany("INSERT INTO host_tags VALUES (?,?,?)",
                           [("lab", "Ops", "Production"), ("other", "Ops", "Production")])
        self.assertEqual(self.sla_view(team="Ops")["environments"]["Production"]["percent"], 50)
        self.assertIsNone(self.sla_view(environment="Dev")["today"]["percent"])
        self.clock += timedelta(days=1)
        self.assertEqual(self.management_post("/hosts/lab/archive").status_code, 303)
        view = self.sla_view(environment="Production")
        self.assertEqual(view["series"][-2]["within"], 1)
        self.assertEqual(view["today"]["total"], 1)
        self.assertEqual(view["today"]["percent"], 0)

    def risk_rows(self, **filters):
        response = self.client.get("/risk.csv", query_string=filters, headers=self.admin)
        self.assertEqual(response.status_code, 200)
        return list(csv.DictReader(io.StringIO(response.text)))

    def test_risk_dashboard_access_scope_and_exports(self):
        for endpoint in ("/risk", "/risk.csv", "/risk.pdf"):
            self.assertEqual(self.client.get(endpoint).status_code, 401)
            self.assertEqual(self.client.get(endpoint + "?days=8", headers=self.admin).status_code, 400)
        for days in (7, 30, 90):
            daily = [r for r in self.risk_rows(days=days) if r["Section"] == "Daily risk"]
            self.assertEqual(len(daily), days)
            self.assertEqual((daily[0]["Average"], daily[0]["Unknown"]), ("", "1"))
        self.send()
        with connect(self.path) as db:
            db.execute("INSERT INTO host_tags VALUES ('lab','=Ops','Production')")
            db.execute("INSERT INTO hosts VALUES (?,?,?,?,?)",
                       ("extra", "Missing", "[]", None, stamp(self.clock)))
        rows = self.risk_rows()
        today = next(r for r in rows if r["Section"] == "Daily risk")
        self.assertEqual((today["Scored"], today["Unknown"], today["Average"]), ("1", "1", "40.0"))
        self.assertIn("'=Ops", [r["Group"] for r in rows])
        self.assertIn("almalinux 10", [r["Operating system"] for r in rows])
        self.assertNotIn("lab", [r["Host ID"] for r in self.risk_rows(environment="Staging")])
        self.assertIn("lab", [r["Host ID"] for r in self.risk_rows(team="=Ops")])
        self.assertTrue(self.client.get("/risk.pdf?days=90", headers=self.admin).data.startswith(b"%PDF-"))
        self.assertIn("Highest-risk hosts", self.client.get("/risk", headers=self.admin).text)

    def test_risk_changes_require_comparable_coverage(self):
        self.send()
        self.clock += timedelta(days=6)
        def changes():
            return [(r["Change"], r["CVE"]) for r in self.risk_rows(days=7) if r["Section"] == "CVE changes"]
        self.assertEqual(changes(), [])
        self.send(self.next(advisories=[dict(id="other", severity="Low", cves=["CVE-2099-0002"])]))
        self.assertEqual(changes(), [("New", "CVE-2099-0002"), ("Resolved", "CVE-2099-0001")])
        self.send(self.next(os_version="9", advisories=[]))
        self.assertEqual(changes(), [])
        self.send(self.next(status="failed", advisories=[], repos=[]))
        self.assertEqual(changes(), [])

    def test_risk_rankings_deduplicate_and_filter(self):
        first, second = "CVE-2099-0001", "CVE-2099-0002"
        self.send(self.next(advisories=[dict(id="a", severity="Important", cves=[first]),
                                        dict(id="b", severity="Low", cves=[first, second])]))
        with connect(self.path) as db:
            db.executemany("INSERT INTO intelligence VALUES (?,?,?)", [
                ("NVD CVSS", first, 9.5), ("CISA KEV", first, 1),
                ("FIRST EPSS", first, .4), ("FIRST EPSS", second, .7)])
            db.execute("INSERT INTO exposure VALUES ('lab',1)")
        rows = self.risk_rows()
        self.assertEqual([(r["CVE"], r["Hosts"]) for r in rows if r["Section"].startswith("Known exploited")],
                         [(first, "1")])
        self.assertEqual([r["CVE"] for r in rows if r["Section"].startswith("Highest EPSS")], [second, first])
        self.assertEqual([r["Critical"] for r in rows if r["Section"].startswith("Internet-facing")], ["2"])
        fleet = self.client.get("/reports/csv", headers=self.admin)
        score = next(csv.DictReader(io.StringIO(fleet.text)))["Host risk score"]
        self.assertEqual([r["Risk"] for r in rows if r["Section"] == "Highest-risk hosts"], [score])
        self.clock += timedelta(days=2)
        self.assertFalse(any(r["CVE"] or r["Risk"] for r in self.risk_rows()))

    def test_history_access_period_and_registration(self):
        for endpoint in ("/history", "/history.csv"):
            self.assertEqual(self.client.get(endpoint).status_code, 401)
            self.assertEqual(self.client.get(endpoint + "?days=999", headers=self.admin).status_code, 400)
        rows = self.history_rows()
        self.assertEqual(len(rows), 30)
        self.assertEqual(rows[-2]["Hosts"], "0")
        self.assertEqual(rows[-2]["Compliance %"], "")
        self.assertEqual(rows[-1]["Unknown"], "1")
        self.assertEqual(rows[-1]["Compliance %"], "0")
        self.assertEqual(len(self.history_rows(days=90)), 90)
        html = self.client.get("/history", headers=self.admin).data
        self.assertIn(b"Compliance rate", html)
        self.assertIn(b"Daily breakdown", html)

    def test_history_snapshot_and_late_report(self):
        self.assertEqual(self.send().status_code, 201)
        self.clock += timedelta(hours=13)
        late = dict(self.raw, report_id="late", advisories=[],
                    observed_at=stamp(self.clock-timedelta(hours=2)))
        self.assertEqual(self.send(late).status_code, 201)
        yesterday, today = self.history_rows(days=7)[-2:]
        self.assertEqual(yesterday["Date UTC"], "2026-01-01")
        self.assertEqual(yesterday["Pending"], "1")
        self.assertEqual(today["Compliance %"], "100")
        self.assertEqual(self.send(self.next(status="failed", repos=[], advisories=[])).status_code, 201)
        self.assertEqual(self.history_rows()[-1]["Unknown"], "1")
        self.assertEqual(self.state()["compliance"], "Unknown")

    def test_history_staleness_and_coverage(self):
        self.send(dict(self.raw, advisories=[]))
        self.clock += timedelta(hours=24)
        self.assertEqual(self.history_rows()[-1]["Compliant"], "1")
        self.clock += timedelta(microseconds=1)
        self.assertEqual(self.history_rows()[-1]["Unknown"], "1")
        self.send(dict(self.raw, report_id="delayed", observed_at=stamp(self.clock-timedelta(hours=23))))
        self.clock += timedelta(hours=2)
        self.assertEqual(self.history_rows()[-1]["Unknown"], "1")
        self.send(self.next(advisories=[], repos=[{"id":"baseos","state":"fresh"}]))
        self.assertEqual(self.history_rows()[-1]["Unknown"], "1")

    def test_history_current_tags_and_csv(self):
        self.send(dict(self.raw, advisories=[]))
        self.clock += timedelta(days=1)
        with connect(self.path) as db:
            db.execute("INSERT INTO hosts VALUES (?,?,?,?,?)",
                       ("extra","Extra","[]",None,stamp(self.clock)))
            db.execute("INSERT INTO host_tags VALUES (?,?,?)", ("lab", "=Apps", "Production"))
        rows = self.history_rows(days=7)
        self.assertEqual(len(rows), 7)
        self.assertEqual(rows[-2]["Hosts"], "1")
        self.assertEqual(rows[-1]["Compliance %"], "50")
        filtered = self.history_rows(team="=Apps", environment="Production")
        self.assertEqual(filtered[-2]["Hosts"], "1")
        self.assertEqual(filtered[-1]["Compliance %"], "100")
        self.assertEqual(filtered[-1]["Group"], "'=Apps")
        self.assertEqual(self.history_rows(team="=Apps", environment="Lab")[-1]["Hosts"], "0")

    def advisory_rows(self, **filters):
        response = self.client.get("/advisories.csv", headers=self.admin, query_string=filters)
        self.assertEqual(response.status_code, 200)
        return list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))

    def test_explorer_auth_filters_and_links(self):
        for endpoint in ("/advisories", "/advisories.csv"):
            self.assertEqual(self.client.get(endpoint).status_code, 401)
        self.assertEqual(self.advisory_rows(), [])
        self.raw["advisories"][0].update(id="ALSA-2026:1234", packages=["=SUM(A1)", "test-package"])
        self.assertEqual(self.send().status_code, 201)
        rows = self.advisory_rows(q="TeSt-paCK", severity="Important", os="almalinux 10")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Vendor URL"], "https://errata.almalinux.org/10/ALSA-2026-1234.html")
        self.assertTrue(rows[0]["Packages"].startswith("'="))
        self.assertEqual(self.advisory_rows(q="alsa-2026"), rows)
        self.assertEqual(len(self.advisory_rows(q="cve-2099-0001")), 2)
        self.assertEqual(self.advisory_rows(severity="Critical"), [])
        self.assertEqual(self.advisory_rows(os="ubuntu 24.04"), [])
        html = self.client.get("/advisories?q=test-package", headers=self.admin).get_data(as_text=True)
        for link in (rows[0]["Vendor URL"], "/hosts/lab", "/advisories.csv?q=test-package"):
            self.assertIn(link, html)
        self.assertNotIn("ALSA:DEMO-1", html)

    def test_explorer_backfill_and_incomplete_checks(self):
        self.send(self.next(status="partial"))
        self.assertEqual(self.advisory_rows(), [])
        first = self.next()
        self.send(first)
        self.send(self.next(advisories=[]))
        self.assertEqual(self.advisory_rows(), [])
        last = self.next()
        self.send(last)
        self.send(self.next(status="failed", advisories=[], repos=[], os_id="ubuntu"))
        with connect(self.path) as db:
            db.execute("DROP TABLE first_seen")
        initialize(self.path)
        initialize(self.path)
        row, = self.advisory_rows()
        self.assertEqual(row["First seen UTC"], first["observed_at"])
        self.assertEqual(row["Last seen UTC"], last["observed_at"])
        self.assertEqual(row["OS"], "almalinux 10")
        self.assertEqual(row["Reporting"], "Failed")
        self.clock += timedelta(days=2)
        self.assertEqual(self.advisory_rows()[0]["Reporting"], "Stale")

    def test_explorer_groups_hosts_without_mixing_packages(self):
        self.send()
        with connect(self.path) as db:
            db.execute("INSERT INTO hosts VALUES (?,?,?,?,?)",
                       ("second", "Second", json.dumps(["baseos"]), digest(self.token), stamp(self.clock)))
        other = self.next(host_id="second", advisories=[dict(id="ALSA:DEMO-1", severity="Important",
                          packages=["other-pkg"], cves=["CVE-2099-0002"])])
        self.assertEqual(self.send(other).status_code, 201)
        html = self.client.get("/advisories", headers=self.admin).get_data(as_text=True)
        self.assertEqual(html.count('<details class="finding"'), 1)
        self.assertIn("Affected hosts <span class=\"num\">2", html)
        self.assertEqual(len(self.advisory_rows()), 2)
        row, = self.advisory_rows(q="other-pkg")
        self.assertEqual(row["Host ID"], "second")
        self.assertEqual(row["CVEs"], "CVE-2099-0002")
        self.assertEqual(row["Packages"], "other-pkg")

    def test_deduplicate_host_advisory(self):
        self.assertEqual(self.send().status_code,201)
        f=self.state()["findings"]
        self.assertEqual(len(f),1)
        self.assertEqual(f[0]["packages"],["package-a-1","package-b-1"])
        self.assertEqual(f[0]["cves"],["CVE-2099-0001"])
        self.assertEqual(self.client.get("/",headers=self.admin).status_code,200)
        page=self.client.get("/hosts/lab",headers=self.admin)
        self.assertIn(b"ALSA:DEMO-1",page.data)
    def test_skipped_repo_never_clears(self):
        self.send()
        r=self.next(advisories=[],repos=[{"id":"baseos","state":"fresh"},{"id":"appstream","state":"skipped"}])
        self.assertEqual(self.send(r).json["status"],"partial")
        state=self.state()
        self.assertEqual(state["status"],"partial")
        self.assertEqual(len(state["findings"]),1)
        self.assertIn(b"Coverage incomplete",self.client.get("/",headers=self.admin).data)
    def test_complete_empty_clears(self):
        self.send()
        self.assertEqual(self.send(self.next(advisories=[])).json["status"],"complete")
        state=self.state()
        self.assertEqual(state["findings"],[])
        self.assertEqual(state["resolved"],["ALSA:DEMO-1"])
        self.assertIn(b"No pending security advisories in checked repositories",self.client.get("/",headers=self.admin).data)
    def test_stale_keeps_findings(self):
        self.send()
        self.clock+=timedelta(hours=25)
        self.assertTrue(self.state()["stale"])
        self.assertEqual(len(self.state()["findings"]),1)
    def test_duplicate_and_out_of_order(self):
        self.send()
        self.assertEqual(self.send().json["status"],"duplicate")
        changed=copy.deepcopy(self.raw);changed["advisories"]=[]
        self.assertEqual(self.send(changed).status_code,409)
        self.assertEqual(self.send(self.next()).status_code,201)
        previous=copy.deepcopy(self.raw);previous["report_id"]="old"
        self.assertEqual(self.send(previous).json["status"],"out_of_order")
        self.assertEqual(len(self.state()["findings"]),1)
    def test_missing_and_no_metadata(self):
        self.send()
        self.assertEqual(self.send(self.next(advisories=[],repos=[{"id":"baseos","state":"fresh"}])).json["status"],"partial")
        self.assertEqual(self.send(self.next(advisories=[],repos=[{"id":"baseos","state":"fresh"},{"id":"appstream","state":"no_advisory_metadata"}])).json["status"],"partial")
        self.assertEqual(len(self.state()["findings"]),1)
    def test_failed_never_clears(self):
        self.send()
        self.assertEqual(self.send(self.next(status="failed",repos=[],advisories=[])).json["status"],"failed")
        self.assertEqual(len(self.state()["findings"]),1)
    def test_never_reported_and_failed_first(self):
        self.assertIsNone(self.state()["good_at"])
        self.assertEqual(self.send(self.next(status="failed",repos=[],advisories=[])).json["status"],"failed")
        self.assertIsNone(self.state()["good_at"])
        self.assertIn(b"Unknown",self.client.get("/",headers=self.admin).data)
    def test_reject_unauthorized_hosts_and_revoked_token(self):
        self.assertEqual(self.send(headers={}).status_code,401)
        self.assertEqual(self.send(headers={"Authorization":"Bearer wrong"}).status_code,401)
        other=copy.deepcopy(self.raw);other["host_id"]="not-enrolled"
        self.assertEqual(self.send(other).status_code,401)
        with connect(self.path) as db: db.execute("UPDATE hosts SET token_hash=NULL")
        self.assertEqual(self.send().status_code,401)
        self.assertEqual(self.client.get("/").status_code,401)
    def test_rotate_token(self):
        result=self.app.test_cli_runner().invoke(args=["rotate-token","lab"])
        self.assertEqual(result.exit_code,0,result.output)
        new=result.output.strip().split(": ",1)[1]
        self.assertEqual(self.send().status_code,401)
        self.assertEqual(self.send(headers={"Authorization":"Bearer "+new}).status_code,201)
    def test_validation(self):
        for bad in [dict(observed_at="2026-01-01"),dict(schema_version=2),dict(status="ok"),dict(os_version=""),dict(observed_at=stamp(self.clock+timedelta(days=2))),dict(repos=[{"id":"baseos","state":"bogus"}])]:
            with self.subTest(bad=bad):
                r=copy.deepcopy(self.raw);r.update(bad)
                self.assertEqual(self.send(r).status_code,400)
        self.assertEqual(self.state()["status"],"never")
    def test_reboot_and_compliance(self):
        self.assertEqual(self.send(dict(self.raw, reboot_required=1)).status_code, 400)
        self.assertEqual(self.send(dict(self.raw, reboot_required=True)).status_code, 201)
        self.assertEqual(self.state()["reboot"], "Required")
        self.assertEqual(self.state()["compliance"], "Pending")
        self.clock += timedelta(hours=25)
        self.assertEqual(self.state()["reboot"], "Unknown")
        self.assertEqual(self.state()["compliance"], "Unknown")
        self.send(self.next(advisories=[], reboot_required=False))
        self.assertEqual(self.state()["compliance"], "Compliant")
        self.assertEqual(self.state()["reboot"], "No")
        self.send(self.next(status="failed"))
        self.assertEqual(self.state()["compliance"], "Unknown")
        self.assertEqual(self.state()["reboot"], "Unknown")

    def test_exposure_and_live_feed_scores(self):
        import intelligence
        cve = "CVE-2023-12345"
        self.send(self.next(advisories=[dict(id="UPDATE", severity="Important", cves=[cve])]))
        with connect(self.path) as db:
            self.assertEqual(intelligence.targets(db), {cve})
            db.execute("INSERT INTO intelligence VALUES ('FIRST EPSS',?,0.8)", (cve,))
        page = self.client.get("/hosts/lab", headers=self.admin).text
        self.assertIn("48 / 100", page)
        self.assertIn("80.00%", page)
        token = re.search(r'name="token" value="([^"]+)"', page)[1]
        for exposure, score in (("1", 58), ("0", 48), ("inherit", 48)):
            result = self.client.post("/hosts/lab/tags", headers=self.admin, data=dict(token=token, exposure=exposure))
            self.assertEqual(result.status_code, 303)
            self.assertIn(f"{score} / 100", self.client.get("/hosts/lab", headers=self.admin).text)
        self.management_post("/hosts/lab/archive")
        with connect(self.path) as db:
            self.assertFalse(intelligence.targets(db))

    def test_host_risk_freshness_and_exports(self):
        def risk_row(client):
            export = client.get("/reports/csv?sort=risk", headers=self.admin)
            row = next(csv.DictReader(io.StringIO(export.text)))
            return row["Host risk score"], row["Host risk band"]

        self.assertEqual(risk_row(self.client), ("", "Unknown"))
        self.send()
        self.assertEqual(risk_row(self.client), ("40", "High"))
        self.assertIn("Lab VM", self.client.get("/?band=High", headers=self.admin).text)
        self.assertNotIn("Lab VM", self.client.get("/?band=Low", headers=self.admin).text)
        path = Path(self.temp.name) / "risk.json"
        path.write_text(json.dumps(dict(cvss={"CVE-2099-0001": 9.8}, known_exploited=["CVE-2099-0001"],
                                        exposed_hosts=["lab"])))
        client = create_app(dict(self.app.config, RISK_FILE=path)).test_client()
        self.assertEqual(risk_row(client), ("89", "Critical"))
        detail = client.get("/hosts/lab", headers=self.admin).text
        for label in ("89 / 100", "Known exploitation", "Internet-facing host", "CVSS 9.8"):
            self.assertIn(label, detail)
        self.clock += timedelta(days=2)
        self.assertEqual(risk_row(client), ("", "Unknown"))
        for status in ("partial", "failed"):
            self.send(self.next(status=status, repos=[], advisories=[]))
            self.assertEqual(risk_row(client), ("", "Unknown"))
        self.send(self.next(advisories=[]))
        self.assertEqual(risk_row(client), ("0", "Clear"))

    def test_fleet_deadlines_and_trend_scope(self):
        def fleet(**filters):
            return self.client.get("/", headers=self.admin, query_string=filters).text

        with connect(self.path) as db:
            db.execute("INSERT INTO host_tags VALUES ('lab','Ops','Production')")
            db.execute("INSERT INTO patch_policy VALUES ('Important',3)")
        self.assertEqual(self.send().status_code, 201)
        page = fleet(team="Ops", os="almalinux 10", deadline="Due soon")
        self.assertIn("Lab VM", page)
        self.assertIn("/history?days=7&amp;team=Ops", page)
        self.assertNotIn("Lab VM", fleet(os="debian 12"))
        self.assertNotIn("Lab VM", fleet(deadline="Overdue"))
        self.clock += timedelta(days=3)
        self.assertIn("Lab VM", fleet(deadline="Unknown"))
        self.assertNotIn("Lab VM", fleet(deadline="Overdue"))
        self.assertEqual(self.send(self.next()).status_code, 201)
        self.assertIn("Lab VM", fleet(deadline="Overdue", sort="due"))
        self.assertNotIn("Lab VM", fleet(deadline="Due soon"))
        export = self.client.get("/reports/csv?deadline=Overdue", headers=self.admin)
        row = next(csv.DictReader(io.StringIO(export.text)))
        self.assertEqual(row["Host deadline status"], "Overdue")
        self.assertTrue(row["Next host deadline UTC"].startswith("2026-01-04"))
        self.assertEqual(self.send(self.next(status="failed")).status_code, 201)
        self.assertNotIn("Lab VM", fleet(deadline="Overdue"))

    def test_fleet_pagination_preserves_sort_and_exports_all_hosts(self):
        self.send()
        with connect(self.path) as db:
            db.executemany("INSERT INTO hosts VALUES (?,?,?,?,?)",
                           [(f"extra{i}", f"Extra {i:02}", "[]", None, stamp(self.clock)) for i in range(25)])
        first = self.client.get("/?sort=severity", headers=self.admin).text
        self.assertIn("Page 1 of 2", first)
        self.assertLess(first.index("Lab VM"), first.index("Extra 00"))
        self.assertNotIn("Extra 24", first)
        second = self.client.get("/?sort=severity&page=999", headers=self.admin).text
        self.assertIn("Extra 24", second)
        self.assertNotIn("Lab VM", second)
        self.assertIn("Page 2 of 2", second)
        self.assertIn("Lab VM", self.client.get("/?sort=oldest&page=2", headers=self.admin).text)
        report = self.client.get("/reports/csv?sort=total&page=2", headers=self.admin)
        rows = list(csv.DictReader(io.StringIO(report.text)))
        self.assertEqual(len(rows), 26)
        self.assertEqual(rows[0]["Host"], "Lab VM")

    def test_filter_and_download(self):
        raw = copy.deepcopy(self.raw)
        raw["advisories"].append(dict(id="other", severity="Low", cves=["CVE-2099-0002"]))
        self.send(raw)
        query = "?q=cve-2099-0001&severity=Important"
        for path in ("/", "/reports/csv", "/reports/pdf"):
            self.assertEqual(self.client.get(path).status_code, 401)
            result = self.client.get(path + query, headers=self.admin)
            self.assertEqual(result.status_code, 200)
            if path.endswith("pdf"):
                self.assertTrue(result.data.startswith(b"%PDF-"))
            else:
                self.assertIn(b"CVE-2099-0001", result.data)
                self.assertNotIn(b"CVE-2099-0002", result.data)
                mismatch = self.client.get(path + query.replace("Important", "Low"), headers=self.admin)
                self.assertNotIn(b"Lab VM", mismatch.data)

    def test_admin_tags_and_csv_safety(self):
        path = "/hosts/lab"
        page = self.client.get(path, headers=self.admin)
        token = re.search(rb'name="token" value="([a-f0-9]+)"', page.data)[1].decode()
        tags = dict(team="=1+2", environment="Production")
        self.assertEqual(self.client.post(path+"/tags", headers=self.admin, data=tags).status_code, 403)
        tags["token"] = token
        self.assertEqual(self.client.post(path+"/tags", headers=self.admin, data=tags).status_code, 303)
        self.assertEqual(self.state()["environment"], "Production")
        self.assertNotIn(b"Lab VM", self.client.get("/?environment=Staging", headers=self.admin).data)
        export = self.client.get("/reports/csv?environment=Production", headers=self.admin)
        self.assertIn(b"'=1+2", export.data)

    def test_host_inventory_and_legacy_reports(self):
        facts = dict(cpu_count=4, hostname="db.example.org", addresses=["192.0.2.7"],
                     uptime_seconds=90000, memory_bytes=8*2**30, root_disk={"used": 5, "total": 10},
                     selinux="Enforcing", latest_kernel="new", last_upgrade=int(self.clock.timestamp())-172800)
        self.assertEqual(self.send(dict(self.raw, inventory=facts)).status_code, 201)
        page = self.client.get("/hosts/lab", headers=self.admin)
        for text in (b"192.0.2.7", b"db.example.org", b"8.0 GiB", b"Enforcing", b"Different",
                     b"2 days", b"1d 1h 0m", b"2035-05-31"):
            self.assertIn(text, page.data)
        self.send(self.next(status="partial", advisories=[]))
        page = self.client.get("/hosts/lab", headers=self.admin)
        self.assertNotIn(b"db.example.org", page.data)
        self.assertIn(b"ALSA:DEMO-1", page.data)
        self.assertRegex(page.text, r"<td>partial</td>\s*<td>Unknown</td>")

    def test_inventory_rejects_unknown_and_invalid_fields(self):
        for facts in ({"serial": "abc"}, {"cpu_count": True}, {"cpu_count": -1},
                      {"root_disk": {"total": 5, "used": 10}}, {"addresses": ["not-an-ip"]},
                      {"selinux": "yes"}, {"latest_kernel": ["bad"]}, None):
            self.assertEqual(self.send(dict(self.raw, inventory=facts)).status_code, 400)
        self.assertEqual(self.state()["status"], "never")

    def test_lifecycle_warning_boundaries(self):
        self.send(dict(self.raw, os_version="8.10"))
        self.clock = datetime(2029, 4, 1, tzinfo=timezone.utc)
        self.assertEqual(self.state()["inventory"]["lifecycle"]["status"], "Ending soon")
        self.clock = datetime(2029, 6, 1, tzinfo=timezone.utc)
        self.assertEqual(self.state()["inventory"]["lifecycle"]["status"], "Ended")

    def test_apt_notices_search_links_and_export(self):
        for distro, notice, url in [
            ("debian", "DSA-1234-1", "https://security-tracker.debian.org/tracker/DSA-1234-1"),
            ("debian", "DLA-1234-1", "https://security-tracker.debian.org/tracker/DLA-1234-1"),
            ("ubuntu", "USN-1234-1", "https://ubuntu.com/security/notices/USN-1234-1"),
        ]:
            cves = [f"CVE-2099-{i:04d}" for i in range(1001)]
            report = self.next(os_id=distro, os_version="13" if distro == "debian" else "24.04",
                               advisories=[dict(id=notice, severity="Unknown", cves=cves, packages=["p:all=2"])])
            self.assertEqual(self.send(report).status_code, 201)
            self.assertIn(url.encode(), self.client.get("/hosts/lab", headers=self.admin).data)
            row, = self.advisory_rows(q=cves[-1])
            self.assertEqual(row["Advisory"], notice)
            self.assertEqual(row["Vendor URL"], url)
            self.assertIn(cves[-1], row["CVEs"])

    def test_debian_security_scope_and_host_view(self):
        with connect(self.path) as db:
            db.execute("UPDATE hosts SET repos=? WHERE id='lab'", (json.dumps(["debian-security"]),))
        report = dict(self.raw, os_id="debian", os_version="13",
                      repos=[{"id": "debian-security", "state": "fresh"}],
                      advisories=[dict(id="DEB:sample", severity="Unknown",
                                       packages=["sample:amd64=1:1.0-1"], cves=[])])
        self.assertEqual(self.send(report).status_code, 201)
        self.assertEqual(self.state()["compliance"], "Pending")
        html = self.client.get("/hosts/lab", headers=self.admin).data
        for value in (b"Debian 13 LTS", b"2030-06-30", b"dpkg", b"DEB:sample"):
            self.assertIn(value, html)
        self.assertNotIn(b"RPM", html)
        self.assertNotIn(b"DNF", html)

    def test_ubuntu_security_scope_and_host_view(self):
        with connect(self.path) as db:
            db.execute("UPDATE hosts SET repos=? WHERE id='lab'", (json.dumps(["ubuntu-security"]),))
        report = dict(self.raw, os_id="ubuntu", os_version="24.04",
                      repos=[{"id": "ubuntu-security", "state": "fresh"}],
                      advisories=[dict(id="UBUNTU:sample", severity="Unknown",
                                       packages=["sample:amd64=1:1.0-1"], cves=[])])
        self.assertEqual(self.send(report).status_code, 201)
        self.assertEqual(self.state()["compliance"], "Pending")
        html = self.client.get("/hosts/lab", headers=self.admin).data
        for value in (b"Ubuntu 24.04 standard support", b"2029-05-31", b"dpkg", b"UBUNTU:sample"):
            self.assertIn(value, html)
        self.assertNotIn(b"RPM", html)
        self.assertNotIn(b"DNF", html)

    def test_suse_patch_display(self):
        report = dict(self.raw, os_id="sles", os_version="15.7",
                      advisories=[dict(id="SUSE-SLE-TEST-1", severity="Important",
                                       packages=[], cves=["CVE-2099-1234"])])
        self.assertEqual(self.send(report).status_code, 201)
        self.assertEqual(self.state()["compliance"], "Pending")
        html = self.client.get("/hosts/lab", headers=self.admin).data
        for value in (b"Zypper", b"SUSE-SLE-TEST-1", b"CVE-2099-1234"):
            self.assertIn(value, html)
        self.assertNotIn(b"DNF", html)

    def test_collection_methods_and_history(self):
        self.assertEqual(self.state()["method"], "Unknown")
        self.assertEqual(self.send(dict(self.raw, collection_method="invalid")).status_code, 400)
        self.assertEqual(self.send().status_code, 201)
        self.assertEqual(self.state()["method"], "Agent")
        report = self.next(collection_method="ansible", status="failed", advisories=[])
        self.assertEqual(self.send(report).status_code, 201)
        self.assertEqual(self.send(report).status_code, 200)
        self.assertEqual(self.state()["method"], "Ansible")
        self.assertEqual(len(self.state()["findings"]), 1)
        for endpoint in ("/", "/reports/csv"):
            match = self.client.get(endpoint + "?method=Ansible", headers=self.admin)
            self.assertIn(b"Lab VM", match.data)
            self.assertIn(b"Ansible", match.data)
            self.assertNotIn(b"Lab VM", self.client.get(endpoint + "?method=Agent", headers=self.admin).data)
        detail = self.client.get("/hosts/lab", headers=self.admin)
        self.assertIn(b"<td>Agent</td>", detail.data)
        self.assertIn(b"<td>Ansible</td>", detail.data)

    def test_admin_enrollment_api(self):
        url = "/api/v1/enrollments"
        body = {"label": "DB 01", "repos": ["baseos", "baseos", "appstream"]}
        for headers in ({}, self.auth):
            self.assertEqual(self.client.post(url, json=body, headers=headers).status_code, 401)
        self.assertEqual(self.client.post(url, data=body, headers=self.admin).status_code, 415)
        for override in [{"hours": h} for h in (True, 0, 169, "1")] + [
                {"label": ""}, {"repos": []}, {"repos": "baseos"}, {"repos": ["*"]},
                {"repos": ["x"] * 101}, {"host_id": "lab"}]:
            result = self.client.post(url, json=dict(body, **override), headers=self.admin)
            self.assertEqual(result.status_code, 400)
        with connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], 1)
        result = self.client.post(url, json=body, headers=self.admin)
        self.assertEqual(result.status_code, 201)
        self.assertEqual(result.headers["Cache-Control"], "no-store")
        self.assertEqual(result.json["required_repos"], ["appstream", "baseos"])
        self.assertEqual(result.json["expires_at"], stamp(self.clock + timedelta(hours=24)))
        token = result.json["registration_token"]
        with connect(self.path) as db:
            row = db.execute("SELECT * FROM enrollments").fetchone()
            self.assertEqual(row["token_hash"], digest(token))
            self.assertEqual(row["host_id"], result.json["host_id"])
        auth = {"Authorization": "Bearer " + token}
        payload = {"schema_version": 1, "agent_version": "0.1.0"}
        for expected in [201, 401]:
            res = self.client.post("/api/v1/register", json=payload, headers=auth)
            self.assertEqual(res.status_code, expected)
        issued = self.client.post(url, json=dict(body, hours=1), headers=self.admin)
        self.clock += timedelta(hours=1)
        auth = {"Authorization": "Bearer " + issued.json["registration_token"]}
        self.assertEqual(self.client.post("/api/v1/register", json=payload, headers=auth).status_code, 401)

    def test_demo_seed_and_block_ingest(self):
        demo=create_app({"TESTING":True,"DATABASE":str(Path(self.temp.name)/"demo.sqlite"),"DEMO":True,"NOW":lambda:self.clock})
        self.assertEqual(demo.test_cli_runner().invoke(args=["seed-demo"]).exit_code,0)
        client=demo.test_client()
        self.assertIn(b"3 of 4 active hosts assessed", client.get("/compliance").data)
        page = client.get("/compliance?team=Platform&environment=Production&rule=audit").data
        self.assertIn(b"Database VM", page)
        self.assertNotIn(b"Web VM", page)
        self.assertNotIn(b"Worker VM", page)
        self.assertIn(b"Synthetic host reports only",client.get("/").data)
        self.assertIn(b"Coverage incomplete",client.get("/").data)
        self.assertEqual(client.post("/api/v1/enrollments",json={"label":"Demo","repos":["baseos"]}).status_code,403)
        self.assertEqual(client.post("/api/v1/reports",json=self.raw).status_code,403)
        self.assertEqual(client.get("/",environ_overrides={"REMOTE_ADDR":"192.0.2.1"}).status_code,403)

if __name__=="__main__": unittest.main()
