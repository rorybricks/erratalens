# SPDX-License-Identifier: Apache-2.0
import io
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import backup
from app import connect, create_app

ROOT = ("admin", "test-root-passphrase")
PASSWORD = "a local test password"
NEW = "changed test password"


class AccountTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.now = datetime.now(timezone.utc)
        self.config = dict(DATABASE=directory.name + "/db", ADMIN_PASSWORD=ROOT[1],
                           NOW=lambda: self.now, TESTING=True, DEMO=False)
        self.app = create_app(self.config)
        self.admin = self.app.test_client()
        self.client = self.app.test_client()
        self.assertEqual(self.login(self.admin, *ROOT).status_code, 303)

    def form(self, client, path, **fields):
        page = client.get(path)
        self.assertEqual(page.status_code, 200)
        fields["token"] = re.findall(r'name="token" value="([^"]+)"', page.text)[-1]
        return client.post(path, data=fields)

    def login(self, client, username="alex", password=PASSWORD, query=""):
        return self.form(client, "/login" + query, username=username, password=password)

    def create(self, name="alex", role="viewer", password=PASSWORD):
        return self.form(self.admin, "/users", username=name, role=role,
                         password=password, confirm=password)

    def test_create_validation_and_confirmation(self):
        self.assertEqual(self.admin.post("/users").status_code, 403)
        for name in ("Admin", "../bad", "a b", "a"*49):
            self.assertEqual(self.create(name).status_code, 400)
        self.assertEqual(self.create(role="owner").status_code, 400)
        self.assertEqual(self.create(password="short").status_code, 400)
        self.assertEqual(self.create("Alex").status_code, 303)
        self.assertEqual(self.create().status_code, 409)
        self.assertEqual(self.admin.post("/users/alex/delete").status_code, 403)
        self.assertEqual(self.admin.get("/users/admin/disable").status_code, 403)
        self.assertEqual(self.login(self.client).status_code, 303)

    def test_viewer_boundaries_and_enrollment(self):
        self.create()
        self.assertEqual(self.login(self.client).status_code, 303)
        for path in ("/", "/vendor", "/risk", "/risk.csv", "/risk.pdf", "/history.csv", "/advisories", "/notifications.json", "/sla", "/advisor", "/compliance"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        self.assertNotIn("Manage hosts", self.client.get("/").text)
        for path in ("/intelligence", "/users", "/users/alex/reset", "/backup", "/hosts"):
            self.assertEqual(self.client.get(path).status_code, 403, path)
        for path in ("/intelligence", "/hosts", "/hosts/id/tags", "/users", "/sla", "/advisor/lab/root-space", "/backup/export", "/backup/import"):
            self.assertEqual(self.client.post(path).status_code, 403, path)
        api = "/api/v1/enrollments"
        self.assertEqual(self.admin.post(api).status_code, 401)
        self.assertEqual(self.client.post(api, auth=("alex", PASSWORD)).status_code, 403)
        self.assertEqual(self.form(self.admin, "/users/alex/role", role="admin").status_code, 303)
        self.assertEqual(self.client.get("/").status_code, 401)
        self.assertEqual(self.client.post(api, auth=("alex", PASSWORD)).status_code, 415)
        self.login(self.client)
        self.assertEqual(self.client.get("/users").status_code, 200)
        self.assertEqual(self.client.get("/users/alex/delete").status_code, 403)

    def test_disable_reset_delete_and_history(self):
        self.create()
        self.login(self.client)
        self.form(self.admin, "/users/alex/disable")
        self.assertEqual(self.client.get("/").status_code, 401)
        self.assertEqual(self.login(self.client).status_code, 401)
        self.form(self.admin, "/users/alex/enable")
        self.assertEqual(self.login(self.client).status_code, 303)
        self.form(self.admin, "/users/alex/reset", password=NEW, confirm=NEW)
        self.assertEqual(self.client.get("/").status_code, 401)
        self.assertEqual(self.login(self.client).status_code, 401)
        self.assertEqual(self.login(self.client, password=NEW).status_code, 303)
        self.form(self.admin, "/users/alex/delete")
        self.assertEqual(self.client.get("/").status_code, 401)
        self.assertEqual(self.login(self.client, password=NEW).status_code, 401)
        page = self.admin.get("/users").text
        self.assertIn("Deleted", page)
        self.assertNotIn(NEW, page)

    def test_change_password_revokes_all_sessions(self):
        self.create()
        other = self.app.test_client()
        for client in (self.client, other):
            self.login(client)
        for current, code in (("bad", 400), (PASSWORD, 303)):
            result = self.form(self.client, "/account", current=current, password=NEW, confirm=NEW)
            self.assertEqual(result.status_code, code)
        for client in (self.client, other):
            self.assertEqual(client.get("/").status_code, 401)
        self.assertEqual(self.login(self.client, password=NEW).status_code, 303)

    def test_browser_logout_with_cached_basic_credentials(self):
        html = {"Accept": "text/html"}
        fetch = {"Sec-Fetch-Mode": "cors"}
        self.assertEqual(self.client.get("/", auth=ROOT, headers=html).location, "/login?next=/")
        self.create()
        self.login(self.client)
        # A cached admin password must not override a viewer's active session.
        self.assertEqual(self.client.get("/users", headers=html, auth=ROOT).status_code, 403)
        page = self.client.get("/", headers=html, auth=ROOT)
        self.assertIn("Sign out", page.text)
        token = re.search(r'name="token" value="([^"]+)"', page.text)[1]
        self.assertEqual(self.client.post("/logout", headers=html, auth=ROOT).status_code, 403)
        result = self.client.post("/logout", headers=html, auth=ROOT, data={"token": token})
        self.assertEqual(result.status_code, 303)
        self.assertEqual(result.location, "/login")
        self.assertEqual(self.client.get("/compliance", headers=html, auth=ROOT).location, "/login?next=/compliance")
        for path in ("/notifications.json", "/history.csv", "/"):
            response = self.client.get(path, headers=fetch, auth=ROOT)
            self.assertEqual(response.status_code, 401)
            self.assertNotIn("WWW-Authenticate", response.headers)
        self.assertEqual(self.client.post("/logout", headers=html, auth=ROOT).location, "/login")
        self.assertEqual(self.client.get("/", auth=ROOT).status_code, 200)
        self.assertEqual(self.client.post("/api/v1/enrollments", headers=html, auth=ROOT).status_code, 415)

    def test_login_returns_only_to_registered_pages(self):
        from urllib.parse import urlencode
        for dest, expected in (
                ("/hosts/lab?tab=compliance", "/hosts/lab?tab=compliance"),
                ("/compliance?team=Web+Apps&status=Failed", "/compliance?team=Web+Apps&status=Failed"),
                ("/history.csv", "/history.csv"),
                ("https://example.com/", "/"), ("//example.com", "/"),
                ("/not-a-page", "/"), ("/login", "/"), ("/logout", "/")):
            with self.subTest(dest=dest):
                response = self.login(self.client, *ROOT, query="?" + urlencode({"next": dest}))
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.location, expected)

    def test_logout_expiry_and_redirects(self):
        self.assertTrue(self.client.get("/", headers={"Accept": "text/html"}).location.startswith("/login"))
        response = self.login(self.client, *ROOT, query="?next=//example.com")
        self.assertEqual(response.location, "/")
        cookie = self.client.get_cookie("erratalens")
        self.assertTrue(cookie.secure and cookie.http_only)
        token = re.search(r'name="token" value="([^"]+)"', self.client.get("/").text)[1]
        self.assertEqual(self.client.post("/logout", data={"token": token}).status_code, 303)
        self.client.set_cookie("erratalens", cookie.value)
        self.assertEqual(self.client.get("/").status_code, 401)
        self.now += timedelta(hours=12)
        self.assertEqual(self.admin.get("/").status_code, 401)
        self.assertNotIn("WWW-Authenticate", self.admin.get("/notifications.json").headers)

    def test_backup_accounts_and_legacy_import(self):
        self.create()
        self.login(self.client)
        with connect(self.config["DATABASE"]) as db:
            for legacy in (False, True):
                if legacy:
                    db.execute("DROP TABLE users")
                out = io.BytesIO()
                backup.export_data(db, out)
                self.assertNotIn(PASSWORD.encode(), out.getvalue())
                self.assertNotIn(b"login_sessions", out.getvalue())
                path = self.config["DATABASE"] + str(legacy)
                restored = create_app(dict(self.config, DATABASE=path)).test_client()
                with connect(path) as target:
                    out.seek(0)
                    backup.import_data(target, out)
                restored.set_cookie("erratalens", self.client.get_cookie("erratalens").value)
                self.assertEqual(restored.get("/").status_code, 401)
                self.assertEqual(self.login(restored).status_code, 401 if legacy else 303)
                if not legacy:
                    self.assertIn("Created Read-only", restored.get("/users", auth=ROOT).text)
