"""Run the installed collection twice with a private HTTPS test server."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading

from werkzeug.serving import make_server
from app import create_app, connect


def exercise(directory):
    password = secrets.token_urlsafe(24)
    db_path = str(directory / "fleet.sqlite")
    app = create_app(dict(DATABASE=db_path, ADMIN_PASSWORD=password))
    cert = str(directory / "cert.pem")
    key = str(directory / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    with make_server("127.0.0.1", 0, app, ssl_context=(cert, key)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        inventory = directory / "inventory.ini"
        inventory.write_text("[erratalens_agentless]\nworker ansible_connection=local ansible_become=false\n[erratalens_compliance]\nworker\n")
        settings = directory / "settings.json"
        state = directory / "private"
        variables = dict(erratalens_server_url=f"https://127.0.0.1:{server.server_port}",
                         erratalens_state_dir=str(state))
        env = dict(os.environ, SSL_CERT_FILE=cert, no_proxy="127.0.0.1")
        # Only the first controller invocation needs the enrollment secret.
        env.pop("ERRATALENS_TEST_PASSWORD", None)
        variables["erratalens_admin_password"] = "{{ lookup('ansible.builtin.env', 'ERRATALENS_TEST_PASSWORD') }}"
        try:
            for attempt in range(2):
                settings.write_text(json.dumps(variables))
                subprocess.run(["ansible-playbook", "-i", str(inventory), "-e", "@"+str(settings),
                                "rorybricks.erratalens.collect"], check=True,
                               env=env if attempt else dict(env, ERRATALENS_TEST_PASSWORD=password))
                variables.pop("erratalens_admin_password", None)
            variables.update(erratalens_openscap_content=str(Path(__file__).with_name("test-benchmark.xml").resolve()),
                             erratalens_openscap_profile="xccdf_org.example_profile_local")
            settings.write_text(json.dumps(variables))
            subprocess.run(["ansible-playbook", "-i", str(inventory), "-e", "@"+str(settings),
                            "rorybricks.erratalens.compliance"], check=True,
                           env=env)
        finally:
            server.shutdown()
        with connect(db_path) as db:
            hosts = db.execute("SELECT id, label FROM hosts").fetchall()
            assert len(hosts) == 1 and hosts[0]["label"] == "worker"
            assessment, = db.execute("SELECT payload FROM compliance_reports").fetchall()
            result = json.loads(assessment["payload"])
            assert result["host_id"] == hosts[0]["id"]
            assert result["rules"] == [dict(id="xccdf_org.example_rule_manual", title="Manual review",
                                            result="notchecked", severity="medium")]
            reports = db.execute("SELECT payload FROM reports").fetchall()
            assert len(reports) == 2
            for row in reports:
                payload = json.loads(row["payload"])
                assert payload["collection_method"] == "ansible"
                if payload["os_id"] in ("ubuntu", "debian"):
                    assert [repo["id"] for repo in payload["repos"]] == [payload["os_id"] + "-security"]
                assert "cpu_count" in payload["inventory"]
                assert "addresses" not in payload["inventory"]
                assert "hostname" not in payload["inventory"]
                assert payload["host_id"] == hosts[0]["id"]
                assert "local_installed_packages" not in payload
        credential, = state.glob("*.json")
        assert credential.stat().st_mode & 0o777 == 0o600
        assert password not in credential.read_text()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
