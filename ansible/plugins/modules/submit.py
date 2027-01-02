#!/usr/bin/python
# SPDX-License-Identifier: Apache-2.0
"""Enroll and submit on the controller. Never delegate this module to a managed host."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.urls import open_url
from ansible_collections.rorybricks.erratalens.plugins.module_utils import agent


def submit(params):
    base = params["server"].rstrip("/")
    parsed = urlsplit(base)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment):
        raise ValueError("Invalid server URL")
    label = params["label"]
    compliance = params["kind"] == "compliance"
    repos = None if compliance and params["repos"] is None else agent.valid_repos(params["repos"])
    directory = Path(params["state_dir"])
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = directory.stat()
    if directory.is_symlink() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise ValueError("Controller state directory must be private")
    identity = hashlib.sha256((base + "\0" + label).encode()).hexdigest()
    path = directory / (identity + ".json")
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.exists():
            state = json.loads(agent.read_private(path))
            if state["server"] != base or (repos is not None and state["required_repos"] != repos):
                raise ValueError("Stored server or repository scope differs from inventory")
        else:
            if not params["admin_password"] or not repos:
                raise ValueError("Initial enrollment requires erratalens_admin_password and erratalens_repos")
            with open_url(base + "/api/v1/enrollments", method="POST",
                          url_username="admin", url_password=params["admin_password"],
                          force_basic_auth=True, follow_redirects="none", validate_certs=True,
                          headers={"Content-Type": "application/json"},
                          data=json.dumps(dict(label=label, repos=repos)).encode(), timeout=60) as response:
                enrollment = json.load(response)
            state = agent.enroll(base, enrollment["registration_token"])
            agent.save(path, state)
        report = dict(params["report"], host_id=state["system_id"], collection_method="ansible")
        if compliance:
            result = agent.request(base, "/api/v1/compliance/reports", report, state["token"])
            if result.get("status") not in ("stored", "duplicate"):
                raise ValueError("Unexpected compliance response")
            return result["status"]
        result = agent.request(base, "/api/v1/reports", report, state["token"])
        if result.get("status") not in ("complete", "partial", "failed", "duplicate"):
            raise ValueError("Unexpected report response")
        return result["status"]


def main():
    module = AnsibleModule(argument_spec=dict(
        server=dict(type="str", required=True), label=dict(type="str", required=True),
        kind=dict(choices=["patch", "compliance"], default="patch"),
        repos=dict(type="list", elements="str"),
        report=dict(type="dict", required=True),
        state_dir=dict(type="path", required=True),
        admin_password=dict(type="str", no_log=True),
    ))
    try:
        status = submit(module.params)
    except HTTPError as exc:
        module.fail_json(msg=f"ErrataLens returned HTTP {exc.code}")
    except (OSError, KeyError, ValueError, TypeError) as exc:
        module.fail_json(msg=f"Check server, credentials, repository scope and private state ({type(exc).__name__})")
    module.exit_json(changed=True, status=status)


if __name__ == "__main__":
    main()
