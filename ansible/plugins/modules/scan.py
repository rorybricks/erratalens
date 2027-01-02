#!/usr/bin/python
# SPDX-License-Identifier: Apache-2.0
"""Collect advisory data on the managed node without enrollment credentials."""
from ansible.module_utils.basic import AnsibleModule
from ansible_collections.rorybricks.erratalens.plugins.module_utils import agent


def main():
    module = AnsibleModule(argument_spec=dict(
        repos=dict(type="list", elements="str", required=True),
        collect_inventory=dict(type="bool", default=True),
        include_network=dict(type="bool", default=False),
        include_rpms=dict(type="bool", default=False),
        include_health=dict(type="bool", default=False),
        health_certificate=dict(type="str", default=""),
        vendor_advisories=dict(type="bool", default=True),
    ))
    try:
        report = agent.build_report("pending", **module.params)
    except (ValueError, OSError) as exc:
        module.fail_json(msg="Unable to collect advisories: " + type(exc).__name__)
    report.pop("host_id")
    module.exit_json(changed=False, report=report)


if __name__ == "__main__":
    main()
