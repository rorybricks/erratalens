#!/usr/bin/python
# SPDX-License-Identifier: Apache-2.0
"""Run a trusted local OpenSCAP benchmark and return only normalized results."""
import subprocess
import tempfile
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from ansible.module_utils.basic import AnsibleModule


def parse_results(path, profile):
    root = ET.parse(path).getroot()
    if root.tag not in ("{http://checklists.nist.gov/xccdf/1.2}Benchmark",
                        "{http://checklists.nist.gov/xccdf/1.1}Benchmark"):
        raise ValueError("Expected an XCCDF benchmark")
    ns = {"": root.tag[1:].split("}")[0]}
    tests = root.findall("TestResult", ns)
    if not tests:
        raise ValueError("Missing TestResult")
    test = tests[-1]
    selected = test.find("profile", ns)
    if selected is None or selected.get("idref") != profile:
        raise ValueError("Unexpected XCCDF profile")
    definitions = {rule.get("id"): rule for rule in root.findall(".//Rule", ns)}
    rules = []
    for item in test.findall("rule-result", ns):
        key = item.attrib["idref"]
        definition = definitions.get(key)
        title = definition.find("title", ns) if definition is not None else None
        label = " ".join("".join(title.itertext()).split()) if title is not None else ""
        rules.append(dict(id=key, title=(label or key)[:512],
                          severity=item.get("severity", "unknown"),
                          result=item.findtext("result", "", ns).strip()))
    if not rules:
        raise ValueError("Empty XCCDF assessment")
    score = test.find("score[@system='urn:xccdf:scoring:default']", ns)
    return dict(schema_version=1, report_id=str(uuid.uuid4()), scanner="openscap",
                observed_at=datetime.now(timezone.utc).isoformat(), profile=profile,
                content_version=root.findtext("version", "unknown", ns).strip() or "unknown",
                score=float(score.text) if score is not None else None, rules=rules)


def main():
    module = AnsibleModule(argument_spec=dict(content=dict(type="path", required=True),
                                              profile=dict(type="str", required=True),
                                              timeout=dict(type="int", default=1800)))
    content = Path(module.params["content"])
    profile = module.params["profile"]
    if not profile.startswith("xccdf_"):
        profile = "xccdf_org.ssgproject.content_profile_" + profile
    if not content.is_absolute() or not content.is_file() or module.params["timeout"] <= 0:
        module.fail_json(msg="Provide an existing absolute content path and positive timeout")
    scanner = module.get_bin_path("oscap", required=True)
    try:
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "results.xml"
            result = subprocess.run([scanner, "xccdf", "eval", "--profile", profile,
                                     "--results", str(output), str(content)], cwd=work,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=module.params["timeout"])
            # OpenSCAP returns 2 for a completed assessment with failed rules.
            if result.returncode not in (0, 2):
                module.fail_json(msg="OpenSCAP evaluation failed. Check profile and content.", rc=result.returncode)
            report = parse_results(output, profile)
    except subprocess.TimeoutExpired:
        module.fail_json(msg="OpenSCAP evaluation timed out")
    except (OSError, ET.ParseError, KeyError, ValueError, TypeError):
        module.fail_json(msg="Unable to read OpenSCAP results. Check the full profile ID and content.")
    module.exit_json(changed=False, report=report, summary=dict(Counter(r["result"] for r in report["rules"])))


if __name__ == "__main__":
    main()
