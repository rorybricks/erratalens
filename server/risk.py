# SPDX-License-Identifier: Apache-2.0
"""Host patch priority calculated from current findings and local context."""
import json
from pathlib import Path

WEIGHTS = {"Critical": 60, "Important": 40, "Moderate": 20, "Low": 5, "Unknown": 20}
BANDS = {"Critical": 70, "High": 40, "Medium": 20, "Low": 1, "Clear": 0}


def load_context(path, cve_pattern, host_pattern):
    data = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
    if not isinstance(data, dict) or data.keys() - {"cvss", "known_exploited", "exposed_hosts"}:
        raise ValueError("Invalid risk context fields")
    scores = data.get("cvss", {})
    if not isinstance(scores, dict) or any(
            not cve_pattern.fullmatch(key) or type(value) not in (int, float) or not 0 <= value <= 10
            for key, value in scores.items()):
        raise ValueError("Expected CVE IDs mapped to CVSS scores from 0 to 10")
    for field, pattern in (("known_exploited", cve_pattern), ("exposed_hosts", host_pattern)):
        values = data.get(field, [])
        if not isinstance(values, list) or any(not isinstance(v, str) or not pattern.fullmatch(v) for v in values):
            raise ValueError(f"Invalid identifiers in {field}")
        data[field] = frozenset(values)
    data["cvss"] = scores
    return data


def assess(host, context):
    if host["compliance"] == "Unknown":
        return dict(score=None, band="Unknown", factors={})
    findings = host["findings"]
    if not findings:
        return dict(score=0, band="Clear", factors={})

    severity = max((a["severity"] for a in findings), key=WEIGHTS.get)
    cves = {cve for a in findings for cve in a["cves"]}
    scores = context["cvss"]
    cvss, source = max(((scores[cve], cve) for cve in cves if cve in scores), default=(None, None))
    factors = {f"{severity} vendor severity": WEIGHTS[severity]}
    if cvss is not None and round(cvss * 6) > WEIGHTS[severity]:
        factors = {f"{source} · CVSS {cvss:g}": round(cvss * 6)}
    if len(findings) > 1:
        factors["Additional advisories"] = min(10, 2 * (len(findings) - 1))
    urgency = {"Overdue": 10, "Due soon": 5}.get(host["deadline"])
    if urgency:
        factors[host["deadline"]] = urgency
    exploited = sorted(cves & context["known_exploited"])
    probabilities = context.get("epss", {})
    probability, epss_cve = max(((probabilities[c], c) for c in cves if c in probabilities),
                                default=(None, None))
    if exploited:
        factors["Known exploitation"] = 20
    elif probability and round(probability * 10):
        factors["EPSS"] = round(probability * 10)
    if host["id"] in context["exposed_hosts"]:
        factors["Internet-facing host"] = 10
    score = min(100, sum(factors.values()))
    band = next(name for name, threshold in BANDS.items() if score >= threshold)
    return dict(score=score, band=band, factors=factors, exploited=exploited,
                cvss=cvss, cvss_cve=source, epss=probability, epss_cve=epss_cve)
