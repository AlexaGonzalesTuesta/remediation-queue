"""Score each finding by business risk and assign a priority tier and SLA.

score = severity points x confidence x exposure x service criticality x KEV
Every factor is kept in the output so the dashboard can explain the rank.
"""
from __future__ import annotations

from remediation_queue.normalize import SEVERITY_ORDER


def effective_severity(finding: dict, policy: dict) -> str:
    sev = finding["scanner_severity"]
    floor = policy["cwe_floor"].get(finding.get("cwe") or "")
    if floor and SEVERITY_ORDER.index(floor) > SEVERITY_ORDER.index(sev):
        return floor
    return sev


def forced_p1_reason(finding: dict, service: dict, policy: dict):
    rules = policy["always_p1"]
    if rules.get("kev") and finding.get("kev"):
        return "On CISA's Known Exploited Vulnerabilities list"
    min_crit = rules.get("secret_in_criticality_at_least")
    if min_crit and finding["kind"] == "secret" and service["criticality"] >= min_crit:
        return "Live credential in a service that holds client money or identity"
    return None


def tier_for(score: float, forced: bool, policy: dict) -> str:
    if forced:
        return "P1"
    for t in policy["tiers"]:
        if score >= t["min_score"]:
            return t["name"]
    return policy["tiers"][-1]["name"]


def score_finding(finding: dict, services: dict, policy: dict) -> dict:
    svc = services[finding["service"]]
    sev = effective_severity(finding, policy)
    is_kev = bool(finding.get("kev"))
    factors = {
        "severity": policy["severity_points"][sev],
        "confidence": policy["confidence_multiplier"][finding["confidence"]],
        "exposure": policy["exposure_multiplier"]["internet_facing" if svc["internet_facing"] else "internal"],
        "criticality": policy["criticality_multiplier"][svc["criticality"] - 1],
        "kev": policy["kev_multiplier"] if is_kev else 1.0,
    }
    score = 1.0
    for v in factors.values():
        score *= v
    score = round(score, 2)
    forced = forced_p1_reason(finding, svc, policy)
    tier = tier_for(score, bool(forced), policy)
    out = dict(finding)
    out.update({
        "severity": sev,
        "severity_raised_by_cwe": sev != finding["scanner_severity"],
        "factors": factors,
        "score": score,
        "priority": tier,
        "forced_p1": forced,
        "sla_days": policy["sla_days"][tier],
        "owner": svc["owner"],
    })
    return out


def rank(findings: list) -> list:
    """Priority tier first, then highest score; ties go to the cheaper fix."""
    return sorted(findings, key=lambda f: (f["priority"], -f["score"], f["effort"], f["id"]))


def severity_only_rank(findings: list) -> list:
    """Baseline: what a team does when it sorts the scanner export by severity."""
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.index(f["scanner_severity"]), f["file"], f.get("line") or 0),
    )


def fifo_rank(findings: list) -> list:
    """Baseline: oldest finding first."""
    return sorted(findings, key=lambda f: (-f.get("age_days", 0), f["id"]))
