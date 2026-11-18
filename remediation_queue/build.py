"""Load scan snapshots, normalize, score and write the queue the dashboard reads."""
from __future__ import annotations

import json
from pathlib import Path

from remediation_queue import intel, normalize, scoring
from remediation_queue.config import ROOT, load_policy, load_services, load_yaml
from remediation_queue.gate import evaluate

SCANS = ROOT / "data/scans"


def _read_json(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def collect(scan_dir: Path = SCANS) -> list:
    services = load_services()
    findings = []
    findings += normalize.from_bandit(_read_json(scan_dir / "bandit.json"), services)
    findings += normalize.from_detect_secrets(_read_json(scan_dir / "secrets.json"), services)
    audits = {}
    for path in sorted(scan_dir.glob("pip_audit_*.json")):
        service = path.stem[len("pip_audit_"):]
        audits[service] = _read_json(path)
    findings += normalize.from_pip_audit(audits, services, intel.load_ghsa(), intel.load_kev())
    findings += normalize.from_manual_review(load_yaml("data/manual_review.yml"), services)

    findings = normalize.drop_duplicate_lines(findings)

    ages = load_yaml("data/first_seen.yml")
    for f in findings:
        f["age_days"] = ages["ages"].get(f"{f['service']}:{f['rule']}", ages["default"])
    return findings


def build_queue(scan_dir: Path = SCANS) -> dict:
    services = load_services()
    policy = load_policy()
    scored = [scoring.score_finding(f, services, policy) for f in collect(scan_dir)]
    ranked = scoring.rank(scored)
    meta = _read_json(scan_dir / "meta.json")
    return {
        "generated_from": meta,
        "policy": {
            "sla_days": policy["sla_days"],
            "acceptable_tiers": policy["acceptable_tiers"],
            "max_acceptance_days": policy["max_acceptance_days"],
            "gate": policy["gate"],
        },
        "services": services,
        "findings": ranked,
        "gate": evaluate(ranked, services, policy),
    }


def write_queue(out: Path) -> dict:
    queue = build_queue()
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(queue, fh, indent=1)
        fh.write("\n")
    return queue
