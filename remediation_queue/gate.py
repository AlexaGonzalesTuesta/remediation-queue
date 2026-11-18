"""Release gate: decide per service whether a release may ship.

Mirrors the logic in docs/app.js so the dashboard and CI agree.
"""
from __future__ import annotations


def is_open(f: dict) -> bool:
    return f.get("status", "open") == "open"


def days_left(f: dict, day_offset: int = 0) -> int:
    return f["sla_days"] - (f.get("age_days", 0) + day_offset)


def evaluate(findings: list, services: dict, policy: dict, day_offset: int = 0) -> dict:
    rules = policy["gate"]
    result = {}
    for name in services:
        reasons = []
        for f in findings:
            if f["service"] != name or not is_open(f):
                continue
            if f["priority"] in rules["block_on_open_tiers"]:
                reasons.append(f"{f['priority']} open: {f['title']}")
            elif rules["block_on_kev"] and f.get("kev"):
                reasons.append(f"Known exploited: {f['title']}")
            elif rules["block_on_sla_breach"] and days_left(f, day_offset) < 0:
                reasons.append(f"Past SLA: {f['title']}")
        result[name] = {"decision": "BLOCK" if reasons else "PASS", "reasons": reasons}
    return result
