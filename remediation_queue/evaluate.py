"""Evaluation suite. Writes eval/RESULTS.md.

1. Detection coverage: of the weaknesses planted in targets/, how many each check found.
2. Prioritization: does the queue surface fix-first findings sooner than the two
   common alternatives (sort by scanner severity, or oldest first)?
3. Release gate: does it block and unblock in the right situations?
"""
from __future__ import annotations

import copy

from remediation_queue import scoring
from remediation_queue.build import build_queue
from remediation_queue.config import ROOT, load_policy, load_services, load_yaml
from remediation_queue.gate import evaluate as gate_eval

CHECK_OF_KIND = dict([("code", "sast"), ("secret", "credential-scan"), ("dependency", "dependency"),
                      ("review", "review")])
AUTOMATED = ("sast", "credential-scan", "dependency")
CHECK_LABEL = {"sast": "Code scan (Bandit)", "credential-scan": "Secret scan (detect-secrets)",
               "dependency": "Dependency scan (pip-audit)", "review": "Human code review"}


def raw_rows() -> int:
    """Rows a reviewer would face reading the scanners' own output."""
    import json
    scans = ROOT / "data/scans"
    n = len(json.loads((scans / "bandit.json").read_text(encoding="utf-8"))["results"])
    secrets = json.loads((scans / "secrets.json").read_text(encoding="utf-8"))["results"]
    n += sum(len(v) for v in secrets.values())
    for path in scans.glob("pip_audit_*.json"):
        for dep in json.loads(path.read_text(encoding="utf-8"))["dependencies"]:
            n += len(dep.get("vulns", []))
    n += len(load_yaml("data/manual_review.yml")["findings"])
    return n


def key(f: dict) -> str:
    return f"{f['service']}:{f['rule']}"


def detection(findings: list) -> dict:
    planted = load_yaml("eval/planted.yml")["planted"]
    found = {key(f): CHECK_OF_KIND[f["kind"]] for f in findings}
    rows = {}
    for check in CHECK_LABEL:
        expected = [k for k, v in planted.items() if v["expect"] == check]
        hit = [k for k in expected if found.get(k) == check]
        rows[check] = (len(hit), len(expected))
    automated = [k for k, v in planted.items() if v["expect"] != "review"]
    auto_hit = [k for k in planted if found.get(k) in AUTOMATED]
    missed_by_tools = [planted[k]["what"] for k in planted if found.get(k) not in AUTOMATED]
    false_pos = [k for k in found if k not in planted]
    return {"by_check": rows, "auto_hit": len(auto_hit), "planted": len(planted),
            "automatable": len(automated), "missed_by_tools": missed_by_tools,
            "unexpected": false_pos}


def effort_to_clear(ranked: list, labels: dict) -> int:
    """Effort points spent, working down the list, until every fix-first item is done."""
    remaining = set(labels)
    spent = 0
    for f in ranked:
        if not remaining:
            break
        spent += f["effort"]
        remaining.discard(key(f))
    return spent


def prioritization(findings: list, k: int = 10) -> dict:
    labels = load_yaml("eval/labels.yml")["fix_first"]
    rankings = {
        "Remediation Queue (this project)": scoring.rank(findings),
        "Sort by scanner severity": scoring.severity_only_rank(findings),
        "Oldest first": scoring.fifo_rank(findings),
    }
    total_effort = sum(f["effort"] for f in findings)
    out = {}
    for name, ranked in rankings.items():
        top = [key(f) for f in ranked[:k]]
        hits = sum(1 for t in top if t in labels)
        out[name] = {
            "hits_in_top_k": hits,
            "precision": hits / k,
            "recall": hits / len(labels),
            "effort_to_clear": effort_to_clear(ranked, labels),
        }
    return {"k": k, "labels": len(labels), "total_effort": total_effort,
            "total": len(findings), "rows": out}


def gate_checks(findings: list) -> list:
    services = load_services()
    policy = load_policy()
    checks = []

    def run(name, fs, service, expected, days=0):
        got = gate_eval(fs, services, policy, day_offset=days)[service]["decision"]
        checks.append((name, expected, got))

    run("Known-exploited Langflow open in advisor-tools", findings, "advisor-tools", "BLOCK")

    fixed = copy.deepcopy(findings)
    for f in fixed:
        if f["service"] == "advisor-tools" and f["priority"] == "P1":
            f["status"] = "fixed"
    run("Langflow upgraded, only P2 left in advisor-tools", fixed, "advisor-tools", "PASS")

    run("reporting-batch today (no P1, nothing past SLA)", findings, "reporting-batch", "PASS")
    run("reporting-batch after 30 days (P3s pass their SLA)", findings, "reporting-batch", "BLOCK", days=30)

    accepted = copy.deepcopy(findings)
    for f in accepted:
        if f["service"] == "reporting-batch":
            f["status"] = "accepted" if f["priority"] in policy["acceptable_tiers"] else f.get("status", "open")
    run("reporting-batch after 30 days with P3/P4 risk accepted", accepted, "reporting-batch", "PASS", days=30)

    portal = copy.deepcopy(findings)
    for f in portal:
        if f["service"] == "client-portal" and f["priority"] == "P1" and f["kind"] != "review":
            f["status"] = "fixed"
    run("client-portal with every scanner P1 fixed but IDOR still open", portal, "client-portal", "BLOCK")
    return checks


def _pct(x: float) -> str:
    return f"{round(x * 100)}%"


def run(write: bool = True) -> str:
    q = build_queue()
    findings = q["findings"]
    d = detection(findings)
    p = prioritization(findings)
    g = gate_checks(findings)

    lines = ["# Evaluation results", "",
             f"Generated by `python -m remediation_queue eval` from the scan of {q['generated_from']['scanned_on']}.",
             "", "## 1. Detection coverage", "",
             "| Check | Planted weaknesses found |", "|---|---|"]
    for check, (hit, exp) in d["by_check"].items():
        lines.append(f"| {CHECK_LABEL[check]} | {hit} of {exp} |")
    lines += ["", f"Automated scanners found **{d['auto_hit']} of {d['planted']}** planted weaknesses "
              f"({_pct(d['auto_hit'] / d['planted'])}).",
              f"Missed by every scanner: {', '.join(d['missed_by_tools']) or 'none'}. "
              "Broken access control is invisible to pattern-based scanners, which is why the "
              "queue accepts findings from human code review."]
    if d["unexpected"]:
        lines.append(f"Findings with no planted match: {', '.join(d['unexpected'])}.")

    lines += ["", "## 2. Noise reduction", "",
              f"The scanners' own output has **{raw_rows()} rows**. After grouping advisories by package, "
              f"dropping import-only and duplicate-line alerts, the queue has **{len(findings)} findings**, "
              "each one a single fix a developer can pick up."]

    lines += ["", "## 3. Prioritization", "",
              f"{p['labels']} of {p['total']} findings are labeled fix-first in `eval/labels.yml`. "
              f"Clearing every finding costs {p['total_effort']} effort points.", "",
              f"| Ranking | Fix-first in top {p['k']} | Recall | Effort to clear all fix-first |",
              "|---|---|---|---|"]
    for name, r in p["rows"].items():
        lines.append(f"| {name} | {r['hits_in_top_k']} of {p['k']} | {_pct(r['recall'])} | "
                     f"{r['effort_to_clear']} of {p['total_effort']} points |")

    passed = sum(1 for _, exp, got in g if exp == got)
    lines += ["", "## 4. Release gate", "", f"{passed} of {len(g)} scenarios behave as expected.", "",
              "| Scenario | Expected | Got |", "|---|---|---|"]
    for name, exp, got in g:
        lines.append(f"| {name} | {exp} | {got} |")
    text = "\n".join(lines) + "\n"
    if write:
        (ROOT / "eval/RESULTS.md").write_text(text, encoding="utf-8")
    print(text)
    return text
