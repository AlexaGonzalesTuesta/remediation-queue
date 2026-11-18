"""Turn raw scanner JSON into one common finding shape.

Every finding, whatever tool found it, ends up with the same fields so it can be
scored and ranked against every other finding.
"""
from __future__ import annotations

import hashlib

from packaging.version import InvalidVersion, Version

from remediation_queue import rules
from remediation_queue.config import service_for_path

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

SECRET_TITLES = {
    "Secret Keyword": "Secret value committed to source",
    "Hex High Entropy String": "API key committed to source",
    "Base64 High Entropy String": "Token committed to source",
}


def _fingerprint(*parts: str) -> str:
    """Stable short id, so a finding keeps its id from one scan to the next."""
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:8]


def _norm_path(path: str) -> str:
    path = path.replace("\\", "/")
    return path[2:] if path.startswith("./") else path


def from_bandit(report: dict, services: dict) -> list:
    findings = []
    for r in report.get("results", []):
        path = _norm_path(r["filename"])
        service = service_for_path(path, services)
        if service is None:
            continue
        rule = r["test_id"]
        if rule in rules.IMPORT_ONLY:
            continue
        title, fix, effort = rules.BANDIT.get(rule, (r["issue_text"], "Review and fix.", 2))
        cwe = r.get("issue_cwe", {}).get("id")
        findings.append({
            "id": _fingerprint(service, path, rule, str(r["line_number"])),
            "kind": "code",
            "source": "Bandit",
            "service": service,
            "file": path,
            "line": r["line_number"],
            "rule": rule,
            "cwe": f"CWE-{cwe}" if cwe else None,
            "title": title,
            "scanner_severity": r["issue_severity"].upper(),
            "confidence": r["issue_confidence"].upper(),
            "fix": fix,
            "effort": effort,
        })
    return findings


def from_detect_secrets(report: dict, services: dict) -> list:
    findings = []
    seen = set()
    for path, hits in report.get("results", {}).items():
        path = _norm_path(path)
        service = service_for_path(path, services)
        if service is None:
            continue
        for hit in hits:
            key = (path, hit["line_number"])
            if key in seen:  # two detectors often flag the same line
                continue
            seen.add(key)
            findings.append({
                "id": _fingerprint(service, path, "secret", str(hit["line_number"])),
                "kind": "secret",
                "source": "detect-secrets",
                "service": service,
                "file": path,
                "line": hit["line_number"],
                "rule": "SECRET",
                "cwe": "CWE-798",
                "title": SECRET_TITLES.get(hit["type"], "Credential committed to source"),
                "scanner_severity": "HIGH",
                "confidence": "MEDIUM",
                "fix": rules.ROTATE_FIX,
                "effort": rules.ROTATE_EFFORT,
            })
    return findings


def _smallest_fix_above(current: Version, fix_versions: list):
    candidates = []
    for v in fix_versions:
        try:
            pv = Version(v)
        except InvalidVersion:
            continue
        if pv > current:
            candidates.append(pv)
    return min(candidates) if candidates else None


def _merge_aliases(vulns: list) -> list:
    """Collapse records that describe the same advisory.

    pip-audit can return one issue several times (a PYSEC record and a GHSA record,
    or the same record twice). Records sharing any id or alias are one advisory.
    Returns a list of (ids, fix_versions) pairs.
    """
    groups = []
    for v in vulns:
        ids = {v["id"], *v.get("aliases", [])}
        fixes = set(v.get("fix_versions", []))
        merged = [g for g in groups if g[0] & ids]
        for g in merged:
            ids |= g[0]
            fixes |= g[1]
            groups.remove(g)
        groups.append((ids, fixes))
    return [(ids, sorted(fixes)) for ids, fixes in groups]


def _display_id(ids: set) -> str:
    """Prefer the GHSA id, then CVE, then whatever the record has."""
    for prefix in ("GHSA-", "CVE-"):
        hits = sorted(i for i in ids if i.startswith(prefix))
        if hits:
            return hits[0]
    return sorted(ids)[0]


def from_pip_audit(reports: dict, services: dict, ghsa: dict, kev: dict) -> list:
    """reports: service name -> pip-audit JSON for that service's pinned deps.

    One finding per vulnerable package, the way a developer actually fixes it:
    a single upgrade clears every advisory against that version.
    """
    findings = []
    for service, report in reports.items():
        if service not in services:
            continue
        deps_file = services[service]["path"] + "/service-deps.txt"
        for dep in report.get("dependencies", []):
            vulns = dep.get("vulns", [])
            if not vulns:
                continue
            current = Version(dep["version"])
            groups = _merge_aliases(vulns)
            worst = None
            unrated = 0
            no_fix = 0
            needed = []
            advisories = []
            cves = set()
            kev_hits = []
            for ids, fix_versions in groups:
                advisories.append(_display_id(ids))
                gh = next((ghsa[i] for i in sorted(ids) if i in ghsa), None)
                sev = gh["severity"] if gh else None
                if sev is None:
                    unrated += 1
                elif worst is None or SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(worst):
                    worst = sev
                for i in sorted(ids):
                    if i.startswith("CVE-") and i not in cves:
                        cves.add(i)
                        if i in kev:
                            kev_hits.append({
                                "cve": i,
                                "name": kev[i]["vulnerabilityName"],
                                "date_added": kev[i]["dateAdded"],
                                "ransomware": kev[i]["knownRansomwareCampaignUse"],
                            })
                fix = _smallest_fix_above(current, fix_versions)
                if fix is None:
                    no_fix += 1
                else:
                    needed.append(fix)
            fixed_in = str(max(needed)) if needed else None
            pkg, ver = dep["name"], dep["version"]
            if fixed_in:
                fix_text = rules.DEPENDENCY_FIX.format(package=pkg, version=ver, fixed_in=fixed_in)
                major_jump = Version(fixed_in).major > current.major
                effort = 2 if major_jump else 1
            else:
                fix_text = rules.DEPENDENCY_FIX_NONE.format(package=pkg)
                effort = 3
            n = len(groups)
            findings.append({
                "id": _fingerprint(service, "dep", pkg, ver),
                "kind": "dependency",
                "source": "pip-audit",
                "service": service,
                "file": deps_file,
                "line": None,
                "rule": pkg,
                "cwe": None,
                "title": f"{pkg} {ver} has {n} published {'advisory' if n == 1 else 'advisories'}",
                "scanner_severity": worst or "MEDIUM",
                "confidence": "HIGH",
                "package": pkg,
                "version": ver,
                "fixed_in": fixed_in,
                "advisory_count": n,
                "unrated_advisories": unrated,
                "advisories_without_fix": no_fix,
                "advisories": sorted(advisories),
                "cves": sorted(cves),
                "kev": sorted(kev_hits, key=lambda k: k["cve"]),
                "fix": fix_text,
                "effort": effort,
            })
    return findings


def drop_duplicate_lines(findings: list) -> list:
    """A secret flagged by detect-secrets is often also flagged by Bandit (B105/B106).
    Keep the secret finding, since its fix (rotate the credential) is the complete one."""
    secret_lines = {(f["file"], f["line"]) for f in findings if f["kind"] == "secret"}
    return [f for f in findings
            if not (f["kind"] == "code" and f["rule"] in rules.SECRET_RULES
                    and (f["file"], f["line"]) in secret_lines)]


def from_manual_review(doc: dict, services: dict) -> list:
    findings = []
    for f in doc.get("findings", []):
        if f["service"] not in services:
            continue
        findings.append({
            "id": _fingerprint(f["service"], f["file"], f["rule"]),
            "kind": "review",
            "source": "Code review",
            "service": f["service"],
            "file": f["file"],
            "line": f.get("line"),
            "rule": f["rule"],
            "cwe": f.get("cwe"),
            "title": f["title"],
            "scanner_severity": f["severity"].upper(),
            "confidence": f.get("confidence", "HIGH").upper(),
            "fix": " ".join(f["fix"].split()),
            "effort": f.get("effort", 2),
        })
    return findings
