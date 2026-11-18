"""Refresh the threat-intel snapshots in data/intel/.

1. CISA Known Exploited Vulnerabilities (KEV) catalog, from CISA's GitHub mirror.
2. Severity and CWE for every GHSA advisory referenced by the pip-audit results,
   from the GitHub Advisory Database (sparse git checkout, only the files needed).

Run after `python -m remediation_queue scan`. Needs internet access and git.
    python scripts/refresh_intel.py
"""
from __future__ import annotations

import csv
import io
import json
import shutil
# Fixed git commands only; no user input reaches a shell.
import subprocess  # nosec B404
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INTEL = ROOT / "data/intel"
KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/develop/"
           "known_exploited_vulnerabilities.csv")
ADB_URL = "https://github.com/github/advisory-database.git"
KEEP = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
        "knownRansomwareCampaignUse"]


def refresh_kev() -> int:
    with urllib.request.urlopen(KEV_URL, timeout=60) as resp:  # nosec B310
        text = resp.read().decode("utf-8")
    rows = list(csv.DictReader(io.StringIO(text)))
    with open(INTEL / "kev.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=KEEP)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in KEEP})
    return len(rows)


def _ghsa_ids() -> set:
    ids = set()
    for path in (ROOT / "data/scans").glob("pip_audit_*.json"):
        for dep in json.loads(path.read_text(encoding="utf-8")).get("dependencies", []):
            for v in dep.get("vulns", []):
                for a in [v["id"]] + v.get("aliases", []):
                    if a.startswith("GHSA-"):
                        ids.add(a)
    return ids


def _git(*args, cwd=None) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,  # nosec B603 B607
                         check=True)
    return res.stdout


def refresh_ghsa() -> int:
    ids = _ghsa_ids()
    tmp = Path(tempfile.mkdtemp())
    try:
        repo = tmp / "adb"
        _git("clone", "-q", "--filter=blob:none", "--no-checkout", "--depth", "1", ADB_URL, str(repo))
        files = _git("ls-tree", "-r", "--name-only", "HEAD", cwd=repo).split()
        want = [f for f in files
                if f.startswith("advisories/github-reviewed/") and Path(f).stem in ids]
        _git("sparse-checkout", "set", "--no-cone", *want, cwd=repo)
        _git("checkout", "-q", cwd=repo)
        out = {}
        for f in want:
            adv = json.loads((repo / f).read_text(encoding="utf-8"))
            db = adv.get("database_specific", {})
            out[adv["id"]] = {
                "severity": (db.get("severity") or "MODERATE").upper().replace("MODERATE", "MEDIUM"),
                "cwe_ids": db.get("cwe_ids", []),
                "summary": adv.get("summary", ""),
            }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    (INTEL / "ghsa.json").write_text(json.dumps(dict(sorted(out.items())), indent=1) + "\n",
                                     encoding="utf-8")
    return len(out)


if __name__ == "__main__":
    INTEL.mkdir(parents=True, exist_ok=True)
    print(f"KEV entries: {refresh_kev()}")
    print(f"GHSA advisories: {refresh_ghsa()}")
    sys.exit(0)
