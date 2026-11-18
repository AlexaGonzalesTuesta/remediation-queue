"""Threat intel lookups from committed snapshots (refresh with scripts/refresh_intel.py)."""
from __future__ import annotations

import csv
import json

from remediation_queue.config import ROOT


def load_kev() -> dict:
    """CVE id -> KEV row (CISA Known Exploited Vulnerabilities catalog)."""
    path = ROOT / "data/intel/kev.csv"
    with open(path, encoding="utf-8", newline="") as fh:
        return {row["cveID"]: row for row in csv.DictReader(fh)}


def load_ghsa() -> dict:
    """GHSA id -> {severity, cwe_ids, summary} from the GitHub Advisory Database."""
    path = ROOT / "data/intel/ghsa.json"
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
