"""Run the three scanners against targets/ and save their raw JSON.

Bandit (code), detect-secrets (credentials) and pip-audit (dependencies).
pip-audit needs internet access to PyPI's vulnerability data.
"""
from __future__ import annotations

import datetime as dt
import json
# Runs fixed scanner commands only; no user input reaches a shell.
import subprocess  # nosec B404
import sys

from remediation_queue.build import SCANS
from remediation_queue.config import ROOT, load_services


def _run(args: list) -> subprocess.CompletedProcess:
    # Scanners exit non-zero when they find issues; that is expected here.
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True)  # nosec B603


def _version(module: str) -> str:
    out = _run([sys.executable, "-m", module, "--version"]).stdout.strip().splitlines()
    return out[0] if out else "unknown"


def run_all(log=print) -> None:
    SCANS.mkdir(parents=True, exist_ok=True)

    log("Bandit: scanning code ...")
    _run([sys.executable, "-m", "bandit", "-r", "targets", "-f", "json", "-q",
          "-o", str(SCANS / "bandit.json")])

    log("detect-secrets: scanning for credentials ...")
    res = _run([sys.executable, "-m", "detect_secrets", "scan", "--all-files", "targets"])
    if res.returncode != 0:
        raise RuntimeError(f"detect-secrets failed: {res.stderr.strip()}")
    data = json.loads(res.stdout)
    data.pop("generated_at", None)  # keeps the snapshot diff-free between runs
    (SCANS / "secrets.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")

    for name, svc in load_services().items():
        log(f"pip-audit: checking {name} dependencies ...")
        out = SCANS / f"pip_audit_{name}.json"
        res = _run([sys.executable, "-m", "pip_audit", "-r", f"{svc['path']}/service-deps.txt",
                    "--no-deps", "--disable-pip", "-f", "json", "-o", str(out)])
        if not out.exists():
            raise RuntimeError(f"pip-audit failed for {name}: {res.stderr.strip()[-400:]}")

    meta = {
        "scanned_on": dt.date.today().isoformat(),
        "tools": {
            "bandit": _version("bandit").replace("__main__.py", "bandit"),
            "detect-secrets": _version("detect_secrets"),
            "pip-audit": _version("pip_audit"),
        },
    }
    (SCANS / "meta.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    log(f"Saved raw results to {SCANS.relative_to(ROOT)}")
