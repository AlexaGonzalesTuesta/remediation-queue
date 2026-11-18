from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_yaml(rel_path: str) -> dict:
    with open(ROOT / rel_path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_services() -> dict:
    return load_yaml("config/services.yml")["services"]


def load_policy() -> dict:
    return load_yaml("config/policy.yml")


def service_for_path(path: str, services: dict) -> str | None:
    norm = path.replace("\\", "/")
    for name, svc in services.items():
        if norm.startswith(svc["path"] + "/") or norm == svc["path"]:
            return name
    return None
