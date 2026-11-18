"""Reporting batch: builds nightly internal fund-flow reports.

Internal service. Intentionally insecure demo code. See targets/README.md.
"""
import random
import tempfile

from jinja2 import Template


def sample_accounts(accounts, n=50):
    return random.sample(accounts, n)


def build_report(rows):
    assert rows, "no rows"
    path = tempfile.mktemp(suffix=".html")
    with open(path, "w") as fh:
        fh.write(Template("{{ rows|length }} rows").render(rows=rows))
    return path
