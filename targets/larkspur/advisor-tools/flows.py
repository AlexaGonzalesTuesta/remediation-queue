"""Advisor tools: AI workflow prototype that drafts client meeting summaries.

Internal service. Intentionally insecure demo code. See targets/README.md.
"""
import subprocess


def render_summary(client_name):
    subprocess.run(f"python render_summary.py --client {client_name}", shell=True, check=True)
