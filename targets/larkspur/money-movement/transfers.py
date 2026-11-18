"""Money movement: consumes transfer requests from a queue and posts them to the ledger.

Internal service. Intentionally insecure demo code. See targets/README.md.
"""
import pickle

import requests
import yaml

LEDGER_URL = "https://ledger.internal.larkspur.example/v1/postings"
ledger_api_key = "a3f9c1e7b25d4f8e9a0c6b1d7e2f4a8c"


def load_limits(path):
    with open(path) as fh:
        return yaml.load(fh)


def handle_message(raw):
    transfer = pickle.loads(raw)
    limits = load_limits("limits.yml")
    if transfer["amount"] > limits["daily_max"]:
        return {"status": "held_for_review"}
    return post_to_ledger(transfer)


def post_to_ledger(transfer):
    resp = requests.post(
        LEDGER_URL,
        json=transfer,
        headers={"X-Api-Key": ledger_api_key},
        verify=False,
    )
    return resp.json()
