# Risk acceptance policy

Sometimes a finding is real but fixing it now costs more than the risk. This is how a team
says so on the record.

| Rule | Value | Where it's enforced |
|---|---|---|
| Tiers that can be accepted | P3, P4 | `config/policy.yml`, dashboard form |
| Maximum duration | 90 days | same |
| Required fields | reason, named approver, expiry | dashboard form |
| On expiry | finding reopens and counts against the release gate | dashboard and `gate.py` |

P1 and P2 findings can't be accepted. The only path is a formal exception approved by the
CISO, which is outside this tool on purpose.

## What a good reason looks like

- Good: "Sampling for an internal report only; no security decision depends on it."
- Not enough: "Behind the WAF." A WAF lowers the odds of exploitation; it doesn't remove
  the flaw, and attackers routinely bypass signature rules.

## Review

The Risk exceptions view lists every accepted finding with its approver and days left.
Review it monthly; anything renewed twice should be fixed instead.
