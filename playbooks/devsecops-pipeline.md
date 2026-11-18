# DevSecOps pipeline

How security checks run in CI, and what each stage decides.

```
code pushed
  └─ CI (every push)            tests, eval suite, self-scan of this repo, gate report
  └─ Security scan (weekly)     Bandit ─┐
                                detect-secrets ─┼─> normalize ─> score ─> rank ─> release gate
                                pip-audit ─┘          ▲
                                CISA KEV + GitHub Advisory Database severities
```

| Stage | Tool | Finds | Output |
|---|---|---|---|
| Static analysis | Bandit | injection, unsafe deserialization, weak crypto, risky config | `data/scans/bandit.json` |
| Secrets | detect-secrets | keys, tokens, passwords in source | `data/scans/secrets.json` |
| Dependencies | pip-audit | published advisories against pinned packages | `data/scans/pip_audit_<service>.json` |
| Threat intel | CISA KEV, GitHub Advisory Database | which CVEs are exploited now, advisory severity | `data/intel/` |
| Prioritize | `remediation_queue build` | one ranked list with SLA dates | `docs/data/queue.json` |
| Gate | `remediation_queue gate` | ship or block, per service | exit code 0 or 1 |

## Using the gate in a deploy pipeline

```yaml
- name: Security gate
  run: python -m remediation_queue gate --service client-portal
```
Exit code 1 stops the deploy and the log lists each blocking finding. In this repo the gate
runs with `--report` so CI stays green on intentionally insecure sample code.

## Choices worth defending

- **Scanners run on a schedule, not on every push.** pip-audit results change when new
  advisories are published even if the code doesn't, so a weekly run catches new CVEs in old
  code.
- **Raw scanner output is kept.** Normalizing is lossy; the raw JSON is the audit trail.
- **The repo scans itself.** CI fails if this project's own code has a Bandit finding.
