# Remediation Queue

Turns the output of three security scanners into one ranked fix list and a ship/block decision for every service, using the business context the scanners don't have.

**Live demo: [alexagonzalestuesta.github.io/remediation-queue](https://alexagonzalestuesta.github.io/remediation-queue/)**. It opens on a sample scan. Your changes stay in your own browser.

![Remediation Queue demo](assets/demo.gif)

## Why this exists

A security team at a financial firm runs code, secret and dependency scanners on every service. The scanners return hundreds of rows, sorted by a severity that knows nothing about the business: an MD5 hash in a nightly report and SQL injection on the client sign-in page can get the same label. Engineers either fix whatever is at the top of the export or stop reading it.

This project answers the question an application security engineer gets every Monday: **which fixes remove the most risk to client money and client data this week, and which releases have to wait?**

## What's different

- **Context-aware ranking.** The same Jinja2 vulnerability is P2 in the internet-facing client portal and P3 in an internal reporting job, because the queue weighs exposure and how critical the service is.
- **Real threat intel.** CVEs on CISA's Known Exploited Vulnerabilities list are always P1. The sample's Langflow pin hits five of them, which is why an "internal prototype" tops the queue.
- **One finding per fix.** pip-audit returns 58 rows for Langflow 1.2.0, many of them the same advisory under different ids. The queue merges them into 33 distinct advisories and one row: upgrade to 1.10.3.
- **Scanner severity is corrected where it's wrong for a fund company.** Bandit rates the sign-in SQL injection Medium with Low confidence. The queue floors injection, deserialization, broken access control, exposed credentials and disabled TLS checks at High.
- **It admits what scanners can't see.** The worst flaw in the client portal (any signed-in client can download any account's statements) is found by human code review, not by any tool, and the queue takes review findings alongside scanner output.
- **Policy is enforced, not suggested.** P1s can't be risk-accepted, accepted risks expire, and the release gate in CI uses the same rule as the dashboard.

## 2-minute tour

1. Open the [live demo](https://alexagonzalestuesta.github.io/remediation-queue/). The sample scan is already loaded and ranked.
2. Click the top finding (Langflow). The formula shows exactly why it ranks first.
3. Click **Mark fixed**. Watch "Risk removed" and the **Release gate** count change.
4. Go to **Scenarios** and run **Try to accept risk on a P1**, then press Submit. Policy refuses it.
5. Run **A month passes**. The reporting job, which has no P1s, is now blocked by findings past their SLA.
6. Use the **···** menu (top right) to reset your sandbox.

## Results

From the [evaluation suite](eval/RESULTS.md) (`python -m remediation_queue eval`), on a real scan of the sample code:

| Measure | Result |
|---|---|
| Planted weaknesses found by automated scanners | 22 of 23 (the miss is broken access control, caught by code review) |
| Raw scanner rows reduced to actionable findings | 148 rows to 23 findings |
| Fix-first findings in the top 10, this queue | 8 of 10 |
| Fix-first findings in the top 10, sorted by scanner severity | 6 of 10 |
| Fix-first findings in the top 10, oldest first | 3 of 10 |
| Effort to clear every fix-first finding (queue vs severity sort) | 25 vs 31 of 36 points |
| Release gate scenarios behaving as expected | 6 of 6 |
| Unit tests | 23 passing on Python 3.9, 3.11, 3.12 and 3.13 |

The fix-first labels in `eval/labels.yml` were written from three stated criteria before comparing rankings. They are still my judgment, not incident data; see Limitations.

## Run it locally

Windows, Command Prompt, Python 3.9 or newer. After unzipping or cloning, open the folder that contains `README.md`.

```
cd remediation-queue
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest -q
python -m remediation_queue show
python -m remediation_queue gate --service advisor-tools
python -m remediation_queue eval
python -m remediation_queue serve
```

Then open http://localhost:8000 and press Ctrl+C in the window to stop the server.

To re-run the real scanners and refresh threat intel (needs internet and git):

```
python -m remediation_queue scan
python scripts/refresh_intel.py
python -m remediation_queue build
```

| Command | What it does |
|---|---|
| `scan` | Runs Bandit, detect-secrets and pip-audit on `targets/` and saves raw JSON in `data/scans/` |
| `build` | Normalizes, scores and ranks, then writes `docs/data/queue.json` for the dashboard |
| `show --top 10` | Prints the top of the queue |
| `gate [--service NAME] [--days N]` | Prints ship or block per service; exit code 1 when blocked |
| `eval` | Runs the evaluation suite and writes `eval/RESULTS.md` |
| `serve` | Serves the dashboard at http://localhost:8000 |

## How it works

```
targets/larkspur/*  ->  Bandit, detect-secrets, pip-audit  ->  data/scans/*.json
                                                                   |
config/services.yml (exposure, criticality)                        v
config/policy.yml   (weights, tiers, SLAs)       ->  normalize -> score -> rank -> gate
data/intel/ (CISA KEV, GitHub advisory severity)                   |
data/manual_review.yml (code review findings)                      v
                                                     docs/data/queue.json -> dashboard
```

**Score** = severity points × scanner confidence × exposure × service criticality × 2 if known exploited. Every weight is in `config/policy.yml`.

| Tier | Rule | Fix within |
|---|---|---|
| P1 | score 11+, any known-exploited CVE, or a credential in a money or identity service | 7 days |
| P2 | score 6+ | 30 days |
| P3 | score 3+ | 90 days |
| P4 | below 3 | 180 days |

## Repo map

| Path | Contents |
|---|---|
| `remediation_queue/` | Normalizer, scoring, release gate, CLI, evaluation |
| `targets/larkspur/` | Fictional fund company services, insecure on purpose |
| `config/` | Service catalog and remediation policy |
| `data/` | Raw scanner output, threat-intel snapshots, review findings |
| `docs/` | The dashboard (static HTML, CSS and JS, served by GitHub Pages) |
| `playbooks/` | [Triage runbook](playbooks/vulnerability-triage-runbook.md), [DevSecOps pipeline](playbooks/devsecops-pipeline.md), [secure coding fixes](playbooks/secure-coding-fixes.md), [risk acceptance policy](playbooks/risk-acceptance-policy.md) |
| `eval/` | Planted-weakness list, fix-first labels, results |
| `tests/` | Unit and pipeline tests |
| `.github/workflows/` | CI on every push; weekly real security scan |

## Why I built this

At Reveal Risk, a cybersecurity consulting firm, I worked on the people side of security: I trained and ran my own face and voice models with open-source tools (DeepFaceLab and RVC) for the firm's deepfake-awareness service, and built a KPI and KRI tracker that checked a client's coverage against NIST. That work showed me how clients measure security risk, but not how vulnerabilities in code get found, ranked and fixed. I wanted to learn the engineering side by building the tool a security engineer would use on a Monday morning.

## How I built it

I wrote a small, intentionally insecure fund company with four services, ran real scanners against it (Bandit, detect-secrets and pip-audit), and pulled real threat intelligence from CISA's KEV catalog and the GitHub Advisory Database. The scoring policy, severity floors and SLAs are written as configuration so they can be challenged and changed without touching code. The dashboard is plain HTML, CSS and JavaScript with no build step, so it runs free on GitHub Pages and each visitor gets a private sandbox in their own browser. I used an AI coding assistant to speed up the build, and tested every command and dashboard flow before publishing.

## Limitations and next steps

- **The company and its code are fictional.** The advisories, KEV entries and GitHub severities are real snapshots from November 2026; the services, owners and finding ages are made up.
- **Fix-first labels are mine.** They follow written criteria, but a real evaluation would use a team's incident and exploitation history.
- **No EPSS yet.** Exploit-prediction scores would rank non-KEV CVEs better. The FIRST EPSS API is the next data source to add.
- **Bandit is Python-only.** A real pipeline would add Semgrep for other languages and a container image scanner.
- **The dashboard's "fixed" is a click.** In production a finding closes only when the next scan stops reporting it.
- **Weights are judgment calls.** They're documented and tested, not fitted to data.
- **Counts move with scanner versions.** Older pip-audit releases (the newest one that supports Python 3.9 is 2.9) return slightly different advisory aliases, so a re-scan on Python 3.9 can differ by one or two advisories.

## License

MIT. Fonts are IBM Plex, under the SIL Open Font License (`docs/fonts/OFL-LICENSE.txt`).
