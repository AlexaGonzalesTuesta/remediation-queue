from remediation_queue import scoring
from remediation_queue.config import load_policy, load_services

SERVICES = load_services()
POLICY = load_policy()


def finding(**kw):
    base = {"id": "x", "kind": "code", "service": "reporting-batch", "file": "f.py", "line": 1,
            "rule": "B0", "cwe": None, "title": "t", "scanner_severity": "MEDIUM",
            "confidence": "HIGH", "effort": 1, "age_days": 0}
    base.update(kw)
    return base


def test_cwe_floor_raises_sql_injection_to_high():
    f = scoring.score_finding(finding(cwe="CWE-89", scanner_severity="MEDIUM"), SERVICES, POLICY)
    assert f["severity"] == "HIGH"
    assert f["severity_raised_by_cwe"] is True


def test_same_finding_scores_higher_on_internet_facing_critical_service():
    low = scoring.score_finding(finding(service="reporting-batch"), SERVICES, POLICY)
    high = scoring.score_finding(finding(service="client-portal"), SERVICES, POLICY)
    assert high["score"] > low["score"] * 2


def test_known_exploited_is_always_p1():
    f = scoring.score_finding(finding(kind="dependency", scanner_severity="LOW",
                                      kev=[{"cve": "CVE-1"}]), SERVICES, POLICY)
    assert f["priority"] == "P1"
    assert "Known Exploited" in f["forced_p1"]


def test_secret_in_money_service_is_p1_but_not_in_reporting():
    money = scoring.score_finding(finding(kind="secret", service="money-movement",
                                          scanner_severity="HIGH", confidence="MEDIUM"), SERVICES, POLICY)
    report = scoring.score_finding(finding(kind="secret", service="reporting-batch",
                                           scanner_severity="HIGH", confidence="MEDIUM"), SERVICES, POLICY)
    assert money["priority"] == "P1"
    assert report["priority"] != "P1"


def test_rank_orders_by_tier_then_score_then_effort():
    a = dict(finding(id="a"), priority="P2", score=9.0, effort=1)
    b = dict(finding(id="b"), priority="P1", score=8.0, effort=3)
    c = dict(finding(id="c"), priority="P2", score=9.0, effort=3)
    assert [f["id"] for f in scoring.rank([a, b, c])] == ["b", "a", "c"]


def test_sla_matches_policy():
    f = scoring.score_finding(finding(scanner_severity="LOW"), SERVICES, POLICY)
    assert f["sla_days"] == POLICY["sla_days"][f["priority"]]
