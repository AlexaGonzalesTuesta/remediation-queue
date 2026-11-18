from remediation_queue.config import load_policy, load_services
from remediation_queue.gate import evaluate

SERVICES = load_services()
POLICY = load_policy()


def f(service, priority, sla=30, age=0, status="open", kev=None):
    return {"service": service, "priority": priority, "sla_days": sla, "age_days": age,
            "status": status, "title": "t", "kev": kev or []}


def test_open_p1_blocks():
    assert evaluate([f("advisor-tools", "P1")], SERVICES, POLICY)["advisor-tools"]["decision"] == "BLOCK"


def test_fixed_p1_passes():
    out = evaluate([f("advisor-tools", "P1", status="fixed")], SERVICES, POLICY)
    assert out["advisor-tools"]["decision"] == "PASS"


def test_sla_breach_blocks_only_after_days_pass():
    fs = [f("reporting-batch", "P3", sla=90, age=70)]
    assert evaluate(fs, SERVICES, POLICY)["reporting-batch"]["decision"] == "PASS"
    assert evaluate(fs, SERVICES, POLICY, day_offset=30)["reporting-batch"]["decision"] == "BLOCK"


def test_accepted_risk_does_not_block():
    fs = [f("reporting-batch", "P3", sla=90, age=200, status="accepted")]
    assert evaluate(fs, SERVICES, POLICY)["reporting-batch"]["decision"] == "PASS"


def test_every_service_gets_a_decision():
    assert set(evaluate([], SERVICES, POLICY)) == set(SERVICES)
