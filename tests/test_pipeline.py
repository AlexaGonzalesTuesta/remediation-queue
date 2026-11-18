import json

from remediation_queue import cli
from remediation_queue.build import build_queue
from remediation_queue.config import ROOT
from remediation_queue.evaluate import detection, prioritization


def test_dashboard_data_matches_a_fresh_build():
    """Fails if someone changed policy or scans without running `build`."""
    committed = json.loads((ROOT / "docs/data/queue.json").read_text(encoding="utf-8"))
    assert committed == json.loads(json.dumps(build_queue()))


def test_queue_contains_every_kind_of_finding():
    kinds = {f["kind"] for f in build_queue()["findings"]}
    assert kinds == {"code", "secret", "dependency", "review"}


def test_known_exploited_langflow_is_top_of_queue():
    top = build_queue()["findings"][0]
    assert top["package"] == "langflow" and top["kev"]


def test_gate_exit_codes(capsys):
    assert cli.main(["gate", "--service", "advisor-tools"]) == 1
    assert cli.main(["gate", "--service", "reporting-batch"]) == 0
    assert cli.main(["gate", "--service", "reporting-batch", "--days", "30"]) == 1
    assert cli.main(["gate", "--report"]) == 0
    assert cli.main(["gate", "--service", "nope"]) == 2


def test_scanners_catch_everything_except_access_control():
    d = detection(build_queue()["findings"])
    assert d["auto_hit"] == d["automatable"]
    assert len(d["missed_by_tools"]) == 1


def test_queue_beats_severity_sort_on_effort_to_clear_fix_first():
    rows = prioritization(build_queue()["findings"])["rows"]
    ours = rows["Remediation Queue (this project)"]
    assert ours["effort_to_clear"] < rows["Sort by scanner severity"]["effort_to_clear"]
    assert ours["hits_in_top_k"] > rows["Sort by scanner severity"]["hits_in_top_k"]
