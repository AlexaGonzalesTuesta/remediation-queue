from remediation_queue import normalize
from remediation_queue.config import load_services

SERVICES = load_services()


def bandit_result(test_id, path, line=5, sev="HIGH", conf="HIGH", cwe=89):
    return {"filename": path, "line_number": line, "test_id": test_id, "issue_text": "x",
            "issue_severity": sev, "issue_confidence": conf, "issue_cwe": {"id": cwe}}


def test_bandit_maps_path_to_service_and_skips_import_only_rules():
    report = {"results": [
        bandit_result("B608", "targets/larkspur/client-portal/app.py"),
        bandit_result("B404", "targets/larkspur/advisor-tools/flows.py", cwe=78),
        bandit_result("B608", "somewhere/else.py"),
    ]}
    out = normalize.from_bandit(report, SERVICES)
    assert [(f["service"], f["rule"]) for f in out] == [("client-portal", "B608")]
    assert out[0]["cwe"] == "CWE-89"
    assert "SQL injection" in out[0]["title"]


def test_windows_paths_are_normalized():
    report = {"results": [bandit_result("B501", "targets\\larkspur\\money-movement\\transfers.py")]}
    out = normalize.from_bandit(report, SERVICES)
    assert out[0]["service"] == "money-movement"
    assert out[0]["file"] == "targets/larkspur/money-movement/transfers.py"


def test_secret_detectors_on_same_line_become_one_finding():
    hit = {"type": "Secret Keyword", "line_number": 11}
    report = {"results": {"targets/larkspur/money-movement/transfers.py": [
        dict(hit, type="Hex High Entropy String"), hit]}}
    out = normalize.from_detect_secrets(report, SERVICES)
    assert len(out) == 1
    assert out[0]["kind"] == "secret"


def test_bandit_b105_dropped_when_secret_scanner_found_same_line():
    code = normalize.from_bandit({"results": [bandit_result(
        "B105", "targets/larkspur/client-portal/app.py", line=11, sev="LOW", cwe=259)]}, SERVICES)
    secret = normalize.from_detect_secrets({"results": {"targets/larkspur/client-portal/app.py": [
        {"type": "Secret Keyword", "line_number": 11}]}}, SERVICES)
    out = normalize.drop_duplicate_lines(code + secret)
    assert [f["kind"] for f in out] == ["secret"]


def test_pip_audit_groups_by_package_and_picks_version_that_fixes_all():
    report = {"dependencies": [{"name": "demo", "version": "1.0.0", "vulns": [
        {"id": "PYSEC-1", "aliases": ["GHSA-aaaa", "CVE-2099-0001"], "fix_versions": ["1.0.5"]},
        {"id": "PYSEC-2", "aliases": ["CVE-2099-0002"], "fix_versions": ["1.2.0", "0.9.9"]},
    ]}]}
    ghsa = {"GHSA-aaaa": {"severity": "HIGH"}}
    kev = {"CVE-2099-0002": {"vulnerabilityName": "Demo RCE", "dateAdded": "2099-01-01",
                             "knownRansomwareCampaignUse": "Unknown"}}
    out = normalize.from_pip_audit({"reporting-batch": report}, SERVICES, ghsa, kev)
    assert len(out) == 1
    f = out[0]
    assert f["fixed_in"] == "1.2.0"
    assert f["scanner_severity"] == "HIGH"
    assert f["unrated_advisories"] == 1
    assert [k["cve"] for k in f["kev"]] == ["CVE-2099-0002"]
    assert f["advisory_count"] == 2


def test_pip_audit_without_fix_suggests_isolation():
    report = {"dependencies": [{"name": "demo", "version": "1.0.0", "vulns": [
        {"id": "PYSEC-1", "aliases": [], "fix_versions": []}]}]}
    f = normalize.from_pip_audit({"reporting-batch": report}, SERVICES, {}, {})[0]
    assert f["fixed_in"] is None
    assert "No fixed version" in f["fix"]
