from php2sfscan.orchestrator import Orchestrator
from tests.fixture_server import FixtureServer


def options(**overrides):
    base = {
        "timeout": 2,
        "connect_timeout": 1,
        "rate": 100,
        "max_requests": 40,
        "retries": 0,
        "allow_private": True,
        "authorized": True,
        "probe_size_mib": 1,
    }
    base.update(overrides)
    return base


def scan(scenario, **overrides):
    with FixtureServer(scenario) as server:
        report = Orchestrator(options(**overrides)).run(server.url)
        return report, list(server.httpd.request_log)


def stage(report, name):
    return next(item for item in report.tests if item.name == name)


def test_probe_not_requested_is_skipped_not_completed():
    report, log = scan("php_vulnerable")
    active = stage(report, "bounded_active_probe")
    assert active.status == "skipped"
    assert active.requests == 0
    assert log == [("GET", "/")]


def test_probe_requested_without_php_prerequisite_is_not_applicable():
    report, log = scan("clean", active_probes=True)
    active = stage(report, "bounded_active_probe")
    assert active.status == "not_applicable"
    assert active.requests == 0
    assert "no active request was sent" in active.detail
    assert log == [("GET", "/")]
    assert report.request_stats["attempts"] == 1


def test_forced_php_probe_really_executes_against_fixture():
    report, log = scan("clean", active_probes=True, force_php=True)
    php = stage(report, "php_detection")
    active = stage(report, "bounded_active_probe")
    assert php.status == "completed"
    assert php.requests == 0
    assert active.status == "completed"
    assert active.requests == 2
    assert [item for item in log if item[0] == "POST"] == [
        ("POST", "/"),
        ("POST", "/"),
    ]
    assert report.request_stats["attempts"] == 3


def test_detected_php_probe_executes_and_counts_requests_truthfully():
    report, log = scan("php_vulnerable", active_probes=True)
    php = stage(report, "php_detection")
    active = stage(report, "bounded_active_probe")
    assert php.requests == 0
    assert active.status == "completed"
    assert active.requests == 2
    assert "php_memory_exhausted_unknown" in active.detail
    assert len(log) == 3
    assert report.request_stats["attempts"] == 3
    assert report.request_stats["responses"] == 3
    assert report.request_stats["bytes_sent"] >= 1_000_000


def test_rejected_probe_is_completed_but_makes_no_vulnerability_claim():
    report, log = scan("php_rejecting_probe", active_probes=True)
    active = stage(report, "bounded_active_probe")
    assert active.status == "completed"
    assert active.requests == 2
    assert "rejected with HTTP 413" in active.detail
    assert "no vulnerability conclusion" in active.detail
    assert len(log) == 3
    assert all(
        finding.verdict != "CONFIRMED_VULNERABLE" for finding in report.findings
    )


def test_failed_control_is_failed_and_no_probe_is_sent():
    report, log = scan("php_control_failure", active_probes=True)
    active = stage(report, "bounded_active_probe")
    assert active.status == "failed"
    assert active.requests == 1
    assert "control" in active.detail.lower()
    assert log == [("GET", "/"), ("POST", "/")]


def test_budget_exhaustion_blocks_probe_and_does_not_claim_completion():
    report, log = scan("php_vulnerable", active_probes=True, max_requests=2)
    php = stage(report, "php_detection")
    active = stage(report, "bounded_active_probe")
    assert php.status == "blocked"
    assert active.status == "blocked"
    assert active.requests == 1
    assert "budget" in active.detail.lower()
    assert log == [("GET", "/"), ("POST", "/")]
    assert report.request_stats["budget_exceeded"] is True


def test_active_probe_results_remain_capped_below_confirmed():
    report, _ = scan("php_vulnerable", active_probes=True)
    assert any(
        finding.verdict == "LIKELY_VULNERABLE" for finding in report.findings
    )
    for finding in report.findings:
        assert finding.verdict != "CONFIRMED_VULNERABLE"
        assert finding.exploit_chain_verified is False


def test_probe_size_is_bounded_in_report_metadata():
    report, _ = scan("php_vulnerable", active_probes=True, probe_size_mib=2)
    active = stage(report, "bounded_active_probe")
    assert "2 MiB" in active.detail
    php_finding = next(
        finding for finding in report.findings if finding.vuln_id == "CVE-2026-109618"
    )
    assert php_finding is not None
    assert report.request_stats["bytes_sent"] >= 2_000_000
