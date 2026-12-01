from php2sfscan.models import DNSInfo, Finding, ScanReport
from php2sfscan.orchestrator import Orchestrator
from php2sfscan.safe_validation import (
    eligible_findings,
    has_safe_validation,
    run_safe_validation,
)
from php2sfscan.scope import CancellationToken
from tests.fixture_server import FixtureServer


def options(**overrides):
    base = {
        "timeout": 6,
        "connect_timeout": 3,
        "rate": 100,
        "max_requests": 30,
        "retries": 0,
        "allow_private": True,
        "authorized": True,
    }
    base.update(overrides)
    return base


def test_no_eligible_findings_is_unavailable():
    with FixtureServer("clean") as server:
        report = Orchestrator(options()).run(server.url)
        summary = run_safe_validation([report], options())
    assert summary["status"] == "unavailable"
    assert summary["requests"] == 0
    assert summary["scope_revalidated"] is False
    assert report.safe_validation["status"] == "unavailable"
    assert has_safe_validation([report]) is False


def test_wordpress_safe_validation_reproduces_without_rce():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options()).run(server.url)
        summary = run_safe_validation([report], options())
    assert summary["status"] == "completed"
    assert summary["requests"] >= 4
    assert summary["scope_revalidated"] is True
    result = summary["results"][0]
    assert result["vuln_id"] == "CVE-2026-64638"
    assert result["original_verdict"] == "CONFIRMED_VULNERABLE"
    assert result["fresh_verdict"] == "CONFIRMED_VULNERABLE"
    assert result["outcome"] == "REPRODUCED"
    assert any("did not authenticate" in item for item in summary["limitations"])
    assert all("shell" not in item.lower() or "did not" in item.lower() for item in summary["limitations"])


def test_php_safe_validation_does_not_resend_active_probe():
    with FixtureServer("php_vulnerable") as server:
        report = Orchestrator(options(active_probes=True, probe_size_mib=1)).run(server.url)
        summary = run_safe_validation([report], options(active_probes=True, probe_size_mib=1))
    php = [item for item in summary["results"] if item["vuln_id"].startswith("CVE-2026-1096")]
    assert len(php) == 2
    assert all(item["outcome"] == "CONSISTENT" for item in php)
    assert summary["bytes_sent"] < 20_000
    assert any("did not resend" in item for item in summary["limitations"])


def test_safe_validation_revalidates_scope():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options()).run(server.url)
        summary = run_safe_validation([report], options(allow_private=False))
    assert summary["status"] == "failed"
    assert summary["requests"] == 0
    assert summary["limitations"]


def test_eligible_findings_are_explicit():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options()).run(server.url)
    eligible = eligible_findings([report])
    assert len(eligible) == 1
    assert eligible[0][1].vuln_id == "CVE-2026-64638"
    assert eligible[0][1].safe_validation_method


def _eligible_report(target: str, vuln_id: str = "CVE-2026-109618") -> ScanReport:
    report = ScanReport(target=target, target_kind="ip")
    report.findings.append(
        Finding(
            vuln_id=vuln_id,
            name="synthetic eligible finding",
            affected_component="PHP",
            target=target,
            verdict="POTENTIALLY_VULNERABLE",
            safe_validation_available=True,
            safe_validation_method="fixture",
        )
    )
    return report


def test_safe_validation_attaches_fresh_result_to_finding():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options()).run(server.url)
        summary = run_safe_validation([report], options())
    finding = next(
        item for item in report.findings if item.vuln_id == "CVE-2026-64638"
    )
    assert summary["status"] == "completed"
    assert finding.safe_validation_result is not None
    assert finding.safe_validation_result["outcome"] == "REPRODUCED"
    payload = report.to_dict()
    stored = next(
        item
        for item in payload["findings"]
        if item["vuln_id"] == "CVE-2026-64638"
    )
    assert stored["safe_validation_result"]["outcome"] == "REPRODUCED"


def test_safe_validation_timeout_is_distinguished():
    with FixtureServer("clean") as server:
        report = _eligible_report(server.url + "slow")
        summary = run_safe_validation([report], options(timeout=0.5, connect_timeout=0.5))
    assert summary["status"] == "timeout"
    assert summary["requests"] == 1
    stage = next(item for item in report.tests if item.name == "safe_validation")
    assert stage.status == "timeout"
    assert "timed out" in stage.detail.lower()


def test_safe_validation_budget_exhaustion_reports_actual_requests():
    with FixtureServer("redirect_same_host") as server:
        report = _eligible_report(server.url)
        summary = run_safe_validation(
            [report], options(max_requests=1, follow_redirects=True)
        )
    assert summary["status"] == "failed"
    assert summary["requests"] == 1
    stage = next(item for item in report.tests if item.name == "safe_validation")
    assert stage.status == "failed"
    assert stage.requests == 1
    assert "budget" in stage.detail.lower()


def test_safe_validation_cancellation_is_distinguished():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options()).run(server.url)
        token = CancellationToken()
        token.cancel()
        summary = run_safe_validation([report], options(), cancellation=token)
    assert summary["status"] == "cancelled"
    stage = next(item for item in report.tests if item.name == "safe_validation")
    assert stage.status == "cancelled"


def test_safe_validation_network_failure_is_failed_not_completed():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options()).run(server.url)
        port = server.httpd.server_address[1]
    summary = run_safe_validation(
        [report], options(timeout=0.5, connect_timeout=0.5, retries=0)
    )
    assert summary["status"] == "failed"
    assert summary["results"] == []
    stage = next(item for item in report.tests if item.name == "safe_validation")
    assert stage.status == "failed"


def test_not_applicable_findings_are_not_offered_safe_validation():
    with FixtureServer("clean") as server:
        report = Orchestrator(options()).run(server.url)
    assert eligible_findings([report]) == []
    assert has_safe_validation([report]) is False
    assert all(
        finding.safe_validation_available is False for finding in report.findings
    )


def test_safe_validation_dns_failure_is_failed_and_recorded(monkeypatch):
    report = _eligible_report("http://fixture.invalid/")

    class Resolver:
        def __init__(self, timeout=2):
            pass

        def resolve(self, host):
            return DNSInfo(host=host, addresses=[], error="fixture DNS failure")

    monkeypatch.setattr("php2sfscan.safe_validation.DNSResolver", Resolver)
    summary = run_safe_validation([report], options())
    assert summary["status"] == "failed"
    assert summary["scope_revalidated"] is False
    assert summary["requests"] == 0
    stage = next(item for item in report.tests if item.name == "safe_validation")
    assert stage.status == "failed"
    assert "DNS" in stage.detail


def test_safe_validation_without_fresh_evidence_is_unavailable(monkeypatch):
    with FixtureServer("clean") as server:
        report = _eligible_report(server.url)
        monkeypatch.setattr(
            "php2sfscan.safe_validation.PHPDetector.detect",
            lambda self, *args, **kwargs: [],
        )
        summary = run_safe_validation([report], options())
    assert summary["status"] == "unavailable"
    assert summary["scope_revalidated"] is True
    assert summary["results"][0]["outcome"] == "UNAVAILABLE"


def test_mixed_targets_store_explicit_unavailable_per_report():
    with FixtureServer("clean") as clean_server, FixtureServer("wordpress_vulnerable") as wp_server:
        clean_report = Orchestrator(options()).run(clean_server.url)
        wp_report = Orchestrator(options()).run(wp_server.url)
        summary = run_safe_validation([clean_report, wp_report], options())
    assert summary["status"] == "completed"
    assert clean_report.safe_validation["status"] == "unavailable"
    assert clean_report.safe_validation["requests"] == 0
    assert clean_report.safe_validation["scope_revalidated"] is False
    assert wp_report.safe_validation["status"] == "completed"
    assert wp_report.safe_validation["requests"] >= 4
    assert wp_report.safe_validation["scope_revalidated"] is True
