import socket

import pytest

from php2sfscan.errors import AuthorizationError, ScanCancelled, ScopeError
from php2sfscan.orchestrator import Orchestrator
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


def scan(scenario: str, **overrides):
    with FixtureServer(scenario) as server:
        return Orchestrator(options(**overrides)).run(server.url)


def verdicts(report):
    return {finding.vuln_id: finding.verdict for finding in report.findings}


def test_clean_scan_marks_absent_prerequisites_not_applicable():
    report = scan("clean")
    assert set(verdicts(report).values()) == {"NOT_APPLICABLE"}
    for finding in report.findings:
        assert finding.verdict != "NOT_DETECTED"
    assert report.errors == []
    assert report.request_stats["attempts"] == 1
    assert report.infrastructure["cdn"]["state"] in ("NOT_DETECTED", "UNKNOWN")


def test_wordpress_xss_is_confirmed_but_rce_is_not():
    report = scan("wordpress_vulnerable")
    assert verdicts(report)["CVE-2026-64638"] == "CONFIRMED_VULNERABLE"
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-64638")
    assert finding.exploit_chain_verified is False
    assert finding.attack_path_type == "inferred"
    assert finding.reproducibility == "reproducible"
    assert any("RCE chain" in item for item in finding.limitations)
    assert finding.synthetic is False
    wp_test = next(t for t in report.tests if t.name == "wordpress_detection")
    assert wp_test.requests == 3
    assert report.request_stats["attempts"] == 4


def test_wordpress_patched_is_not_detected():
    report = scan("wordpress_patched")
    assert verdicts(report)["CVE-2026-64638"] == "NOT_DETECTED"


def test_wordpress_control_reflection_is_inconclusive():
    report = scan("wordpress_reflect_all")
    assert verdicts(report)["CVE-2026-64638"] == "INCONCLUSIVE"
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-64638")
    assert finding.contradictions


def test_waf_block_is_reported_as_mitigated():
    report = scan("wordpress_waf_block")
    assert verdicts(report)["CVE-2026-64638"] == "MITIGATED_OR_BLOCKED"
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-64638")
    assert "control request succeeded" in finding.validation_rationale.lower() or finding.limitations


def test_php_version_only_is_potential():
    report = scan("php_vulnerable")
    assert verdicts(report)["CVE-2026-109618"] == "POTENTIALLY_VULNERABLE"
    assert verdicts(report)["CVE-2026-109619"] == "POTENTIALLY_VULNERABLE"
    assert verdicts(report)["CVE-2026-64638"] == "NOT_APPLICABLE"


def test_php_evidence_records_sapi_provenance_and_confidence():
    report = scan("php_vulnerable")
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-109619")
    assert any(
        "sapi=apache2handler" in item
        and "source=header:server" in item
        and "confidence=MEDIUM" in item
        and "persistent_worker=True" in item
        for item in finding.evidence
    )


def test_nginx_php_does_not_infer_fpm_or_worker_persistence():
    report = scan("php_vulnerable_nginx")
    php = report.fingerprint["php"]
    assert php["detected"] is True
    assert php["version"] == "8.3.14"
    assert php["sapi"] is None
    assert php["sapi_source"] is None
    assert php["persistent_worker"] is None
    assert verdicts(report)["CVE-2026-109619"] == "POTENTIALLY_VULNERABLE"
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-109619")
    assert any("persistence was not established" in item for item in finding.limitations)
    assert any("sapi=unknown" in item for item in finding.evidence)
    assert all(f.verdict != "CONFIRMED_VULNERABLE" for f in report.findings)


def test_php_eol_is_potential():
    report = scan("php_eol")
    assert verdicts(report)["CVE-2026-109618"] == "POTENTIALLY_VULNERABLE"


def test_php_patched_is_not_detected():
    report = scan("php_patched")
    assert verdicts(report)["CVE-2026-109618"] == "NOT_DETECTED"
    assert verdicts(report)["CVE-2026-109619"] == "NOT_DETECTED"


def test_active_probe_requires_authorization():
    with FixtureServer("php_vulnerable") as server:
        with pytest.raises(AuthorizationError):
            Orchestrator(options(active_probes=True, authorized=False)).run(server.url)


def test_active_probe_is_likely_never_confirmed():
    report = scan("php_vulnerable", active_probes=True, probe_size_mib=1)
    assert verdicts(report)["CVE-2026-109618"] == "LIKELY_VULNERABLE"
    assert verdicts(report)["CVE-2026-109619"] == "LIKELY_VULNERABLE"
    assert report.request_stats["bytes_sent"] >= 1_000_000
    for finding in report.findings:
        assert finding.verdict != "CONFIRMED_VULNERABLE"
        assert finding.exploit_chain_verified is False


def test_active_probe_on_patched_version_is_contradictory():
    report = scan("php_patched_oom", active_probes=True, probe_size_mib=1)
    assert verdicts(report)["CVE-2026-109618"] == "INCONCLUSIVE"
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-109618")
    assert finding.contradictions


def test_budget_exhaustion_produces_inconclusive_finding():
    report = scan("wordpress_vulnerable", max_requests=1)
    assert verdicts(report)["CVE-2026-64638"] == "INCONCLUSIVE"
    assert report.request_stats["budget_exceeded"] is True
    assert any("budget" in error.lower() for error in report.errors)


def test_pre_cancelled_scan_raises():
    token = CancellationToken()
    token.cancel()
    with FixtureServer("clean") as server:
        with pytest.raises(ScanCancelled):
            Orchestrator(options(), cancellation=token).run(server.url)


def test_private_target_requires_allow_private():
    with FixtureServer("clean") as server:
        with pytest.raises(ScopeError):
            Orchestrator(options(allow_private=False)).run(server.url)


def test_unreachable_target_is_inconclusive():

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    report = Orchestrator(options(timeout=2, connect_timeout=1)).run(
        f"http://127.0.0.1:{port}/"
    )
    assert set(verdicts(report).values()) == {"INCONCLUSIVE"}
    assert report.errors
    assert report.request_stats["attempts"] == 1
    assert any("NOT_DETECTED is not proof" in item for item in report.limitations)


def test_cross_host_redirect_is_refused_and_reported():
    report = scan("redirect_cross_host", follow_redirects=True)
    assert report.request_stats["redirects_refused"] == 1
    assert any("cross-host redirect" in error for error in report.errors)

    assert set(verdicts(report).values()) == {"INCONCLUSIVE"}
    assert sum("cross-host redirect" in error for error in report.errors) == 1


def test_no_origin_discovery_without_explicit_ip():
    report = scan("clean")
    assert report.infrastructure["explicit_origin"] is None
    origin_test = next(t for t in report.tests if t.name == "origin_attribution")
    assert origin_test.status == "skipped"
    assert "no origin discovery" in origin_test.detail


def test_origin_ip_requires_authorization_at_scope_layer():
    with FixtureServer("clean") as server:
        with pytest.raises(ScopeError):
            Orchestrator(
                options(authorized=False, origin_ip="127.0.0.1")
            ).run(server.url)


def test_synthetic_findings_are_labelled():
    report = scan("wordpress_vulnerable", synthetic=True)
    assert report.synthetic is True
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-64638")
    assert finding.synthetic is True
    assert any("SYNTHETIC LAB FIXTURE" in item for item in finding.limitations)
    assert report.infrastructure["cdn"]["state"] in ("NOT_DETECTED", "UNKNOWN")


def test_explicit_origin_is_separate_from_vulnerability_evidence():
    with FixtureServer("wordpress_vulnerable") as server:
        report = Orchestrator(options(origin_ip="127.0.0.1")).run(server.url)

    explicit = report.infrastructure["explicit_origin"]
    assert explicit is not None and explicit["tested"] is True
    assert report.infrastructure["explicit_origin_attribution"]["confidence"] == "HIGH"

    assert report.infrastructure["origin_attribution"]["confidence"] == "MEDIUM"
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-64638")
    assert finding.origin_attribution_confidence == "MEDIUM"
    assert any("collected separately" in item for item in report.limitations)
    origin_test = next(t for t in report.tests if t.name == "origin_attribution")
    assert origin_test.status == "completed"
    assert origin_test.requests == 1


def test_report_has_timestamps_and_verdict_definitions():
    report = scan("clean")
    assert report.started_at
    assert report.finished_at
    assert report.schema_version == "2.0"
    assert report.tool_version == "2.1.0"
    assert set(report.verdict_definitions) == {
        "CONFIRMED_VULNERABLE",
        "LIKELY_VULNERABLE",
        "POTENTIALLY_VULNERABLE",
        "NOT_DETECTED",
        "INCONCLUSIVE",
        "MITIGATED_OR_BLOCKED",
        "NOT_APPLICABLE",
    }
    assert any("not proof of safety" in item for item in report.limitations)


def test_scan_metadata_records_mode_kind_and_cdn_aware():
    report = scan("clean", mode="domain", cdn_aware=True, synthetic=True)
    assert report.mode == "domain"
    assert report.target_kind == "ip"
    assert report.cdn_aware is True
    cdn = report.infrastructure["cdn"]
    assert cdn["cdn_aware"] is True
    assert cdn["dns_observations"]["host"] == "127.0.0.1"
    assert cdn["http_observations"]["status_code"] == 200
    assert any("CDN-aware mode" in item for item in report.limitations)


def test_cdn_aware_records_edge_provider_without_vulnerability_claim():
    report = scan("cdn_cloudflare", cdn_aware=True)
    assert report.cdn_aware is True
    assert report.infrastructure["cdn"]["state"] == "DETECTED"
    assert report.infrastructure["cdn"]["provider"] == "Cloudflare"
    assert all(finding.verdict == "NOT_APPLICABLE" for finding in report.findings)
    assert any("CDN edge" in item for item in report.limitations)
