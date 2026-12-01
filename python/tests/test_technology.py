import pytest

from php2sfscan.errors import AuthorizationError, ScopeError
from php2sfscan.fingerprint import fingerprint_php, fingerprint_wordpress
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
    }
    base.update(overrides)
    return base


def scan(scenario, **overrides):
    with FixtureServer(scenario) as server:
        report = Orchestrator(options(**overrides)).run(server.url)
        return report, list(server.httpd.request_log)


def stage(report, name):
    return next(item for item in report.tests if item.name == name)


def verdict(report, vuln_id):
    return next(item.verdict for item in report.findings if item.vuln_id == vuln_id)


def test_php_assessment_distinguishes_absent_possible_and_insufficient():
    absent = fingerprint_php({"Server": "fixture"}, "plain page", 200)
    possible = fingerprint_php({}, '<a href="/index.php">home</a>', 200)
    insufficient = fingerprint_php({"Content-Type": "text/html"}, "", 200)
    error_page = fingerprint_php({"Content-Type": "text/html"}, "", 503)
    assert absent["assessment"] == "NOT_DETECTED"
    assert possible["assessment"] == "POSSIBLE"
    assert insufficient["assessment"] == "INSUFFICIENT_EVIDENCE"
    assert error_page["assessment"] == "INSUFFICIENT_EVIDENCE"


def test_wordpress_assessment_requires_multiple_weak_markers():
    single = fingerprint_wordpress({}, "<html>wp-content only</html>", 200)
    double = fingerprint_wordpress({}, "<html>wp-content wp-includes</html>", 200)
    assert single["assessment"] == "POSSIBLE"
    assert single["detected"] is False
    assert double["assessment"] == "DETECTED"
    assert double["detected"] is True


def test_conflicting_php_headers_are_recorded_as_conflicts():
    fp = fingerprint_php(
        {"X-Powered-By": "Express", "Server": "Apache/2.4 mod_php"},
        "",
        200,
    )
    assert fp["detected"] is True
    assert fp["assessment"] == "DETECTED"
    assert fp["conflicts"]
    assert "non-PHP" in fp["conflicts"][0]


def test_conflicting_cms_generator_is_recorded_without_hiding_wordpress():
    fp = fingerprint_wordpress(
        {},
        (
            '<meta name="generator" content="WordPress 7.0.3">'
            '<meta name="generator" content="Drupal 10">wp-content wp-includes'
        ),
        200,
    )
    assert fp["detected"] is True
    assert fp["version"] == "7.0.3"
    assert fp["conflicts"]


def test_clean_surface_is_not_applicable_not_a_silent_negative():
    report, _ = scan("clean")
    assert report.fingerprint["php"]["assessment"] == "NOT_DETECTED"
    assert report.fingerprint["wordpress"]["assessment"] == "NOT_DETECTED"
    assert stage(report, "php_detection").status == "skipped"
    assert "no PHP signal" in stage(report, "php_detection").detail
    assert verdict(report, "CVE-2026-109618") == "NOT_APPLICABLE"
    assert verdict(report, "CVE-2026-64638") == "NOT_APPLICABLE"


def test_ambiguous_php_surface_is_inconclusive_because_detection_was_not_conclusive():
    report, _ = scan("ambiguous_php")
    assert report.fingerprint["php"]["assessment"] == "POSSIBLE"
    assert report.fingerprint["php"]["detected"] is False
    php_stage = stage(report, "php_detection")
    assert php_stage.status == "skipped"
    assert "possible" in php_stage.detail.lower()
    assert verdict(report, "CVE-2026-109618") == "INCONCLUSIVE"


def test_php_without_version_runs_detector_and_returns_inconclusive():
    report, _ = scan("php_no_version")
    assert report.fingerprint["php"]["detected"] is True
    assert report.fingerprint["php"]["version"] is None
    php_stage = stage(report, "php_detection")
    assert php_stage.status == "completed"
    assert php_stage.requests == 0
    assert verdict(report, "CVE-2026-109618") == "INCONCLUSIVE"


def test_error_page_is_insufficient_evidence_not_absent():
    report, _ = scan("error_page")
    assert report.fingerprint["php"]["assessment"] == "INSUFFICIENT_EVIDENCE"
    assert report.fingerprint["wordpress"]["assessment"] == "INSUFFICIENT_EVIDENCE"
    assert "insufficient" in stage(report, "php_detection").detail.lower()
    assert verdict(report, "CVE-2026-109618") == "INCONCLUSIVE"
    assert verdict(report, "CVE-2026-64638") == "INCONCLUSIVE"


def test_empty_response_is_insufficient_evidence():
    report, _ = scan("empty_response")
    assert report.fingerprint["php"]["assessment"] == "INSUFFICIENT_EVIDENCE"
    assert verdict(report, "CVE-2026-109618") == "INCONCLUSIVE"


def test_cdn_response_is_not_treated_as_technology_evidence():
    report, _ = scan("cdn_cloudflare")
    assert report.infrastructure["cdn"]["state"] == "DETECTED"
    assert report.fingerprint["php"]["detected"] is False
    assert verdict(report, "CVE-2026-109618") == "NOT_APPLICABLE"


def test_conflicting_wordpress_indicators_are_exposed_in_report():
    report, _ = scan("conflicting_wordpress")
    assert report.fingerprint["wordpress"]["conflicts"]
    assert any("different CMS" in item for item in report.fingerprint["wordpress"]["conflicts"])


def test_force_php_runs_detector_but_stays_inconclusive_without_signal():
    report, log = scan("clean", force_php=True)
    php_stage = stage(report, "php_detection")
    assert php_stage.status == "completed"
    assert "detected=False" in php_stage.detail
    assert verdict(report, "CVE-2026-109618") == "INCONCLUSIVE"
    assert verdict(report, "CVE-2026-64638") == "NOT_APPLICABLE"
    assert log == [("GET", "/")]


def test_force_wp_runs_detector_but_stays_inconclusive_without_signal():
    report, log = scan("clean", force_wp=True)
    wp_stage = stage(report, "wordpress_detection")
    assert wp_stage.status == "completed"
    assert wp_stage.requests == 3
    assert verdict(report, "CVE-2026-64638") == "INCONCLUSIVE"
    assert [item for item in log if item[0] == "POST"] == [
        ("POST", "/wp-login.php"),
        ("POST", "/wp-login.php"),
        ("POST", "/wp-login.php"),
    ]


def test_force_php_does_not_bypass_active_probe_authorization():
    with FixtureServer("clean") as server:
        with pytest.raises(AuthorizationError):
            Orchestrator(
                options(force_php=True, active_probes=True, authorized=False)
            ).run(server.url)


def test_force_wp_does_not_bypass_private_address_policy():
    with FixtureServer("clean") as server:
        with pytest.raises(ScopeError):
            Orchestrator(
                options(force_wp=True, allow_private=False)
            ).run(server.url)


def test_detected_wordpress_uses_login_endpoint_from_redirect_target_surface():
    report, log = scan("technology_redirect")
    assert report.fingerprint["wordpress"]["detected"] is True
    assert report.fingerprint["wordpress"]["version"] == "6.9.4"
    assert stage(report, "wordpress_detection").status == "completed"
    assert ("GET", "/wordpress-home") in log
    assert ("POST", "/wordpress-home/wp-login.php") in log
    assert ("POST", "/wp-login.php") not in log
    finding = next(f for f in report.findings if f.vuln_id == "CVE-2026-64638")
    assert finding.verdict == "CONFIRMED_VULNERABLE"
    assert finding.endpoint.endswith("/wordpress-home/wp-login.php")
