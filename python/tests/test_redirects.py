import json

from php2sfscan.errors import ScopeError
from php2sfscan.http import HTTPClient
from php2sfscan.orchestrator import Orchestrator
from tests.fixture_server import FixtureServer


def options(**overrides):
    base = {
        "timeout": 2,
        "connect_timeout": 1,
        "rate": 100,
        "max_requests": 30,
        "retries": 0,
        "allow_private": True,
        "authorized": True,
    }
    base.update(overrides)
    return base


def scan(scenario, **overrides):
    with FixtureServer(scenario) as server:
        report = Orchestrator(options(**overrides)).run(server.url)
        return report, list(server.httpd.request_log), server.url


def http_stage(report):
    return next(item for item in report.tests if item.name == "http_discovery")


def test_normal_200_response_is_not_a_redirect():
    report, log, _ = scan("clean")
    stage = http_stage(report)
    assert stage.status == "completed"
    assert stage.requests == 1
    assert log == [("GET", "/")]
    assert report.infrastructure["http"]["redirects"] == []
    assert report.request_stats["redirects_refused"] == 0


def test_permitted_relative_redirect_is_followed():
    report, log, url = scan("redirect_same_host")
    stage = http_stage(report)
    assert stage.status == "completed"
    assert stage.requests == 2
    assert log[:2] == [("GET", "/"), ("GET", "/wordpress-home")]
    http_data = report.infrastructure["http"]
    assert http_data["status_code"] == 200
    assert http_data["redirects"] == [url + "wordpress-home"]
    assert http_data["final_url"] == url + "wordpress-home"
    assert report.request_stats["redirects_refused"] == 0


def test_permitted_redirect_chain_is_followed_and_bounded():
    report, log, url = scan("redirect_chain")
    stage = http_stage(report)
    assert stage.status == "completed"
    assert stage.requests == 3
    assert log[:3] == [
        ("GET", "/"),
        ("GET", "/redirect-step"),
        ("GET", "/wordpress-home"),
    ]
    assert len(report.infrastructure["http"]["redirects"]) == 2
    assert report.infrastructure["http"]["final_url"] == url + "wordpress-home"


def test_absolute_same_origin_redirect_is_followed():
    report, log, url = scan("redirect_absolute")
    stage = http_stage(report)
    assert stage.status == "completed"
    assert stage.requests == 2
    assert log[:2] == [("GET", "/"), ("GET", "/wordpress-home")]
    assert report.infrastructure["http"]["final_url"] == url + "wordpress-home"


def test_redirect_loop_is_detected_and_not_retried_forever():
    report, log, _ = scan("redirect_loop")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "loop" in stage.detail.lower()
    assert stage.requests == 2
    assert log == [("GET", "/"), ("GET", "/loop")]
    assert report.request_stats["redirects_refused"] == 1
    assert all(finding.verdict == "INCONCLUSIVE" for finding in report.findings)


def test_malformed_location_is_rejected_without_network_access():
    report, log, _ = scan("redirect_malformed")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "malformed" in stage.detail.lower()
    assert stage.requests == 1
    assert log == [("GET", "/")]
    assert report.request_stats["redirects_refused"] == 1


def test_missing_location_is_rejected():
    report, log, _ = scan("redirect_no_location")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "location" in stage.detail.lower()
    assert log == [("GET", "/")]
    assert report.request_stats["redirects_refused"] == 1


def test_credentials_in_redirect_location_are_rejected():
    report, log, _ = scan("redirect_credentials")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "credentials" in stage.detail.lower()
    assert "secret" not in json.dumps(report.to_dict())
    assert log == [("GET", "/")]


def test_cross_host_redirect_is_rejected_before_contacting_destination():
    report, log, url = scan("redirect_cross_host")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "cross-host" in stage.detail.lower()
    assert log == [("GET", "/")]
    assert report.request_stats["attempts"] == 1
    assert report.request_stats["redirects_refused"] == 1
    http_data = report.infrastructure["http"]
    assert http_data["error"] == "cross-host redirect refused"
    assert http_data["final_url"] == url
    assert http_data["redirects"] == []


def test_redirect_to_restricted_ip_is_rejected_before_contacting_it():
    report, log, _ = scan("redirect_disallowed_ip")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "cross-host" in stage.detail.lower()
    assert log == [("GET", "/")]
    assert report.request_stats["attempts"] == 1
    assert not any("169.254.169.254" in item[1] for item in log)


def test_protocol_changing_redirect_is_rejected():
    report, log, _ = scan("redirect_protocol")
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "scheme change" in stage.detail.lower()
    assert log == [("GET", "/")]
    assert report.request_stats["redirects_refused"] == 1


def test_redirect_timeout_is_reported_truthfully():
    report, log, _ = scan("redirect_timeout", timeout=0.4, connect_timeout=0.4)
    stage = http_stage(report)
    assert stage.status == "failed"
    assert "timed out" in stage.detail.lower()
    assert stage.requests == 2
    assert log == [("GET", "/"), ("GET", "/slow")]
    assert report.request_stats["failures"] == 1
    assert report.request_stats["responses"] == 1


def test_final_redirect_response_drives_technology_detection():
    report, log, _ = scan("technology_redirect")
    assert report.fingerprint["wordpress"]["detected"] is True
    assert report.fingerprint["wordpress"]["version"] == "6.9.4"
    assert report.fingerprint["php"]["detected"] is True
    wp_stage = next(item for item in report.tests if item.name == "wordpress_detection")
    assert wp_stage.status == "completed"
    assert wp_stage.requests == 3
    assert any(
        finding.vuln_id == "CVE-2026-64638"
        and finding.verdict == "CONFIRMED_VULNERABLE"
        for finding in report.findings
    )
    assert ("GET", "/wordpress-home") in log


def test_redirect_chain_above_limit_is_refused():
    with FixtureServer("redirect_chain") as server:
        client = HTTPClient(timeout=2, rate=100, max_requests=10, max_retries=0)
        result = client.request(server.url, follow_redirects=True, max_redirects=1)
        log = list(server.httpd.request_log)
    assert result.error is not None
    assert "too many redirects" in result.error.lower()
    assert result.error_kind == "redirect"
    assert log == [("GET", "/"), ("GET", "/redirect-step")]


def test_every_redirect_hop_is_revalidated_against_scope():
    with FixtureServer("redirect_chain") as server:
        seen = []

        def validate(url):
            seen.append(url)
            if url.endswith("/redirect-step"):
                raise ScopeError("second hop is outside the configured scope")

        client = HTTPClient(
            timeout=2,
            rate=100,
            max_requests=10,
            max_retries=0,
            url_validator=validate,
        )
        result = client.request(server.url, follow_redirects=True, max_redirects=5)
    assert result.error is not None
    assert "scope validation failed" in result.error.lower()
    assert result.error_kind == "scope"
    assert len(seen) == 2
    assert seen[0] == server.url
    assert seen[1] == server.url + "redirect-step"
