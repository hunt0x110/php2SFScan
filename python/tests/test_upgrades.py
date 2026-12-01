from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from php2sfscan.evidence import EvidenceValidationEngine
from php2sfscan.findings import build_finding
from php2sfscan.fingerprint import fingerprint_php, merge_fingerprints
from php2sfscan.http import HTTPClient
from php2sfscan.models import Evidence
from php2sfscan.scope import RateLimiter


def test_rate_limiter_allows_a_bounded_burst():
    limiter = RateLimiter(2.0)
    assert limiter.burst == 2.0
    started = time.monotonic()
    limiter.acquire()
    limiter.acquire()
    assert time.monotonic() - started < 0.25


def test_rate_limiter_holds_the_long_run_average_after_the_burst():
    limiter = RateLimiter(2.0)
    limiter.acquire()
    limiter.acquire()
    started = time.monotonic()
    limiter.acquire()
    elapsed = time.monotonic() - started
    assert elapsed >= 0.25
    assert elapsed < 2.0


def test_rate_limiter_still_honours_cancellation():
    from php2sfscan.errors import ScanCancelled
    from php2sfscan.scope import CancellationToken

    token = CancellationToken()
    token.cancel()
    with pytest.raises(ScanCancelled):
        RateLimiter(50, cancellation=token).acquire()


class _KeepAliveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: D102 - silence test server
        pass

    def do_GET(self):
        body = b"<html>ok PHP/8.3.14</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/8.3.14")
        self.end_headers()
        self.wfile.write(body)


def test_keepalive_reuses_a_connection():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _KeepAliveHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        client = HTTPClient(
            timeout=5,
            connect_timeout=5,
            rate=50,
            max_requests=10,
            keepalive=True,
        )
        try:
            first = client.request(f"http://127.0.0.1:{port}/", method="GET")
            second = client.request(f"http://127.0.0.1:{port}/", method="GET")
        finally:
            client.close()
        assert first.error is None and first.status_code == 200
        assert second.error is None and second.status_code == 200
        assert client.pool.reused >= 1
    finally:
        server.shutdown()
        server.server_close()


def test_keepalive_off_keeps_the_previous_behaviour():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _KeepAliveHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        client = HTTPClient(timeout=5, connect_timeout=5, rate=50, max_requests=10)
        try:
            client.request(f"http://127.0.0.1:{port}/", method="GET")
            client.request(f"http://127.0.0.1:{port}/", method="GET")
        finally:
            client.close()
        assert client.pool.reused == 0
    finally:
        server.shutdown()
        server.server_close()


def test_php_version_consensus_marks_agreement_high():
    fp = fingerprint_php(
        {"X-Powered-By": "PHP/8.3.14", "Server": "Apache/2.4.58 PHP/8.3.14"},
        "",
    )
    assert fp["version"] == "8.3.14"
    assert fp["source"] == "header:x-powered-by"
    assert fp["version_confidence"] == "HIGH"
    assert fp["conflicts"] == []


def test_php_version_conflict_is_surfaced_and_ranked():
    fp = fingerprint_php(
        {"X-Powered-By": "PHP/8.3.14", "X-PHP-Version": "8.4.27"},
        "",
    )
    assert fp["version"] == "8.3.14"
    assert any("Conflicting PHP version" in item for item in fp["conflicts"])


def test_bare_x_php_version_header_is_used():
    fp = fingerprint_php({"X-PHP-Version": "8.4.26"}, "<html>ok</html>")
    assert fp["detected"] is True
    assert fp["version"] == "8.4.26"
    assert fp["source"] == "header:x-php-version"


def test_merge_fingerprints_adopts_a_deep_version():
    primary = fingerprint_php({"Server": "nginx/1.24.0"}, "")
    deep = fingerprint_php({"X-Powered-By": "PHP/8.3.14"}, "<html>ok</html>")
    merged = merge_fingerprints(primary, [deep])
    assert merged["detected"] is True
    assert merged["version"] == "8.3.14"
    assert "header:x-powered-by" in merged["deep_sources"]
    assert merged["assessment"] == "DETECTED"


def test_merge_fingerprints_flags_disagreeing_versions():
    primary = fingerprint_php({"X-Powered-By": "PHP/8.3.14"}, "<html>ok</html>")
    deep = fingerprint_php({"X-Powered-By": "PHP/8.4.27"}, "<html>ok</html>")
    merged = merge_fingerprints(primary, [deep], kind="php")
    assert any("different versions" in item for item in merged["conflicts"])


def test_finding_carries_an_exploitability_assessment():
    evidence = Evidence(
        vuln_id="CVE-2026-64638",
        target="https://example.com/",
        endpoint="https://example.com/wp-login.php",
        version_state="VULNERABLE",
        version_based=True,
        behavioral=True,
        control_ok=True,
        extra={
            "wordpress_detected": True,
            "reflection": {
                "live_element_marker": True,
                "successes": 2,
                "attempts": 2,
                "content_type_html": True,
            },
        },
    )
    decision = EvidenceValidationEngine().validate(evidence)
    assert decision.verdict == "CONFIRMED_VULNERABLE"
    finding = build_finding(evidence, decision)
    exploitability = finding.exploitability
    assert exploitability["stage_reached"] == "reflected_xss"
    assert exploitability["requirements_met"] >= 2
    states = {item["key"]: item["state"] for item in exploitability["requirements"]}
    assert states["wordpress_affected_version"] == "MET"
    assert states["wp_login_reachable"] == "MET"
    assert states["browser_execution"] == "PARTIAL"
    assert states["admin_interaction"] == "NOT_VERIFIED"
    assert exploitability["next_steps"]
    assert finding.exploit_chain_verified is False


def test_exploitability_marks_missing_persistent_worker():
    evidence = Evidence(
        vuln_id="CVE-2026-109619",
        target="https://example.com/",
        version_state="VULNERABLE",
        version_based=True,
        extra={"php_detected": True, "persistent_worker": None},
    )
    decision = EvidenceValidationEngine().validate(evidence)
    finding = build_finding(evidence, decision)
    states = {item["key"]: item["state"] for item in finding.exploitability["requirements"]}
    assert states["php_affected_version"] == "MET"
    assert states["persistent_worker"] == "NOT_VERIFIED"
    assert finding.exploitability["stage_reached"] == "version_only"
