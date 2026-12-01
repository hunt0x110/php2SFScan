from php2sfscan.http import HTTPResult
from php2sfscan.waf import WAFDetector


def response(status=200, headers=None, body=b"") -> HTTPResult:
    return HTTPResult(
        status_code=status,
        headers=headers or {},
        body=body,
        url="https://example.com/wp-login.php",
    )


def test_waf_block_detected_with_control_differential():
    result = WAFDetector().assess(
        status_code=406,
        headers={"X-Sucuri-ID": "abc"},
        body="Access Denied - Sucuri Website Firewall",
        control_ok=True,
    )
    assert result.state == "DETECTED"
    assert result.provider == "Sucuri"
    assert result.blocked is True
    assert "control request succeeded" in result.blocked_reason


def test_bare_403_without_control_is_not_interference():
    result = WAFDetector().assess(status_code=403)
    assert result.blocked is False
    assert result.state == "SUSPECTED"


def test_clean_response_is_not_detected():
    result = WAFDetector().assess(status_code=200, headers={"Server": "nginx"}, body="ok")
    assert result.state == "NOT_DETECTED"
    assert result.blocked is False


def test_cdn_header_alone_is_not_a_waf_block():
    result = WAFDetector().assess(
        status_code=200,
        headers={"CF-Ray": "abc", "X-Iinfo": "1-2-3"},
        body="normal page",
    )
    assert result.blocked is False


def test_assess_interference_requires_successful_control():
    detector = WAFDetector()
    control = response(200, {"Server": "nginx"}, b"login form")
    blocked = response(429, {"X-Sucuri-ID": "abc"}, b"Access Denied - Sucuri Website Firewall")

    result = detector.assess_interference(control, blocked)
    assert result.blocked is True

    failed_control = HTTPResult(error="connection refused", error_kind="connection")
    result = detector.assess_interference(failed_control, blocked)
    assert result.blocked is False


def test_cloudflare_challenge_is_suspected():
    result = WAFDetector().assess(
        status_code=403,
        headers={"CF-Mitigated": "challenge"},
        body="Attention Required! | Cloudflare",
        control_ok=True,
    )
    assert result.state == "DETECTED"
    assert result.provider == "Cloudflare WAF"
    assert result.blocked is True
