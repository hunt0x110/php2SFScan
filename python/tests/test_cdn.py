import pytest

from php2sfscan.cdn import CDNDetector, ReverseProxyDetector
from php2sfscan.http import HTTPResult
from php2sfscan.models import DNSInfo, TLSInfo


def http(headers=None, error=None, status=200) -> HTTPResult:
    return HTTPResult(
        status_code=status,
        headers=headers or {},
        body=b"<html>ok</html>",
        error=error,
        error_kind="connection" if error else None,
        url="https://example.com/",
    )


def dns(chain=None, error=None) -> DNSInfo:
    return DNSInfo(
        host="example.com",
        addresses=["93.184.216.34"],
        cname_chain=chain or ["example.com"],
        error=error,
    )


def detect(headers=None, chain=None, http_error=None, tls=None):
    return CDNDetector(timeout=1).detect(
        "https://example.com/",
        dns_info=dns(chain, error="resolver failed" if http_error == "dns" else None),
        http_result=http(headers, error=http_error),
        tls_info=tls,
    )


@pytest.mark.parametrize(
    "provider,headers,chain",
    [
        (
            "Cloudflare",
            {"CF-Ray": "abc-LHR", "CF-Cache-Status": "HIT", "Server": "cloudflare"},
            ["example.com", "cdn.cloudflare.net"],
        ),
        (
            "Akamai",
            {
                "Server": "AkamaiGHost",
                "X-Akamai-Transformed": "9 - 0",
                "X-Akamai-Request-ID": "abc",
            },
            ["example.com", "example.com.edgesuite.net"],
        ),
        (
            "Fastly",
            {
                "X-Fastly-Request-ID": "abc",
                "X-Served-By": "cache-lhr1234",
                "Server": "fastly",
            },
            ["example.com", "example.com.fastly.net"],
        ),
        (
            "Amazon CloudFront",
            {
                "X-Amz-Cf-Id": "abc",
                "X-Amz-Cf-Pop": "LHR50",
                "Via": "1.1 abc.cloudfront.net (CloudFront)",
            },
            ["example.com", "d111.cloudfront.net"],
        ),
    ],
)


def test_required_cdn_providers_are_detected(provider, headers, chain):
    result = detect(headers=headers, chain=chain)
    assert result.state == "DETECTED"
    assert result.provider == provider
    assert result.confidence in ("MEDIUM", "HIGH")
    assert result.confidence_score >= 0.7


def test_single_header_is_only_suspected():
    result = detect(headers={"CF-Ray": "abc-LHR"})
    assert result.state == "SUSPECTED"
    assert result.provider == "Cloudflare"
    assert result.confidence == "LOW"
    assert any("one independent" in item for item in result.limitations)


def test_multiple_correlated_headers_can_be_detected_medium():
    result = detect(
        headers={
            "CF-Ray": "abc-LHR",
            "CF-Cache-Status": "HIT",
            "CF-Request-ID": "abc",
            "Server": "cloudflare",
        }
    )
    assert result.state == "DETECTED"
    assert result.confidence == "MEDIUM"
    assert any("correlated HTTP headers" in item for item in result.limitations)


def test_ambiguous_providers_are_suspected():
    result = detect(
        headers={
            "CF-Ray": "abc-LHR",
            "X-Fastly-Request-ID": "abc",
            "X-Served-By": "cache-lhr1234",
        }
    )
    assert result.state == "SUSPECTED"
    assert set(result.ambiguous_providers) == {"Cloudflare", "Fastly"}
    assert result.confidence == "LOW"


def test_no_cdn_signals_not_detected():
    result = detect(headers={"Server": "Apache/2.4"})
    assert result.state == "NOT_DETECTED"
    assert result.confidence == "LOW"
    assert any("absence of CDN" in item for item in result.limitations)


def test_http_failure_yields_unknown():
    result = detect(headers=None, http_error="connection refused")
    assert result.state == "UNKNOWN"
    assert result.confidence == "UNKNOWN"


def test_tls_issuer_signal_contributes():
    tls = TLSInfo(
        host="example.com",
        issuer={"organizationName": "Cloudflare, Inc."},
        subject={"commonName": "example.com"},
    )
    result = detect(headers={"CF-Ray": "abc-LHR"}, tls=tls)
    assert result.state == "DETECTED"
    assert "tls" in result.sources
    assert result.provider == "Cloudflare"


def test_reverse_proxy_detection():
    detector = ReverseProxyDetector()
    result = detector.detect(
        {
            "Via": "1.1 varnish",
            "X-Forwarded-For": "203.0.113.4",
            "X-Varnish": "123456",
        }
    )
    assert result.detected is True
    assert result.confidence in ("LOW", "MEDIUM")


def test_reverse_proxy_absent():
    result = ReverseProxyDetector().detect({"Server": "Apache/2.4"})
    assert result.detected is False
    assert result.limitations
