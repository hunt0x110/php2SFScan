from php2sfscan.models import CDNResult, ReverseProxyResult, WAFResult
from php2sfscan.origin import OriginAttributor


def test_explicit_origin_is_high_confidence():
    attribution = OriginAttributor().assess(
        CDNResult(state="DETECTED", provider="Cloudflare"),
        origin_probe={"tested": True, "status_code": 200},
    )
    assert attribution.confidence == "HIGH"
    assert attribution.direct_origin is True
    assert attribution.method == "explicit_origin_ip"


def test_cdn_edge_response_is_low_origin_confidence():
    attribution = OriginAttributor().assess(
        CDNResult(state="DETECTED", provider="Cloudflare")
    )
    assert attribution.confidence == "LOW"
    assert attribution.direct_origin is False
    assert attribution.method == "cdn_edge"
    assert any("no origin bypass" in item for item in attribution.limitations)


def test_suspected_cdn_is_low_confidence():
    attribution = OriginAttributor().assess(
        CDNResult(state="SUSPECTED", provider="Fastly")
    )
    assert attribution.confidence == "LOW"
    assert attribution.method == "likely_edge"


def test_no_cdn_is_medium_confidence_but_not_proof():
    attribution = OriginAttributor().assess(
        CDNResult(state="NOT_DETECTED"),
        reverse_proxy=ReverseProxyResult(detected=True),
        waf=WAFResult(state="SUSPECTED"),
    )
    assert attribution.confidence == "MEDIUM"
    assert any("not proof" in item for item in attribution.limitations)
    assert any("reverse proxy" in item for item in attribution.limitations)


def test_unknown_cdn_is_unknown_attribution():
    attribution = OriginAttributor().assess(CDNResult(state="UNKNOWN"))
    assert attribution.confidence == "UNKNOWN"
    assert attribution.method == "unknown"
