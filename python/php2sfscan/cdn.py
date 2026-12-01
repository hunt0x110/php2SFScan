from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from .dns import DNSResolver
from .http import HTTPClient, HTTPResult
from .models import (
    CDNResult,
    DNSInfo,
    OriginAttribution,
    ReverseProxyResult,
    Signal,
    TLSInfo,
    WAFResult,
    utc_now,
)

PROVIDERS: Dict[str, Dict[str, Any]] = {
    "Cloudflare": {
        "cname_suffixes": ["cloudflare.net", "cloudflare.com", "cdn.cloudflare.net"],
        "header_rules": [
            ("cf-ray", None, 0.65, "Cloudflare ray identifier"),
            ("cf-cache-status", None, 0.40, "Cloudflare cache status"),
            ("cf-request-id", None, 0.45, "Cloudflare request identifier"),
            ("server", ["cloudflare"], 0.55, "Cloudflare edge server"),
            ("cf-mitigated", None, 0.35, "Cloudflare mitigation header"),
        ],
        "tls_issuer_markers": ["cloudflare"],
    },
    "Akamai": {
        "cname_suffixes": ["akamai.net", "akamaiedge.net", "edgesuite.net", "edgekey.net", "akamaihd.net"],
        "header_rules": [
            ("server", ["akamaighost"], 0.60, "AkamaiGHost edge server"),
            ("x-akamai-transformed", None, 0.55, "Akamai transformation header"),
            ("x-akamai-request-id", None, 0.55, "Akamai request identifier"),
            ("x-akamai-session-info", None, 0.45, "Akamai session header"),
            ("akamai-grn", None, 0.45, "Akamai global request number"),
        ],
        "tls_issuer_markers": ["akamai"],
    },
    "Fastly": {
        "cname_suffixes": ["fastly.net", "fastlylb.net", "fastly-edge.com"],
        "header_rules": [
            ("x-fastly-request-id", None, 0.65, "Fastly request identifier"),
            ("x-served-by", ["cache-", "fastly"], 0.50, "Fastly cache node"),
            ("x-timer", ["S", "VS"], 0.30, "Fastly timing header"),
            ("fastly-io-info", None, 0.45, "Fastly edge info"),
            ("x-cache", ["fastly"], 0.40, "Fastly cache status"),
            ("server", ["fastly"], 0.55, "Fastly edge server"),
        ],
        "tls_issuer_markers": ["fastly"],
    },
    "Amazon CloudFront": {
        "cname_suffixes": ["cloudfront.net"],
        "header_rules": [
            ("x-amz-cf-id", None, 0.65, "CloudFront request identifier"),
            ("x-amz-cf-pop", None, 0.55, "CloudFront point of presence"),
            ("via", ["cloudfront"], 0.45, "CloudFront Via header"),
            ("server", ["cloudfront"], 0.55, "CloudFront edge server"),
            ("x-cache", ["cloudfront"], 0.35, "CloudFront cache status"),
        ],
        "tls_issuer_markers": ["amazon"],
    },
    "Azure Front Door": {
        "cname_suffixes": ["azurefd.net", "azureedge.net", "msecnd.net"],
        "header_rules": [
            ("x-azure-ref", None, 0.65, "Azure Front Door reference"),
            ("x-fd-int-roxy-purgeid", None, 0.45, "Azure Front Door purge id"),
            ("server", ["azurefd", "windows-azure"], 0.45, "Azure edge server"),
        ],
        "tls_issuer_markers": ["microsoft"],
    },
    "Sucuri": {
        "cname_suffixes": ["sucuri.net", "cloudproxy.sucuri.net"],
        "header_rules": [
            ("x-sucuri-id", None, 0.65, "Sucuri site identifier"),
            ("x-sucuri-cache", None, 0.40, "Sucuri cache status"),
            ("server", ["sucuri"], 0.50, "Sucuri edge server"),
        ],
        "tls_issuer_markers": ["sucuri"],
    },
    "Imperva": {
        "cname_suffixes": ["incapdns.net", "impervadns.net"],
        "header_rules": [
            ("x-iinfo", None, 0.65, "Imperva incident info"),
            ("x-cdn", ["incapsula", "imperva"], 0.55, "Imperva CDN identifier"),
        ],
        "tls_issuer_markers": ["imperva", "incapsula"],
    },
    "Bunny CDN": {
        "cname_suffixes": ["b-cdn.net", "bunnycdn.com"],
        "header_rules": [
            ("server", ["bunnycdn"], 0.60, "Bunny CDN edge server"),
            ("cdn-pullzone", None, 0.55, "Bunny pull zone"),
            ("cdn-requestid", None, 0.50, "Bunny request identifier"),
        ],
        "tls_issuer_markers": ["bunny"],
    },
}


def _matches_suffix(value: str, suffixes: Iterable[str]) -> Optional[str]:
    value = (value or "").lower().rstrip(".")
    for suffix in suffixes:
        suffix = suffix.lower()
        if value == suffix or value.endswith("." + suffix):
            return suffix
    return None


class CDNDetector:
    def __init__(
        self,
        client: Optional[HTTPClient] = None,
        resolver: Optional[DNSResolver] = None,
        timeout: float = 10,
        verify_ssl: bool = True,
    ):
        self.client = client
        self.resolver = resolver or DNSResolver(timeout=min(2.0, timeout))
        self.timeout = timeout
        self.verify_ssl = verify_ssl

    def detect(
        self,
        target_url: str,
        dns_info: Optional[DNSInfo] = None,
        http_result: Optional[HTTPResult] = None,
        tls_info: Optional[TLSInfo] = None,
    ) -> CDNResult:
        parsed = urlsplit(target_url)
        host = parsed.hostname
        result = CDNResult()
        if not host:
            result.limitations.append("target URL has no hostname")
            return result

        dns_info = dns_info or self.resolver.resolve(host)
        collection: Dict[str, Any] = {
            "dns_checked": True,
            "dns_error": dns_info.error,
            "http_checked": False,
            "http_error": None,
            "tls_checked": tls_info is not None and tls_info.error is None,
            "tls_error": tls_info.error if tls_info else None,
        }

        if http_result is None:
            if self.client is not None:
                http_result = self.client.request(target_url, method="GET")
            else:
                from .http import http_request
                http_result = http_request(target_url, timeout=self.timeout, verify_ssl=self.verify_ssl)
        collection["http_checked"] = http_result is not None and http_result.error is None
        if http_result is not None and http_result.error:
            collection["http_error"] = http_result.error

        signals: List[Signal] = []
        chain = list(dns_info.cname_chain or [])
        for provider, info in PROVIDERS.items():
            matched = None
            for cname in chain:
                matched = _matches_suffix(cname, info["cname_suffixes"])
                if matched:
                    signals.append(
                        Signal(
                            source="dns",
                            indicator="cname",
                            value=cname,
                            weight=0.55,
                            provider=provider,
                            correlated_group=f"dns:{provider}",
                            detail=f"CNAME chain contains provider suffix {matched}",
                        )
                    )
                    break

            if http_result is not None and not http_result.error:
                for header_name, contains, weight, label in info["header_rules"]:
                    value = http_result.header(header_name)
                    if not value:
                        continue
                    if contains is None or any(token.lower() in value.lower() for token in contains):
                        signals.append(
                            Signal(
                                source="http_header",
                                indicator=header_name,
                                value=value[:200],
                                weight=weight,
                                provider=provider,
                                correlated_group=f"http:{provider}",
                                detail=label,
                            )
                        )

            if tls_info is not None and not tls_info.error:
                issuer_blob = " ".join(str(v) for v in (list(tls_info.issuer.values()) + list(tls_info.subject.values()))).lower()
                if any(marker in issuer_blob for marker in info["tls_issuer_markers"]):
                    signals.append(
                        Signal(
                            source="tls",
                            indicator="certificate_issuer",
                            value=issuer_blob[:200],
                            weight=0.30,
                            provider=provider,
                            correlated_group=f"tls:{provider}",
                            detail="certificate issuer/subject matches provider marker",
                        )
                    )

        result.signals = signals
        result.collection = collection
        result.limitations.append("IP/ASN ownership was not verified; DNS, HTTP and TLS metadata are the only sources")
        result.limitations.append("correlated signals from one source type are counted once")
        result.limitations.append("absence of CDN indicators does not prove direct origin access")

        if not signals:
            result.detected_at = dns_info.checked_at
            if not collection["http_checked"]:
                result.state = "UNKNOWN"
                result.confidence = "UNKNOWN"
                result.limitations.append("HTTP collection failed, so header/TLS indicators are unavailable")
            else:
                result.state = "NOT_DETECTED"
                result.confidence = "LOW"
                result.confidence_score = 0.1
            return result

        per_provider: Dict[str, Dict[str, List[Signal]]] = {}
        for signal in signals:
            if signal.provider:
                per_provider.setdefault(signal.provider, {}).setdefault(signal.source, []).append(signal)

        scores: Dict[str, float] = {}
        for provider, by_source in per_provider.items():
            score = sum(max(s.weight for s in group) for group in by_source.values())
            scores[provider] = round(min(1.0, score), 3)
        result.provider_scores = dict(sorted(scores.items(), key=lambda kv: kv[1], reverse=True))
        result.sources = sorted({s.source for s in signals})
        result.detected_at = dns_info.checked_at

        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
        if not ranked:
            result.state = "SUSPECTED"
            result.confidence = "LOW"
            return result

        top_provider, top_score = ranked[0]
        top_http = per_provider.get(top_provider, {}).get("http_header", [])
        strong_http_count = len([s for s in top_http if s.weight >= 0.5])
        strong_signal = strong_http_count >= 1
        independent = len(per_provider.get(top_provider, {}))
        weak = independent == 1

        if len(ranked) > 1 and (top_score - ranked[1][1]) < 0.20 and ranked[1][1] >= 0.30:
            result.state = "SUSPECTED"
            result.provider = top_provider
            result.confidence = "LOW"
            result.confidence_score = round(top_score, 3)
            result.ambiguous_providers = [ranked[0][0], ranked[1][0]]
            result.limitations.append(
                "provider attribution is ambiguous: multiple providers have similar independent evidence"
            )
        elif independent >= 2 and top_score >= 0.70 and strong_signal:
            result.state = "DETECTED"
            result.provider = top_provider
            result.confidence = "HIGH" if top_score >= 0.85 else "MEDIUM"
            result.confidence_score = round(top_score, 3)
        elif independent == 1 and len(per_provider[top_provider].get("http_header", [])) >= 1 and strong_http_count >= 2 and top_score >= 0.55:

            result.state = "DETECTED"
            result.provider = top_provider
            result.confidence = "MEDIUM"
            result.confidence_score = round(top_score, 3)
            result.limitations.append(
                "provider identification relies on correlated HTTP headers; no independent DNS/TLS confirmation was available"
            )
        elif independent >= 3 and top_score >= 0.60:
            result.state = "DETECTED"
            result.provider = top_provider
            result.confidence = "MEDIUM"
            result.confidence_score = round(top_score, 3)
        else:
            result.state = "SUSPECTED"
            result.provider = top_provider
            result.confidence = "LOW"
            result.confidence_score = round(top_score, 3)
            if weak:
                result.limitations.append(
                    "only one independent evidence source is available; provider identification is not conclusive"
                )
            elif not strong_signal:
                result.limitations.append(
                    "no strong provider-specific header was observed; identification is not conclusive"
                )

        return result

    def enrich(
        self,
        result: CDNResult,
        dns_info: DNSInfo,
        http_result: Optional[HTTPResult] = None,
        tls_info: Optional[TLSInfo] = None,
        waf: Optional[WAFResult] = None,
        origin: Optional[OriginAttribution] = None,
        reverse_proxy: Optional[ReverseProxyResult] = None,
        cdn_aware: bool = True,
    ) -> CDNResult:
        result.cdn_aware = cdn_aware
        result.assessed_at = utc_now()
        result.dns_observations = {
            "host": dns_info.host,
            "addresses": list(dns_info.addresses),
            "cname_chain": list(dns_info.cname_chain),
            "nameservers": list(dns_info.nameservers),
            "error": dns_info.error,
            "checked_at": dns_info.checked_at,
        }
        if http_result is not None:
            result.http_observations = {
                "url": http_result.url,
                "status_code": http_result.status_code,
                "headers": dict(http_result.headers),
                "error": http_result.error,
                "elapsed": round(http_result.elapsed, 3),
                "redirects": list(http_result.redirects),
                "final_url": http_result.url,
                "checked_at": utc_now(),
            }
        if tls_info is not None:
            result.tls_observations = {
                "subject": dict(tls_info.subject),
                "issuer": dict(tls_info.issuer),
                "san": list(tls_info.san),
                "version": tls_info.version,
                "cipher": tls_info.cipher,
                "not_after": tls_info.not_after,
                "metadata_complete": tls_info.metadata_complete,
                "error": tls_info.error,
                "checked_at": tls_info.checked_at,
            }
        if reverse_proxy is not None:
            existing = result.collection.get("reverse_proxy")
            if existing is None:
                result.collection["reverse_proxy"] = reverse_proxy.to_dict()
        if waf is not None:
            result.waf_interference = waf.to_dict()
        if origin is not None:
            result.origin_attribution = origin.to_dict()
        errors: List[str] = []
        for label, value in (
            ("dns", dns_info.error),
            ("http", http_result.error if http_result is not None else None),
            ("tls", tls_info.error if tls_info is not None else None),
        ):
            if value:
                errors.append(f"{label}: {value}")
        result.errors = errors
        if result.state != "UNKNOWN":
            result.detected_at = result.assessed_at
        return result

    def _cname_chain(self, host: str) -> List[str]:
        return list(self.resolver.resolve(host).cname_chain)


def reverse_proxy_detect(headers: Dict[str, str]) -> bool:
    return ReverseProxyDetector().detect(headers).detected


class ReverseProxyDetector:
    MARKERS: Tuple[Tuple[str, Optional[List[str]], float, str], ...] = (
        ("via", None, 0.50, "Via header indicates an intermediary"),
        ("x-forwarded-for", None, 0.45, "X-Forwarded-For indicates proxying"),
        ("x-real-ip", None, 0.40, "X-Real-IP indicates proxying"),
        ("forwarded", None, 0.45, "Forwarded header indicates proxying"),
        ("x-varnish", None, 0.50, "Varnish cache/proxy header"),
        ("x-cache", None, 0.25, "cache header indicates an intermediary"),
        ("age", None, 0.15, "Age header suggests a cache"),
        ("server", ["nginx", "varnish", "haproxy", "traefik", "envoy"], 0.30, "reverse-proxy server banner"),
    )

    def detect(self, headers: Dict[str, str]) -> ReverseProxyResult:
        lower = {k.lower(): v for k, v in (headers or {}).items()}
        result = ReverseProxyResult()
        for header, contains, weight, detail in self.MARKERS:
            value = lower.get(header, "")
            if not value:
                continue
            if contains is not None and not any(token in value.lower() for token in contains):
                continue
            result.signals.append(
                Signal(
                    source="http_header",
                    indicator=header,
                    value=value[:200],
                    weight=weight,
                    correlated_group="reverse_proxy",
                    detail=detail,
                )
            )
        score = sum(max(s.weight for s in result.signals if s.indicator == name) for name in {s.indicator for s in result.signals}) if result.signals else 0.0
        result.detected = score >= 0.45
        result.confidence = "MEDIUM" if score >= 0.70 else "LOW" if result.detected else "UNKNOWN"
        if not result.detected:
            result.limitations.append("no reverse-proxy indicators observed; this does not prove a direct connection")
        else:
            result.limitations.append("reverse-proxy detection is heuristic; the immediate origin is not identified")
        return result
