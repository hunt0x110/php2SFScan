from __future__ import annotations

from typing import Dict, Optional

from .models import Signal, WAFResult

BLOCKING_STATUSES = {403, 406, 409, 418, 429, 503}

WAF_MARKERS = {
    "Cloudflare WAF": {
        "headers": [("cf-mitigated", ["challenge", "block"], 0.7, "Cloudflare mitigation header")],
        "body": [
            ("attention required! | cloudflare", 0.6, "Cloudflare block page"),
            ("cf-error-details", 0.5, "Cloudflare error details"),
            ("error 1020", 0.6, "Cloudflare access denied"),
        ],
    },
    "Akamai WAF": {
        "headers": [],
        "body": [
            ("reference #", 0.6, "Akamai reference number"),
            ("you don't have permission to access", 0.35, "Akamai-style access denial"),
        ],
    },
    "AWS WAF": {
        "headers": [("x-amzn-waf-action", None, 0.7, "AWS WAF action header")],
        "body": [("request blocked", 0.4, "AWS WAF block text")],
    },
    "Imperva": {
        "headers": [
            ("x-iinfo", None, 0.45, "Imperva incident info"),
            ("x-cdn", ["incapsula", "imperva"], 0.4, "Imperva CDN"),
        ],
        "body": [
            ("incapsula incident id", 0.65, "Imperva incident identifier"),
            ("_incapsula_resource", 0.55, "Imperva challenge resource"),
        ],
    },
    "Sucuri": {
        "headers": [("x-sucuri-id", None, 0.4, "Sucuri site id")],
        "body": [
            ("access denied - sucuri website firewall", 0.7, "Sucuri block page"),
            ("sucuri website firewall", 0.5, "Sucuri firewall text"),
        ],
    },
    "ModSecurity": {
        "headers": [("server", ["mod_security", "modsecurity"], 0.5, "ModSecurity server marker")],
        "body": [
            ("modsecurity", 0.6, "ModSecurity signature"),
            ("not acceptable", 0.2, "generic 406 text"),
        ],
    },
    "F5 BIG-IP ASM": {
        "headers": [],
        "body": [
            ("the requested url was rejected", 0.55, "F5 rejection page"),
            ("support id", 0.3, "F5 support identifier"),
        ],
    },
}


class WAFDetector:
    def assess(
        self,
        status_code: Optional[int] = None,
        headers: Optional[Dict[str, str]] = None,
        body: str = "",
        control_ok: Optional[bool] = None,
        test_was_sent: bool = True,
    ) -> WAFResult:
        headers = headers or {}
        lower = {k.lower(): v for k, v in headers.items()}
        body_lower = (body or "")[:20_000].lower()
        result = WAFResult(status_code=status_code)

        for provider, rules in WAF_MARKERS.items():
            for header, tokens, weight, detail in rules.get("headers", []):
                value = lower.get(header, "")
                if not value:
                    continue
                if tokens is not None and not any(token in value.lower() for token in tokens):
                    continue
                result.signals.append(
                    Signal(
                        source="http_header",
                        indicator=header,
                        value=value[:200],
                        weight=weight,
                        provider=provider,
                        correlated_group=f"waf_header:{provider}",
                        detail=detail,
                    )
                )
            for token, weight, detail in rules.get("body", []):
                if token in body_lower:
                    result.signals.append(
                        Signal(
                            source="http_body",
                            indicator="block_page",
                            value=token,
                            weight=weight,
                            provider=provider,
                            correlated_group=f"waf_body:{provider}",
                            detail=detail,
                        )
                    )

        provider_scores: Dict[str, float] = {}
        for signal in result.signals:
            if signal.provider:
                provider_scores[signal.provider] = max(provider_scores.get(signal.provider, 0.0), signal.weight)
        if provider_scores:
            top = max(provider_scores, key=lambda p: provider_scores[p])
            result.provider = top
            threshold_met = provider_scores[top] >= 0.5
            blocking = status_code in BLOCKING_STATUSES
            if blocking and threshold_met:
                result.state = "DETECTED"
                result.confidence = "MEDIUM"
            elif threshold_met:
                result.state = "SUSPECTED"
                result.confidence = "LOW"
            else:
                result.state = "SUSPECTED"
                result.confidence = "LOW"
        elif status_code in BLOCKING_STATUSES and test_was_sent:
            result.state = "SUSPECTED"
            result.confidence = "LOW"
        else:
            result.state = "NOT_DETECTED"
            result.confidence = "LOW"

        if (
            test_was_sent
            and control_ok is True
            and status_code in BLOCKING_STATUSES
            and (provider_scores or status_code in (406, 429))
        ):
            result.blocked = True
            result.blocked_reason = (
                f"control request succeeded but the relevant test received HTTP {status_code}"
                + (f" with {result.provider} markers" if result.provider else " with a block-like status")
            )

        if not result.signals:
            result.limitations.append("no WAF-specific markers observed")
        result.limitations.append(
            "WAF assessment is heuristic; an edge, origin or application may produce similar responses"
        )
        if result.blocked:
            result.limitations.append(
                "MITIGATED_OR_BLOCKED describes control interference only; origin vulnerability status is unknown"
            )
        return result

    def assess_interference(
        self,
        control: Optional[object],
        test_response: Optional[object],
    ) -> WAFResult:

        control_ok = bool(
            control is not None
            and getattr(control, "error", "missing") is None
            and getattr(control, "status_code", None) is not None
            and getattr(control, "status_code", 500) < 500
        )
        status = getattr(test_response, "status_code", None) if test_response is not None else None
        headers = getattr(test_response, "headers", {}) or {} if test_response is not None else {}
        body = getattr(test_response, "text", lambda: "")() if test_response is not None else ""
        return self.assess(
            status_code=status,
            headers=headers,
            body=body,
            control_ok=control_ok,
            test_was_sent=test_response is not None,
        )
