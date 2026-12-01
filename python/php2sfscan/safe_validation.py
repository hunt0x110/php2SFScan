from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .dns import DNSResolver
from .errors import Php2SFScanError, ScanCancelled
from .evidence import EvidenceValidationEngine
from .fingerprint import fingerprint_php, fingerprint_wordpress
from .http import HTTPClient
from .models import TestOutcome, ScanReport, utc_now
from .php_detector import PHPDetector
from .scope import CancellationToken, RateLimiter, ScanScope, build_scope
from .wp_detector import WordPressDetector

SAFE_VALIDATION_VERDICTS = (
    "CONFIRMED_VULNERABLE",
    "LIKELY_VULNERABLE",
    "POTENTIALLY_VULNERABLE",
)

PHP_CVES = ("CVE-2026-109618", "CVE-2026-109619")
WORDPRESS_CVE = "CVE-2026-64638"


def eligible_findings(reports: Sequence[ScanReport]) -> List[Tuple[ScanReport, Any]]:
    out: List[Tuple[ScanReport, Any]] = []
    for report in reports:
        for finding in report.findings:
            if finding.safe_validation_available and finding.verdict in SAFE_VALIDATION_VERDICTS:
                out.append((report, finding))
    return out


def has_safe_validation(reports: Sequence[ScanReport]) -> bool:
    return bool(eligible_findings(reports))


def _client_for(
    scope: ScanScope,
    options: Dict[str, Any],
    cancellation: CancellationToken,
    limiter: RateLimiter,
    addresses: List[str],
) -> HTTPClient:
    pins = {scope.host: addresses[0]}

    def validate_request_url(url: str) -> None:
        from urllib.parse import urlsplit

        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("unsupported redirect scheme")
        if parsed.scheme != scope.scheme:
            raise ValueError("redirect scheme change refused")
        if (parsed.hostname or "").lower() != scope.host.lower():
            raise ValueError("redirect to an unrelated host refused")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port != scope.port:
            raise ValueError("redirect to a different port refused")

    timeout = float(options.get("timeout", 10))
    return HTTPClient(
        timeout=timeout,
        connect_timeout=float(options.get("connect_timeout", min(5.0, timeout))),
        verify_ssl=not bool(options.get("insecure", False)),
        rate=float(options.get("rate", 2.0)),
        max_requests=min(int(options.get("max_requests", 60)), 15),
        max_retries=int(options.get("retries", 1)),
        pins=pins,
        cancellation=cancellation,
        limiter=limiter,
        url_validator=validate_request_url,
    )


def _classify_outcome(original: str, fresh: str, vuln_id: str) -> str:
    if vuln_id in PHP_CVES:
        if fresh == "NOT_DETECTED":
            return "NOT_REPRODUCED"
        if fresh == "MITIGATED_OR_BLOCKED":
            return "BLOCKED"
        if fresh in ("CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE", "POTENTIALLY_VULNERABLE"):
            return "CONSISTENT"
        return "INCONCLUSIVE"
    if fresh in ("CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE"):
        return "REPRODUCED"
    if fresh == "NOT_DETECTED":
        return "NOT_REPRODUCED"
    if fresh == "MITIGATED_OR_BLOCKED":
        return "BLOCKED"
    return "INCONCLUSIVE"


def _result_item(
    target: str,
    vuln_id: str,
    original: str,
    decision: Any,
    observations: List[str],
) -> Dict[str, Any]:
    return {
        "target": target,
        "vuln_id": vuln_id,
        "original_verdict": original,
        "fresh_verdict": decision.verdict,
        "outcome": _classify_outcome(original, decision.verdict, vuln_id),
        "confidence": decision.confidence,
        "rationale": decision.rationale,
        "observations": list(observations),
        "limitations": list(decision.limitations),
    }


def _validate_target(
    report: ScanReport,
    eligible: List[Any],
    options: Dict[str, Any],
    cancellation: CancellationToken,
    limiter: RateLimiter,
) -> Dict[str, Any]:
    started = utc_now()
    target = report.target
    summary: Dict[str, Any] = {
        "target": target,
        "status": "failed",
        "started_at": started,
        "finished_at": None,
        "requests": 0,
        "results": [],
        "limitations": [],
        "scope_revalidated": False,
    }
    client: Optional[HTTPClient] = None
    try:
        scope = build_scope(
            target,
            scope_file=options.get("scope_file"),
            authorized=bool(options.get("authorized", False)),
            allow_private=bool(options.get("allow_private", False)),
            origin_ip=None,
            target_kind=report.target_kind if report.target_kind != "unknown" else None,
        )
        resolver = DNSResolver(timeout=min(2.0, float(options.get("timeout", 10))))
        dns_info = resolver.resolve(scope.host)
        if not dns_info.addresses:
            summary["limitations"].append(dns_info.error or "DNS resolution failed")
            summary["status"] = "failed"
            summary["finished_at"] = utc_now()
            report.tests.append(
                TestOutcome(
                    name="safe_validation",
                    status="failed",
                    detail=dns_info.error or "DNS resolution failed",
                    requests=0,
                    started_at=started,
                    finished_at=summary["finished_at"],
                )
            )
            return summary
        scope.validate_resolution(dns_info.addresses)
        summary["scope_revalidated"] = True
        client = _client_for(scope, options, cancellation, limiter, dns_info.addresses)
        home = client.request(
            scope.target_url,
            method="GET",
            follow_redirects=bool(options.get("follow_redirects", True)),
        )
        if home.error:
            summary["limitations"].append(f"safe-validation discovery failed: {home.error}")
            summary["requests"] = client.stats.attempts
            summary["bytes_sent"] = client.stats.bytes_sent
            summary["bytes_received"] = client.stats.bytes_received
            summary["status"] = (
                "timeout" if home.error_kind == "timeout" else "failed"
            )
            summary["finished_at"] = utc_now()
            report.tests.append(
                TestOutcome(
                    name="safe_validation",
                    status=summary["status"],
                    detail=f"{home.error} ({home.error_kind or 'error'})",
                    requests=client.stats.attempts,
                    started_at=started,
                    finished_at=summary["finished_at"],
                )
            )
            return summary

        engine = EvidenceValidationEngine()
        surface_url = home.url or scope.target_url
        php_eligible = [f for f in eligible if f.vuln_id in PHP_CVES]
        wp_eligible = [f for f in eligible if f.vuln_id == WORDPRESS_CVE]

        if php_eligible:
            php_fp = fingerprint_php(home.headers, home.text(), home.status_code)
            evidence = PHPDetector(client, engine, float(options.get("timeout", 10))).detect(
                surface_url,
                home,
                php_fp,
                active_probes=False,
                authorized=bool(options.get("authorized", False)),
                force=True,
            )
            by_cve = {ev.vuln_id: ev for ev in evidence}
            summary["limitations"].append(
                "PHP safe validation re-read the passive version/SAPI evidence and did not resend the active probe."
            )
            if any("bounded_active_probe" in finding.detection_method for finding in php_eligible):
                summary["limitations"].append(
                    "The original PHP finding used the opt-in active probe; this passive pass cannot reproduce "
                    "the active behavioral differential."
                )
            for finding in php_eligible:
                ev = by_cve.get(finding.vuln_id)
                if ev is None:
                    summary["results"].append(
                        {
                            "target": target,
                            "vuln_id": finding.vuln_id,
                            "original_verdict": finding.verdict,
                            "fresh_verdict": None,
                            "outcome": "UNAVAILABLE",
                            "confidence": "UNKNOWN",
                            "rationale": "no fresh PHP evidence was produced",
                            "observations": [],
                            "limitations": [],
                        }
                    )
                    continue
                decision = engine.validate(ev)
                item = _result_item(target, finding.vuln_id, finding.verdict, decision, ev.observed)
                summary["results"].append(item)
                finding.safe_validation_result = dict(item)

        if wp_eligible:
            wp_fp = fingerprint_wordpress(home.headers, home.text(), home.status_code)
            evidence = WordPressDetector(
                client, engine, float(options.get("timeout", 10))
            ).detect(
                surface_url,
                home,
                wp_fp,
                force=True,
            )
            summary["limitations"].append(
                "WordPress safe validation repeated the benign control and two parser-differential login POSTs; "
                "it did not authenticate, write, upload a plugin or request a shell."
            )
            by_cve = {ev.vuln_id: ev for ev in evidence}
            for finding in wp_eligible:
                ev = by_cve.get(finding.vuln_id)
                if ev is None:
                    summary["results"].append(
                        {
                            "target": target,
                            "vuln_id": finding.vuln_id,
                            "original_verdict": finding.verdict,
                            "fresh_verdict": None,
                            "outcome": "UNAVAILABLE",
                            "confidence": "UNKNOWN",
                            "rationale": "no fresh WordPress evidence was produced",
                            "observations": [],
                            "limitations": [],
                        }
                    )
                    continue
                decision = engine.validate(ev)
                item = _result_item(target, finding.vuln_id, finding.verdict, decision, ev.observed)
                summary["results"].append(item)
                finding.safe_validation_result = dict(item)

        summary["requests"] = client.stats.attempts
        summary["bytes_sent"] = client.stats.bytes_sent
        summary["bytes_received"] = client.stats.bytes_received
        outcomes = [item.get("outcome") for item in summary["results"]]
        if not outcomes:
            summary["status"] = "unavailable"
        elif all(outcome == "UNAVAILABLE" for outcome in outcomes):
            summary["status"] = "unavailable"
        else:
            summary["status"] = "completed"
        summary["finished_at"] = utc_now()
        report.tests.append(
            TestOutcome(
                name="safe_validation",
                status=summary["status"],
                detail=f"{len(summary['results'])} safe-validation result(s)",
                requests=client.stats.attempts,
                started_at=started,
                finished_at=summary["finished_at"],
            )
        )
        return summary
    except ScanCancelled as exc:
        if client is not None:
            summary["requests"] = client.stats.attempts
            summary["bytes_sent"] = client.stats.bytes_sent
            summary["bytes_received"] = client.stats.bytes_received
        summary["status"] = "cancelled"
        summary["limitations"].append(f"Safe validation was cancelled: {exc}")
        summary["finished_at"] = utc_now()
        report.tests.append(
            TestOutcome(
                name="safe_validation",
                status="cancelled",
                detail=str(exc) or "cancelled by operator",
                requests=summary["requests"],
                started_at=started,
                finished_at=summary["finished_at"],
            )
        )
        return summary
    except (Php2SFScanError, ValueError, OSError) as exc:
        if client is not None:
            summary["requests"] = client.stats.attempts
            summary["bytes_sent"] = client.stats.bytes_sent
            summary["bytes_received"] = client.stats.bytes_received
        summary["limitations"].append(f"{type(exc).__name__}: {exc}")
        summary["finished_at"] = utc_now()
        report.tests.append(
            TestOutcome(
                name="safe_validation",
                status="failed",
                detail=f"{type(exc).__name__}: {exc}",
                requests=summary["requests"],
                started_at=started,
                finished_at=summary["finished_at"],
            )
        )
        return summary


def run_safe_validation(
    reports: Sequence[ScanReport],
    options: Dict[str, Any],
    cancellation: Optional[CancellationToken] = None,
    limiter: Optional[RateLimiter] = None,
) -> Dict[str, Any]:
    cancellation = cancellation or CancellationToken()
    limiter = limiter or RateLimiter(float(options.get("rate", 2.0)), cancellation=cancellation)
    eligible = eligible_findings(reports)
    started = utc_now()
    summary: Dict[str, Any] = {
        "status": "unavailable",
        "started_at": started,
        "finished_at": None,
        "requests": 0,
        "bytes_sent": 0,
        "bytes_received": 0,
        "scope_revalidated": False,
        "results": [],
        "targets": [],
        "limitations": [],
    }
    if not eligible:
        summary["limitations"].append("No finding with an available safe-validation procedure was present.")
        summary["finished_at"] = utc_now()
        for report in reports:
            report.safe_validation = dict(summary)
        return summary

    by_report: Dict[int, List[Any]] = {}
    for report, finding in eligible:
        by_report.setdefault(id(report), []).append(finding)
    completed = 0
    failed = 0
    terminal_statuses: List[str] = []
    for report in reports:
        items = by_report.get(id(report))
        if not items:
            continue
        target_summary = _validate_target(report, items, options, cancellation, limiter)
        report.safe_validation = target_summary
        summary["targets"].append(target_summary)
        summary["results"].extend(target_summary.get("results", []))
        summary["requests"] += int(target_summary.get("requests", 0) or 0)
        summary["bytes_sent"] += int(target_summary.get("bytes_sent", 0) or 0)
        summary["bytes_received"] += int(target_summary.get("bytes_received", 0) or 0)
        summary["limitations"].extend(target_summary.get("limitations", []))
        status = target_summary.get("status")
        terminal_statuses.append(str(status))
        if status == "cancelled":
            summary["status"] = "cancelled"
            break
        if status in ("failed", "timeout", "unavailable"):
            failed += 1
        else:
            completed += 1

    if summary["status"] != "cancelled":
        if completed and failed:
            summary["status"] = "partial"
        elif completed:
            summary["status"] = "completed"
        elif terminal_statuses and all(item == "timeout" for item in terminal_statuses):
            summary["status"] = "timeout"
        elif terminal_statuses and all(item == "unavailable" for item in terminal_statuses):
            summary["status"] = "unavailable"
        else:
            summary["status"] = "failed"
    summary["scope_revalidated"] = bool(summary["targets"]) and all(
        bool(item.get("scope_revalidated")) for item in summary["targets"]
    )
    summary["finished_at"] = utc_now()
    summary["limitations"].append(
        "Safe validation is an additional observation pass; it does not turn a version signal into proof of exploitation "
        "and it never runs a destructive or RCE-stage test."
    )
    seen = set()
    unique: List[str] = []
    for item in summary["limitations"]:
        if item and item not in seen:
            seen.add(item)
            unique.append(item)
    summary["limitations"] = unique
    for report in reports:
        if report.safe_validation is None:
            report.safe_validation = {
                "status": "unavailable",
                "started_at": summary["started_at"],
                "finished_at": summary["finished_at"],
                "requests": 0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "scope_revalidated": False,
                "results": [],
                "targets": [],
                "limitations": [
                    "No finding with an available safe-validation procedure was present for this target."
                ],
            }
    return summary
