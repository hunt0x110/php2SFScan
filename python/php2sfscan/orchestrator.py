from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

from .cdn import CDNDetector, ReverseProxyDetector
from .dns import DNSResolver
from .errors import AuthorizationError, RequestBudgetExceeded, ScanCancelled, ScopeError
from .evidence import EvidenceValidationEngine
from .false_positive import FalsePositiveFilter
from .findings import build_finding
from .fingerprint import fingerprint_php, fingerprint_wordpress, merge_fingerprints
from .http import HTTPClient, HTTPResult, fetch_tls_info, redact_headers
from .knowledge import VULNERABILITIES
from .models import (
    CDNResult,
    Evidence,
    OriginAttribution,
    ScanReport,
    TestOutcome,
    TLSInfo,
    WAFResult,
    summarize_report,
)
from .origin import OriginAttributor
from .php_detector import PHPDetector
from .scope import CancellationToken, RateLimiter, ScanScope, build_scope
from .waf import WAFDetector
from .wp_detector import WordPressDetector


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z")


class Orchestrator:
    def __init__(
        self,
        options: Optional[Dict[str, Any]] = None,
        cancellation: Optional[CancellationToken] = None,
        limiter: Optional[RateLimiter] = None,
        resolver: Optional[DNSResolver] = None,
    ):
        self.options = options or {}
        self.timeout = float(self.options.get("timeout", 10))
        self.connect_timeout = float(self.options.get("connect_timeout", min(5.0, self.timeout)))
        self.verify_ssl = not bool(self.options.get("insecure", False))
        self.rate = float(self.options.get("rate", 2.0))
        self.max_requests = int(self.options.get("max_requests", 60))
        self.max_retries = int(self.options.get("retries", 1))
        self.follow_redirects = bool(self.options.get("follow_redirects", True))
        self.active_probes = bool(self.options.get("active_probes", False))
        self.authorized = bool(self.options.get("authorized", False))
        self.probe_size_mib = int(self.options.get("probe_size_mib", 1))
        self.allow_private = bool(self.options.get("allow_private", False))
        self.origin_ip = self.options.get("origin_ip")
        self.force_php = bool(self.options.get("force_php", False))
        self.force_wp = bool(self.options.get("force_wp", False))
        self.synthetic = bool(self.options.get("synthetic", False))
        self.cdn_aware = bool(self.options.get("cdn_aware", False))
        self.deep_fingerprint = bool(self.options.get("deep_fingerprint", False))
        self.mode = str(self.options.get("mode", "single"))
        self.cancellation = cancellation or CancellationToken()
        self.limiter = limiter or RateLimiter(self.rate, cancellation=self.cancellation)
        self.resolver = resolver or DNSResolver(timeout=min(2.0, self.timeout))
        self.engine = EvidenceValidationEngine()
        self.fpf = FalsePositiveFilter()

    def run(self, target: str) -> ScanReport:
        report = ScanReport(target=target, started_at=_now(), synthetic=self.synthetic)
        scope = build_scope(
            target,
            scope_file=self.options.get("scope_file"),
            authorized=self.authorized,
            allow_private=self.allow_private,
            origin_ip=self.origin_ip,
        )
        if self.active_probes and not self.authorized:
            raise AuthorizationError("--active-probes requires --authorized")

        report.target = scope.target_url
        report.scope = scope.to_dict()
        report.target_kind = scope.target_kind
        report.mode = self.mode
        report.cdn_aware = self.cdn_aware
        report.limitations.extend(scope.limitations)

        dns_info = self.resolver.resolve(scope.host)
        report.scope["resolved_addresses"] = list(dns_info.addresses)
        if dns_info.error:
            report.errors.append(dns_info.error)
        dns_test = TestOutcome(name="dns_resolution", started_at=_now())
        if not dns_info.addresses:
            dns_test.status = "failed"
            dns_test.detail = dns_info.error or "no addresses returned"
            dns_test.finished_at = _now()
            report.tests.append(dns_test)
            self._add_unreachable_findings(
                report, scope, cdn=None, waf=None, origin=None, kind="dns",
                detail="DNS resolution failed; no vulnerability conclusion is possible.",
            )
            self._finish(report)
            return report
        try:
            scope.validate_resolution(dns_info.addresses)
        except ScopeError:
            raise
        dns_test.status = "completed"
        dns_test.detail = f"{len(dns_info.addresses)} address(es); cname_chain={dns_info.cname_chain}"
        dns_test.finished_at = _now()
        report.tests.append(dns_test)

        pins = {scope.host: dns_info.addresses[0]}

        tls_info: Optional[TLSInfo] = None
        tls_attempted = False
        tls_test = TestOutcome(name="tls_metadata", started_at=_now(), status="skipped")
        if scope.scheme == "https":
            tls_attempted = True
            tls_test.requests = 1
            tls_info = fetch_tls_info(
                scope.host,
                scope.port,
                connect_ip=pins[scope.host],
                timeout=self.connect_timeout,
                verify_ssl=self.verify_ssl,
            )
            if tls_info.error:
                tls_test.status = "failed"
                tls_test.detail = tls_info.error
            elif not tls_info.metadata_complete:
                tls_test.status = "completed"
                tls_test.detail = (
                    f"TLS {tls_info.version or 'handshake completed'}; "
                    "peer certificate metadata unavailable"
                )
            else:
                tls_test.status = "completed"
                issuer = (
                    tls_info.issuer.get("commonName")
                    or tls_info.issuer.get("organizationName")
                    or "unknown"
                )
                tls_test.detail = (
                    f"TLS {tls_info.version}; cipher={tls_info.cipher}; issuer={issuer}; "
                    f"expires={tls_info.not_after}"
                )
        tls_test.finished_at = _now()
        report.tests.append(tls_test)

        def validate_request_url(url: str) -> None:
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https"):
                raise ScopeError("unsupported redirect scheme")
            if parsed.scheme != scope.scheme:
                raise ScopeError("redirect scheme change refused")
            if (parsed.hostname or "").lower() != scope.host.lower():
                raise ScopeError("redirect to an unrelated host refused")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if port != scope.port:
                raise ScopeError("redirect to a different port refused")

        client = HTTPClient(
            timeout=self.timeout,
            connect_timeout=self.connect_timeout,
            verify_ssl=self.verify_ssl,
            rate=self.rate,
            max_requests=self.max_requests,
            max_retries=self.max_retries,
            pins=pins,
            cancellation=self.cancellation,
            limiter=self.limiter,
            url_validator=validate_request_url,
            keepalive=True,
        )

        http_test = TestOutcome(name="http_discovery", started_at=_now())
        try:
            home = client.request(scope.target_url, method="GET", follow_redirects=self.follow_redirects)
        except (RequestBudgetExceeded, ScanCancelled):
            raise
        http_test.requests = client.stats.attempts
        http_test.finished_at = _now()
        if home.error:
            http_test.status = "failed"
            http_test.detail = f"{home.error} ({home.error_kind})"
        else:
            http_test.status = "completed"
            redirect_note = (
                f", redirects={len(home.redirects)}, final={home.url}"
                if home.redirects
                else ""
            )
            http_test.detail = f"HTTP {home.status_code}, {len(home.body)} body bytes{redirect_note}"
        report.tests.append(http_test)

        if home.error and home.error_kind in (
            "dns", "timeout", "connection", "tls", "protocol", "scope", "redirect", "budget"
        ):
            kind = {
                "dns": "dns",
                "timeout": "timeout",
                "connection": "connection",
                "tls": "connection",
                "protocol": "connection",
                "scope": "connection",
                "redirect": "redirect",
                "budget": "budget",
            }.get(home.error_kind, "connection")
            self._add_unreachable_findings(
                report, scope, cdn=None, waf=None, origin=None, kind=kind,
                detail=f"HTTP discovery failed: {home.error}", tls_info=tls_info,
                http=home,
            )
            report.request_stats = client.stats.to_dict()
            report.request_stats["tls_attempts"] = 1 if tls_attempted else 0
            report.request_stats["tls_failures"] = (
                1 if tls_info is not None and tls_info.error else 0
            )
            client.close()
            self._finish(report)
            return report

        surface_url = home.url or scope.target_url

        cdn_test = TestOutcome(name="cdn_detection", started_at=_now())
        cdn_detector = CDNDetector(client=client, resolver=self.resolver, timeout=self.timeout)
        cdn = cdn_detector.detect(
            scope.target_url, dns_info=dns_info, http_result=home, tls_info=tls_info
        )
        cdn_test.status = "completed" if cdn.state != "UNKNOWN" else "failed"
        cdn_test.detail = f"state={cdn.state}, provider={cdn.provider}, confidence={cdn.confidence}"
        cdn_test.finished_at = _now()
        report.tests.append(cdn_test)

        proxy = ReverseProxyDetector().detect(home.headers)

        waf_test = TestOutcome(name="waf_assessment", started_at=_now())
        waf = WAFDetector().assess(
            home.status_code,
            home.headers,
            home.text(),
        )
        waf_test.status = "completed"
        waf_test.detail = f"state={waf.state}, provider={waf.provider}, blocked={waf.blocked}"
        waf_test.finished_at = _now()
        report.tests.append(waf_test)

        origin_probe: Optional[Dict[str, Any]] = None
        origin_test = TestOutcome(name="origin_attribution", started_at=_now())
        origin_before = client.stats.attempts
        if scope.origin_ip:
            try:
                origin_response = client.request(
                    scope.target_url,
                    method="GET",
                    connect_ip=scope.origin_ip,
                    sni_hostname=scope.host,
                )
            except RequestBudgetExceeded:
                origin_response = None
                report.errors.append("request budget exhausted before explicit origin request")
            if origin_response is not None and not origin_response.error:
                origin_probe = {
                    "tested": True,
                    "status_code": origin_response.status_code,
                    "headers": redact_headers(origin_response.headers),
                    "url": origin_response.url,
                }
                report.infrastructure["origin_response"] = origin_response.to_dict(include_excerpt=False)
                origin_fp = {
                    "php": fingerprint_php(origin_response.headers, origin_response.text()),
                    "wordpress": fingerprint_wordpress(origin_response.headers, origin_response.text()),
                }
                report.infrastructure["origin_fingerprint"] = origin_fp
                origin_test.status = "completed"
                origin_test.detail = f"explicit origin {scope.origin_ip} returned HTTP {origin_response.status_code}"
            else:
                origin_test.status = "failed"
                origin_test.detail = (
                    origin_response.error if origin_response is not None else "request not executed"
                )
        else:
            origin_test.status = "skipped"
            origin_test.detail = "no explicit --origin-ip was supplied; no origin discovery/bypass attempted"
        origin_test.requests = client.stats.attempts - origin_before
        origin_test.finished_at = _now()
        report.tests.append(origin_test)

        origin = OriginAttributor().assess(cdn, proxy, waf, None)
        explicit_origin = (
            OriginAttributor().assess(cdn, proxy, waf, origin_probe)
            if origin_probe is not None
            else None
        )
        cdn = cdn_detector.enrich(
            cdn,
            dns_info,
            http_result=home,
            tls_info=tls_info,
            waf=waf,
            origin=origin,
            reverse_proxy=proxy,
            cdn_aware=self.cdn_aware,
        )
        cdn_test.detail = (
            f"state={cdn.state}, provider={cdn.provider}, confidence={cdn.confidence}, "
            f"cdn_aware={cdn.cdn_aware}"
        )
        report.infrastructure = {
            "cdn": cdn.to_dict(),
            "waf": waf.to_dict(),
            "reverse_proxy": proxy.to_dict(),
            "origin_attribution": origin.to_dict(),
            "explicit_origin_attribution": (
                explicit_origin.to_dict() if explicit_origin is not None else None
            ),
            "http": home.to_dict(include_excerpt=False),
            "tls": tls_info.to_dict() if tls_info is not None else None,
            "explicit_origin": origin_probe if origin_probe is not None else None,
        }
        if origin_probe is not None:
            report.limitations.append(
                "The explicit origin response was collected separately for attribution and fingerprinting; "
                "vulnerability findings describe the primary tested response, not the direct-origin response."
            )

        php_fp = fingerprint_php(home.headers, home.text(), home.status_code)
        wp_fp = fingerprint_wordpress(home.headers, home.text(), home.status_code)
        if self.synthetic:
            php_fp["synthetic"] = True
            wp_fp["synthetic"] = True
        report.fingerprint = {"php": php_fp, "wordpress": wp_fp}

        if self.deep_fingerprint:
            deep_test = TestOutcome(name="deep_fingerprint", started_at=_now())
            deep_before = client.stats.attempts
            extra_php: List[Dict[str, Any]] = []
            extra_wp: List[Dict[str, Any]] = []
            observed_paths = 0
            for path in ("/index.php", "/wp-json/"):
                probe_url = urljoin(scope.target_url, path)
                try:
                    deep = client.request(
                        probe_url, method="GET", follow_redirects=self.follow_redirects
                    )
                except (RequestBudgetExceeded, ScanCancelled):
                    report.errors.append(
                        "request budget exhausted before deep fingerprinting completed"
                    )
                    break
                if deep.error is not None:
                    continue
                observed_paths += 1
                extra_php.append(
                    fingerprint_php(deep.headers, deep.text(), deep.status_code)
                )
                extra_wp.append(
                    fingerprint_wordpress(deep.headers, deep.text(), deep.status_code)
                )
            php_fp = merge_fingerprints(php_fp, extra_php, kind="php")
            wp_fp = merge_fingerprints(wp_fp, extra_wp, kind="wordpress")
            report.fingerprint = {"php": php_fp, "wordpress": wp_fp}
            deep_test.requests = client.stats.attempts - deep_before
            deep_test.status = "completed" if observed_paths else "skipped"
            deep_test.detail = (
                f"{observed_paths} additional same-origin observation(s) merged into the fingerprint"
            )
            deep_test.finished_at = _now()
            report.tests.append(deep_test)

        evidences: List[Evidence] = []
        php_test = TestOutcome(name="php_detection", started_at=_now())
        wp_test = TestOutcome(name="wordpress_detection", started_at=_now())
        php_before = client.stats.attempts

        if php_fp.get("detected") or self.force_php:
            try:
                php_evs = PHPDetector(client, self.engine, self.timeout).detect(
                    surface_url,
                    home,
                    php_fp,
                    cdn=cdn,
                    waf=waf,
                    origin=origin,
                    active_probes=self.active_probes,
                    authorized=self.authorized,
                    probe_size_mib=self.probe_size_mib,
                    force=self.force_php,
                )
                evidences.extend(php_evs)
                php_test.status = "completed"
                php_test.detail = f"PHP detected={php_fp.get('detected')}, version={php_fp.get('version')}"
            except RequestBudgetExceeded:
                evidences.extend(self._budget_evidence(scope, ("CVE-2026-109618", "CVE-2026-109619"), cdn, waf, origin))
                php_test.status = "blocked"
                php_test.detail = "request budget exhausted"
                report.errors.append("request budget exhausted during PHP detection")
            except ScanCancelled:
                raise
        else:
            php_assessment = str(php_fp.get("assessment") or "NOT_DETECTED")
            php_test.status = "skipped"
            if php_fp.get("possible"):
                php_test.detail = (
                    "PHP indicators were possible but not conclusive; no vulnerability-specific test was run. "
                    "Use --force-php to run the detector anyway."
                )
            elif php_assessment == "INSUFFICIENT_EVIDENCE":
                php_test.detail = (
                    "PHP detection had insufficient response evidence; no vulnerability-specific test was run. "
                    "Use --force-php to run the detector anyway."
                )
            else:
                php_test.detail = "no PHP signal; use --force-php to run the detector anyway"
            evidences.extend(self._not_applicable_evidence(
                ("CVE-2026-109618", "CVE-2026-109619"),
                scope,
                cdn,
                waf,
                origin,
                "php_detected",
                php_assessment,
            ))
        php_test.requests = client.stats.attempts - php_before
        php_test.finished_at = _now()
        report.tests.append(php_test)

        wp_before = client.stats.attempts
        if wp_fp.get("detected") or self.force_wp:
            try:
                wp_evs = WordPressDetector(client, self.engine, self.timeout).detect(
                    surface_url,
                    home,
                    wp_fp,
                    cdn=cdn,
                    waf=waf,
                    origin=origin,
                    force=self.force_wp,
                )
                evidences.extend(wp_evs)
                wp_test.status = "completed"
                wp_test.detail = f"WordPress detected={wp_fp.get('detected')}, version={wp_fp.get('version')}"
            except RequestBudgetExceeded:
                evidences.extend(self._budget_evidence(scope, ("CVE-2026-64638",), cdn, waf, origin))
                wp_test.status = "blocked"
                wp_test.detail = "request budget exhausted"
                report.errors.append("request budget exhausted during WordPress detection")
            except ScanCancelled:
                raise
        else:
            wp_assessment = str(wp_fp.get("assessment") or "NOT_DETECTED")
            wp_test.status = "skipped"
            if wp_fp.get("possible"):
                wp_test.detail = (
                    "WordPress indicators were possible but not conclusive; no vulnerability-specific test was run. "
                    "Use --force-wp to run the detector anyway."
                )
            elif wp_assessment == "INSUFFICIENT_EVIDENCE":
                wp_test.detail = (
                    "WordPress detection had insufficient response evidence; no vulnerability-specific test was run. "
                    "Use --force-wp to run the detector anyway."
                )
            else:
                wp_test.detail = "no WordPress signal; use --force-wp to run the detector anyway"
            evidences.extend(self._not_applicable_evidence(
                ("CVE-2026-64638",),
                scope,
                cdn,
                waf,
                origin,
                "wordpress_detected",
                wp_assessment,
            ))
        wp_test.requests = client.stats.attempts - wp_before
        wp_test.finished_at = _now()
        report.tests.append(wp_test)

        active_test = TestOutcome(name="bounded_active_probe", started_at=_now())
        if not self.active_probes:
            active_test.status = "skipped"
            active_test.detail = "not requested; default scan is non-destructive"
        elif not (php_fp.get("detected") or self.force_php):
            active_test.status = "not_applicable"
            active_test.detail = (
                "PHP was not detected, so no compatible active-probe target was established; "
                "no active request was sent. Use --force-php to run the probe anyway."
            )
        else:
            php_evidence = next(
                (
                    item
                    for item in evidences
                    if item.vuln_id in ("CVE-2026-109618", "CVE-2026-109619")
                ),
                None,
            )
            active_extra = php_evidence.extra if php_evidence is not None else {}
            active_test.requests = int(
                active_extra.get("active_attempts")
                or active_extra.get("active_requests")
                or 0
            )
            if php_test.status == "blocked":
                active_test.status = "blocked"
                active_test.requests = php_test.requests
                active_test.detail = (
                    "the request budget prevented the active probe from completing; "
                    f"{php_test.requests} request(s) were sent"
                )
            elif php_test.status == "failed":
                active_test.status = "failed"
                active_test.requests = php_test.requests
                active_test.detail = "the PHP detector failed before reporting active-probe metadata"
            elif php_evidence is None or not active_extra.get("active_probe"):
                active_test.status = "failed"
                active_test.detail = (
                    "the active probe was requested but the PHP detector did not execute it"
                )
            elif active_extra.get("probe_status") is None:
                active_test.status = "failed"
                active_test.detail = (
                    str(active_extra.get("probe_error") or active_extra.get("active_detail"))
                    or "the control request did not complete; the probe was not sent"
                )
            elif active_extra.get("probe_rejected_status"):
                active_test.status = "completed"
                active_test.detail = (
                    f"control and bounded {self.probe_size_mib} MiB probe were sent; "
                    f"the probe was rejected with HTTP {active_extra.get('probe_rejected_status')} "
                    "before PHP parsed it; no vulnerability conclusion"
                )
            elif active_extra.get("crash_signature"):
                active_test.status = "completed"
                active_test.detail = (
                    f"control and bounded {self.probe_size_mib} MiB probe were sent; "
                    f"differential signature={active_extra.get('crash_signature')}; "
                    "verdicts remain capped below CONFIRMED"
                )
            else:
                active_test.status = "completed"
                active_test.detail = (
                    f"control and bounded {self.probe_size_mib} MiB probe were sent; "
                    "no recognized vulnerability-specific differential was observed"
                )
        if active_test.requests:
            php_test.requests = max(0, php_test.requests - active_test.requests)
        active_test.finished_at = _now()
        report.tests.append(active_test)

        for evidence in evidences:
            evidence.synthetic = self.synthetic
            self.fpf.annotate(evidence)
            decision = self.engine.validate(evidence)
            report.findings.append(build_finding(evidence, decision, synthetic=self.synthetic))
            if evidence.vuln_id.startswith("CVE-2026-1096"):
                php_test.verdicts.append(decision.verdict)
            elif evidence.vuln_id == "CVE-2026-64638":
                wp_test.verdicts.append(decision.verdict)

        report.request_stats = client.stats.to_dict()
        report.request_stats["tls_attempts"] = 1 if tls_attempted else 0
        report.request_stats["tls_failures"] = (
            1 if tls_info is not None and tls_info.error else 0
        )
        report.limitations.extend(cdn.limitations)
        report.limitations.extend(waf.limitations)
        report.limitations.extend(proxy.limitations)
        report.limitations.extend(origin.limitations)
        if self.cdn_aware:
            report.limitations.append(
                "CDN-aware mode was requested: DNS, HTTP and TLS edge observations are recorded "
                "separately from WAF detection and origin attribution."
            )
            if cdn.state in ("DETECTED", "SUSPECTED"):
                report.limitations.append(
                    f"The primary response was served through a {cdn.state.lower()} CDN edge; "
                    "the origin's PHP/WordPress state can differ from what the edge returned."
                )
            if cdn.waf_interference:
                report.limitations.append(
                    "A WAF may have altered, blocked or normalized requests; CDN and WAF findings are "
                    "kept separate and neither is vulnerability evidence."
                )
        report.limitations.append("NOT_DETECTED is not proof of safety.")
        report.limitations.append(
            "This scanner supports only the vulnerabilities listed in the documentation; it is not a complete PHP/WordPress audit."
        )
        if not self.active_probes:
            report.limitations.append(
                "No resource-exhaustion/active probe was executed; behavioral PHP verification was not performed."
            )
        client.close()
        self._finish(report)
        return report

    def _not_applicable_evidence(
        self,
        vuln_ids: tuple,
        scope: ScanScope,
        cdn: Optional[CDNResult],
        waf: Optional[WAFResult],
        origin: Optional[OriginAttribution],
        detected_key: str,
        assessment: str = "NOT_DETECTED",
    ) -> List[Evidence]:
        out: List[Evidence] = []
        applicability_state = (
            "NOT_APPLICABLE" if assessment == "NOT_DETECTED" else "INSUFFICIENT_EVIDENCE"
        )
        for vuln_id in vuln_ids:
            out.append(
                Evidence(
                    vuln_id=vuln_id,
                    target=scope.target_url,
                    endpoint=scope.target_url,
                    detection_method="applicability_check",
                    observed=[
                        f"{detected_key}=false",
                        f"technology_assessment={assessment}",
                    ],
                    expected=[],
                    response_status=None,
                    cdn=cdn,
                    waf=waf,
                    origin_attribution=origin,
                    reproducibility="unknown",
                    behavioral=False,
                    version_based=False,
                    version_state="UNKNOWN",
                    test_completed=False,
                    limitations=[
                        "The technology was not established on the tested HTTP surface; the vulnerability-specific test was not executed.",
                        "Technology detection is not exhaustive; use --force-php/--force-wp if you know the component is present.",
                    ],
                    extra={
                        detected_key: False,
                        "applicability_state": applicability_state,
                        "technology_assessment": assessment,
                    },
                    synthetic=self.synthetic,
                )
            )
        return out

    def _budget_evidence(
        self,
        scope: ScanScope,
        vuln_ids: tuple,
        cdn: Optional[CDNResult],
        waf: Optional[WAFResult],
        origin: Optional[OriginAttribution],
    ) -> List[Evidence]:
        out: List[Evidence] = []
        for vuln_id in vuln_ids:
            out.append(
                Evidence(
                    vuln_id=vuln_id,
                    target=scope.target_url,
                    endpoint=scope.target_url,
                    detection_method="budget_exhausted",
                    observed=["request budget exhausted before the test completed"],
                    test_completed=False,
                    cdn=cdn,
                    waf=waf,
                    origin_attribution=origin,
                    limitations=["The configured request budget was exhausted; the test is incomplete."],
                    synthetic=self.synthetic,
                )
            )
        return out

    def _add_unreachable_findings(
        self,
        report: ScanReport,
        scope: ScanScope,
        cdn: Optional[CDNResult],
        waf: Optional[WAFResult],
        origin: Optional[OriginAttribution],
        kind: str,
        detail: str,
        tls_info: Optional[TLSInfo] = None,
        http: Optional[HTTPResult] = None,
    ) -> None:
        report.infrastructure = {
            "cdn": cdn.to_dict() if cdn else {"state": "UNKNOWN"},
            "waf": waf.to_dict() if waf else {"state": "UNKNOWN"},
            "reverse_proxy": {"detected": False, "confidence": "UNKNOWN"},
            "origin_attribution": (origin.to_dict() if origin else {"confidence": "UNKNOWN"}),
            "explicit_origin_attribution": None,
            "http": http.to_dict() if http is not None else None,
            "tls": tls_info.to_dict() if tls_info is not None else None,
            "explicit_origin": None,
        }
        for vuln_id in VULNERABILITIES:
            ev = Evidence(
                vuln_id=vuln_id,
                target=scope.target_url,
                endpoint=scope.target_url,
                detection_method="discovery_failure",
                observed=[detail],
                test_completed=False,
                timeout=(kind == "timeout"),
                dns_failure=(kind == "dns"),
                connection_error=(kind == "connection"),
                cdn=cdn,
                waf=waf,
                origin_attribution=origin,
                limitations=["The target could not be reached reliably; no vulnerability conclusion is possible."],
                synthetic=self.synthetic,
            )
            report.findings.append(build_finding(ev, self.engine.validate(ev), synthetic=self.synthetic))
        report.errors.append(detail)
        report.limitations.extend([
            "Discovery failed; no vulnerability test was completed.",
            "NOT_DETECTED is not proof of safety.",
        ])
        report.request_stats = {}

    def _finish(self, report: ScanReport) -> None:
        report.finished_at = _now()
        if not report.request_stats:
            report.request_stats = {"attempts": 0, "responses": 0, "failures": 0,
                                    "redirects_refused": 0, "bytes_sent": 0,
                                    "bytes_received": 0, "tls_attempts": 0,
                                    "tls_failures": 0, "budget_exceeded": False}
        else:
            report.request_stats.setdefault("tls_attempts", 0)
            report.request_stats.setdefault("tls_failures", 0)
        report.summary = summarize_report(report.findings, report.tests)
