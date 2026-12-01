from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from .models import VERDICTS, Finding, ScanReport, summarize_report

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def terminal_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    text = _ANSI_RE.sub("", text)
    return "".join(
        ch if (ch >= " " and ch != "\x7f") else f"\\x{ord(ch):02x}"
        for ch in text
    )


def _wrap(value: Any, limit: int = 400) -> str:
    text = terminal_safe(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _signal_lines(cdn: Dict[str, Any], verbose: bool) -> List[str]:
    signals = cdn.get("signals") or []
    if not signals:
        return []
    lines: List[str] = []
    shown = signals if verbose else signals[:6]
    for signal in shown:
        if isinstance(signal, dict):
            lines.append(
                "  - "
                + _wrap(
                    f"{signal.get('source')}:{signal.get('indicator')}={signal.get('value')} "
                    f"(provider={signal.get('provider')}, weight={signal.get('weight')}, group={signal.get('correlated_group')})"
                )
            )
    if len(signals) > len(shown):
        lines.append(f"  - ... {len(signals) - len(shown)} additional signals (use --verbose)")
    return lines


def terminal_report(report: ScanReport, verbose: bool = False, quiet: bool = False) -> str:
    if quiet:
        return ""
    lines: List[str] = []
    lines.append(f"php2SFScan {report.tool_version} (schema {report.schema_version})")
    lines.append(f"Target: {terminal_safe(report.target)}")
    lines.append(f"Target kind: {report.target_kind}   Mode: {report.mode}")
    lines.append(f"CDN-aware: {'yes' if report.cdn_aware else 'no'}")
    if report.synthetic:
        lines.append("*** SYNTHETIC LAB FIXTURE — findings below are test data, not real vulnerabilities ***")
    lines.append("")

    scope = report.scope or {}
    lines.append("Scope:")
    lines.append(f"  Authorized attestation: {scope.get('authorized_attestation', False)}")
    lines.append(f"  Resolved addresses: {', '.join(scope.get('resolved_addresses') or []) or 'none'}")
    if scope.get("allow_private"):
        lines.append("  Private-address testing: ENABLED (lab/testing only)")
    if scope.get("origin_ip"):
        lines.append(f"  Explicit origin IP: {scope.get('origin_ip')}")
    lines.append("")

    infra = report.infrastructure or {}
    cdn = infra.get("cdn") or {}
    waf = infra.get("waf") or {}
    origin = infra.get("origin_attribution") or {}
    proxy = infra.get("reverse_proxy") or {}
    lines.append("Infrastructure:")
    lines.append(f"  CDN: {cdn.get('state', 'UNKNOWN')}")
    lines.append(f"  Provider: {cdn.get('provider') or 'unknown'}")
    lines.append(f"  CDN confidence: {cdn.get('confidence', 'UNKNOWN')}")
    if cdn.get("cdn_aware"):
        lines.append("  CDN-aware observations: enabled")
        if cdn.get("errors"):
            lines.append(f"  CDN collection errors: {'; '.join(str(e) for e in cdn.get('errors'))}")
    if cdn.get("ambiguous_providers"):
        lines.append(f"  Ambiguous providers: {', '.join(cdn.get('ambiguous_providers') or [])}")
    lines.extend(_signal_lines(cdn, verbose))
    lines.append(f"  WAF: {waf.get('state', 'UNKNOWN')}")
    if waf.get("provider"):
        lines.append(f"  WAF provider: {waf.get('provider')}")
    if waf.get("blocked"):
        lines.append(f"  WAF interference: {_wrap(waf.get('blocked_reason'))}")
    lines.append(f"  Reverse proxy: {'DETECTED' if proxy.get('detected') else 'not detected'}")
    lines.append(f"  Origin attribution: {origin.get('confidence', 'UNKNOWN')}")
    if origin.get("rationale"):
        lines.append(f"    {_wrap(origin.get('rationale'))}")
    tls_data = infra.get("tls") or {}
    http_data = infra.get("http") or {}
    if tls_data.get("error"):
        lines.append(f"  TLS metadata: FAILED — {_wrap(tls_data['error'])}")
    elif tls_data:
        certificate_state = (
            "certificate parsed"
            if tls_data.get("metadata_complete")
            else "certificate metadata unavailable"
        )
        lines.append(
            f"  TLS metadata: {tls_data.get('version') or 'handshake completed'}; "
            f"{certificate_state}; expires={tls_data.get('not_after') or 'unknown'}"
        )
    if http_data.get("error"):
        lines.append(f"  HTTP discovery: FAILED — {_wrap(http_data['error'])}")
    elif http_data:
        redirects = http_data.get("redirects") or []
        lines.append(
            f"  HTTP final endpoint: {http_data.get('final_url') or http_data.get('url') or 'unknown'}"
            + (f" (redirects={len(redirects)})" if redirects else "")
        )
    lines.append("")

    fingerprint = report.fingerprint or {}
    php = fingerprint.get("php") or {}
    wp = fingerprint.get("wordpress") or {}
    lines.append("Technology:")
    php_assessment = php.get("assessment") or (
        "DETECTED" if php.get("detected") else "NOT_DETECTED"
    )
    if php.get("detected"):
        sapi_text = ""
        if php.get("sapi"):
            sapi_text = f", sapi={php.get('sapi')}"
            if php.get("sapi_source"):
                sapi_text += (
                    f" (source={php.get('sapi_source')}, "
                    f"confidence={php.get('sapi_confidence')})"
                )
        php_text = (
            f"detected ({php.get('version') or 'version hidden'}, "
            f"source={php.get('source') or 'unknown'}{sapi_text})"
        )
    elif php_assessment == "POSSIBLE":
        php_text = "possible (indicators present but not conclusive)"
    elif php_assessment == "INSUFFICIENT_EVIDENCE":
        php_text = "insufficient evidence (response was empty, errored or uninformative)"
    else:
        php_text = "not detected"
    lines.append("  PHP: " + php_text)
    if php.get("distro_marker"):
        lines.append(f"    Distribution marker: {php.get('distro_marker')} (backport risk)")
    wp_assessment = wp.get("assessment") or (
        "DETECTED" if wp.get("detected") else "NOT_DETECTED"
    )
    if wp.get("detected"):
        wp_text = (
            f"detected ({wp.get('version') or 'version hidden'}, source={wp.get('source') or 'unknown'})"
        )
    elif wp_assessment == "POSSIBLE":
        wp_text = "possible (indicators present but not conclusive)"
    elif wp_assessment == "INSUFFICIENT_EVIDENCE":
        wp_text = "insufficient evidence (response was empty, errored or uninformative)"
    else:
        wp_text = "not detected"
    lines.append("  WordPress: " + wp_text)
    lines.append("")

    lines.append("Vulnerability findings:")
    if not report.findings:
        lines.append("  [NOT_DETECTED] No vulnerability findings were produced by the implemented tests.")
        lines.append("  This is not proof that the target is safe.")
    for finding in report.findings:
        lines.extend(_finding_lines(finding, verbose))
        lines.append("")

    summary = report.summary or summarize_report(report.findings, report.tests)
    counts = summary.get("finding_counts") or {}
    lines.append("Summary:")
    for verdict in VERDICTS:
        lines.append(f"  {verdict}: {counts.get(verdict, 0)}")
    lines.append(f"  Findings total: {summary.get('findings_total', len(report.findings))}")
    statuses = summary.get("test_status_counts") or {}
    if statuses:
        lines.append(
            "  Stage statuses: "
            + ", ".join(f"{name}={statuses[name]}" for name in sorted(statuses))
        )
    stats = report.request_stats or {}
    lines.append(
        "  Requests: "
        f"attempted={stats.get('attempts', 0)}, completed={stats.get('responses', 0)}, "
        f"failed={stats.get('failures', 0)}, redirects_refused={stats.get('redirects_refused', 0)}, "
        f"tls_attempted={stats.get('tls_attempts', 0)}, tls_failed={stats.get('tls_failures', 0)}"
    )
    lines.append("")

    if report.safe_validation:
        safe = report.safe_validation
        lines.append("Safe validation:")
        lines.append(f"  Status: {safe.get('status', 'unavailable')}")
        lines.append(f"  Requests: {safe.get('requests', 0)}")
        for item in safe.get("results") or []:
            lines.append(
                f"  - [{item.get('outcome', 'INCONCLUSIVE')}] {item.get('vuln_id')}: "
                f"original={item.get('original_verdict')}, fresh={item.get('fresh_verdict')}"
            )
            if item.get("rationale"):
                lines.append(f"    {_wrap(item.get('rationale'), 500)}")
        for limitation in safe.get("limitations") or []:
            lines.append(f"  - {_wrap(limitation)}")
        lines.append("")

    if verbose and report.tests:
        lines.append("Tests:")
        for test in report.tests:
            lines.append(
                f"  - {test.name}: {test.status}"
                + (f" — {_wrap(test.detail, 300)}" if test.detail else "")
                + f" (requests={test.requests})"
            )
        lines.append("")

    if report.errors:
        lines.append("Errors:")
        for error in report.errors:
            lines.append(f"  - {_wrap(error)}")
        lines.append("")

    lines.append("Limitations:")
    for limitation in report.limitations:
        lines.append(f"  - {_wrap(limitation)}")
    lines.append("")
    lines.append(
        "Verdict note: NOT_DETECTED is not proof of safety. POTENTIALLY_VULNERABLE is not "
        "confirmation. CONFIRMED_VULNERABLE refers only to the evidenced stage; no complete "
        "exploit chain is claimed."
    )
    lines.append("")
    lines.append(f"php2SFScan by {report.author} — {report.github}")
    return "\n".join(lines)


def _finding_lines(finding: Finding, verbose: bool) -> List[str]:
    lines: List[str] = []
    lines.append(f"  [{finding.verdict}] {terminal_safe(finding.vuln_id)} — {terminal_safe(finding.name)}")
    lines.append(f"    Component: {terminal_safe(finding.affected_component)}")
    if finding.endpoint:
        lines.append(f"    Endpoint: {terminal_safe(finding.endpoint)}")
    lines.append(f"    Confidence: {finding.confidence} ({finding.confidence_score:.2f})")
    lines.append(f"    Evidence type: {finding.evidence_type}")
    lines.append(f"    Reproducibility: {finding.reproducibility}")
    lines.append(f"    Origin attribution: {finding.origin_attribution_confidence}")
    if finding.cdn_context:
        lines.append(
            f"    CDN context: state={finding.cdn_context.get('state', 'UNKNOWN')}, "
            f"provider={finding.cdn_context.get('provider') or 'unknown'}"
        )
    if finding.waf_interference:
        lines.append(
            f"    WAF context: state={finding.waf_interference.get('state', 'UNKNOWN')}, "
            f"blocked={finding.waf_interference.get('blocked', False)}"
        )
    if finding.synthetic:
        lines.append("    SYNTHETIC LAB FINDING — not a real vulnerability")
    lines.append("    Evidence:")
    for item in finding.evidence:
        lines.append(f"      - {_wrap(item)}")
    if finding.validation_rationale:
        lines.append(f"    Validation rationale: {_wrap(finding.validation_rationale, 500)}")
    if finding.contradictions:
        lines.append("    Contradictions:")
        for item in finding.contradictions:
            lines.append(f"      - {_wrap(item)}")
    if finding.limitations:
        lines.append("    Limitations:")
        for item in finding.limitations:
            lines.append(f"      - {_wrap(item)}")
    lines.append(f"    Attack path ({finding.attack_path_type}): {_wrap(finding.attack_path_summary, 700)}")
    lines.append(f"    Exploit chain verified: {'yes' if finding.exploit_chain_verified else 'no'}")
    if finding.preconditions:
        lines.append("    Preconditions:")
        for item in finding.preconditions:
            lines.append(f"      - {_wrap(item)}")
    if finding.impact:
        lines.append(f"    Impact: {_wrap(finding.impact, 700)}")
    if finding.remediation:
        lines.append("    Remediation:")
        for item in finding.remediation:
            lines.append(f"      - {_wrap(item)}")
    if finding.safe_validation:
        lines.append(f"    Remediation check: {_wrap(finding.safe_validation, 600)}")
    if finding.safe_validation_result:
        result = finding.safe_validation_result
        lines.append(
            f"    Safe-validation result: {result.get('outcome', 'INCONCLUSIVE')} "
            f"(fresh={result.get('fresh_verdict')})"
        )
    lines.append(
        f"    Additional safe validation: {'available' if finding.safe_validation_available else 'not applicable'}"
    )
    if finding.safe_validation_available and finding.safe_validation_method:
        lines.append(f"      Method: {_wrap(finding.safe_validation_method, 600)}")
    if finding.patched_version:
        lines.append(f"    Patched version: {terminal_safe(finding.patched_version)}")
    lines.append(f"    Detection method: {terminal_safe(finding.detection_method)}")
    if finding.references:
        lines.append("    References:")
        for item in finding.references:
            lines.append(f"      - {terminal_safe(item)}")
    if verbose:
        lines.append("    Validation checks:")
        for check in (finding.validation or {}).get("checks", []):
            lines.append(
                f"      - {check.get('check')}: {'PASS' if check.get('passed') else 'FAIL'}"
                + (f" ({_wrap(check.get('detail'), 300)})" if check.get("detail") else "")
            )
        if finding.response_status is not None:
            lines.append(f"    Response status: {finding.response_status}")
        if finding.response_headers:
            lines.append("    Relevant response headers (redacted):")
            for name, value in finding.response_headers.items():
                if name.lower() in ("server", "x-powered-by", "via", "cf-ray", "cf-cache-status",
                                    "x-amz-cf-id", "x-served-by", "x-akamai-transformed",
                                    "content-type", "x-iinfo", "x-sucuri-id", "location"):
                    lines.append(f"      {name}: {_wrap(value, 200)}")
    return lines


def json_report(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, default=str, sort_keys=False)
