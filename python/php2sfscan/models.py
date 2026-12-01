from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

VERDICTS = (
    "CONFIRMED_VULNERABLE",
    "LIKELY_VULNERABLE",
    "POTENTIALLY_VULNERABLE",
    "NOT_DETECTED",
    "INCONCLUSIVE",
    "MITIGATED_OR_BLOCKED",
    "NOT_APPLICABLE",
)

VERDICT_DEFINITIONS = {
    "CONFIRMED_VULNERABLE": (
        "Behavioral evidence satisfied the vulnerability-specific policy. For "
        "XSS this means the reflected injection itself was reproduced; it does "
        "NOT mean the downstream RCE chain was verified."
    ),
    "LIKELY_VULNERABLE": (
        "Strong but incomplete behavioral evidence, or a vulnerability-specific "
        "signal that cannot safely be turned into a full confirmation."
    ),
    "POTENTIALLY_VULNERABLE": (
        "Version/configuration suspicion or weak behavioral evidence only. No "
        "exploitability conclusion is justified."
    ),
    "NOT_DETECTED": (
        "The implemented test did not observe its detection criteria. This is "
        "NOT proof that the target is safe or unaffected."
    ),
    "INCONCLUSIVE": (
        "Evidence was insufficient, contradictory, or the test could not be "
        "completed reliably."
    ),
    "MITIGATED_OR_BLOCKED": (
        "A security control demonstrably prevented the relevant test from "
        "proceeding. The origin's vulnerability status remains unknown."
    ),
    "NOT_APPLICABLE": (
        "The prerequisite component or technology was not established, so the "
        "vulnerability-specific test could not be executed. This is neither a "
        "negative result nor proof of safety."
    ),
}

CDN_STATES = ("DETECTED", "SUSPECTED", "NOT_DETECTED", "UNKNOWN")
CONFIDENCE_LEVELS = ("HIGH", "MEDIUM", "LOW", "UNKNOWN")

TOOL_AUTHOR = "Rez Hunting"
TOOL_GITHUB = "https://github.com/hunt0x110"

ATTACK_PATH_TYPES = (
    "theoretical",
    "inferred",
    "demonstrated",
    "verified",
)


@dataclass


class Signal:

    source: str
    indicator: str
    value: str
    weight: float = 0.5
    provider: Optional[str] = None
    correlated_group: Optional[str] = None
    timestamp: str = field(default_factory=utc_now)
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class CDNResult:
    state: str = "UNKNOWN"
    provider: Optional[str] = None
    confidence: str = "UNKNOWN"
    confidence_score: float = 0.0
    signals: List[Signal] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    provider_scores: Dict[str, float] = field(default_factory=dict)
    ambiguous_providers: List[str] = field(default_factory=list)
    collection: Dict[str, Any] = field(default_factory=dict)
    dns_observations: Dict[str, Any] = field(default_factory=dict)
    http_observations: Dict[str, Any] = field(default_factory=dict)
    tls_observations: Dict[str, Any] = field(default_factory=dict)
    waf_interference: Optional[Dict[str, Any]] = None
    origin_attribution: Optional[Dict[str, Any]] = None
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    cdn_aware: bool = False
    detected_at: str = field(default_factory=utc_now)
    assessed_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["signals"] = [s.to_dict() if isinstance(s, Signal) else s for s in self.signals]
        return d


@dataclass


class WAFResult:
    state: str = "UNKNOWN"
    provider: Optional[str] = None
    confidence: str = "UNKNOWN"
    signals: List[Signal] = field(default_factory=list)
    blocked: bool = False
    blocked_reason: str = ""
    status_code: Optional[int] = None
    limitations: List[str] = field(default_factory=list)
    assessed_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["signals"] = [s.to_dict() if isinstance(s, Signal) else s for s in self.signals]
        return d


@dataclass


class OriginAttribution:
    confidence: str = "UNKNOWN"
    confidence_score: float = 0.0
    rationale: str = ""
    direct_origin: bool = False
    method: str = "edge_response"
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class DNSInfo:
    host: str
    addresses: List[str] = field(default_factory=list)
    cname_chain: List[str] = field(default_factory=list)
    nameservers: List[str] = field(default_factory=list)
    error: Optional[str] = None
    source: str = "system"
    checked_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class TLSInfo:
    host: str
    port: int = 443
    subject: Dict[str, Any] = field(default_factory=dict)
    issuer: Dict[str, Any] = field(default_factory=dict)
    san: List[str] = field(default_factory=list)
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    version: Optional[str] = None
    cipher: Optional[str] = None
    serial: Optional[str] = None
    metadata_complete: bool = False
    error: Optional[str] = None
    checked_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class ReverseProxyResult:
    detected: bool = False
    confidence: str = "UNKNOWN"
    signals: List[Signal] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["signals"] = [s.to_dict() if isinstance(s, Signal) else s for s in self.signals]
        return d


@dataclass


class Evidence:

    vuln_id: str
    target: str
    endpoint: Optional[str] = None
    detection_method: str = ""
    observed: List[str] = field(default_factory=list)
    expected: List[str] = field(default_factory=list)
    response_status: Optional[int] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    cdn: Optional[CDNResult] = None
    waf: Optional[WAFResult] = None
    origin_attribution: Optional[OriginAttribution] = None
    reproducibility: str = "unknown"
    behavioral: bool = False
    version_based: bool = False
    version_state: str = "UNKNOWN"
    version_value: Optional[str] = None
    version_source: Optional[str] = None
    blocked: bool = False
    block_reason: str = ""
    control_ok: bool = False
    timeout: bool = False
    dns_failure: bool = False
    connection_error: bool = False
    test_completed: bool = True
    contradictions: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    attack_path_type: str = "theoretical"
    extra: Dict[str, Any] = field(default_factory=dict)
    synthetic: bool = False
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.cdn is not None:
            d["cdn"] = self.cdn.to_dict() if isinstance(self.cdn, CDNResult) else self.cdn
        if self.waf is not None:
            d["waf"] = self.waf.to_dict() if isinstance(self.waf, WAFResult) else self.waf
        if self.origin_attribution is not None:
            d["origin_attribution"] = (
                self.origin_attribution.to_dict()
                if isinstance(self.origin_attribution, OriginAttribution)
                else self.origin_attribution
            )
        return d


@dataclass


class ValidationDecision:
    vuln_id: str
    verdict: str
    confidence: str
    confidence_score: float
    rationale: str
    limitations: List[str] = field(default_factory=list)
    contradictions: List[str] = field(default_factory=list)
    checks: List[Dict[str, Any]] = field(default_factory=list)
    policy: str = ""
    decided_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class Finding:
    vuln_id: str
    name: str
    affected_component: str
    target: str
    endpoint: Optional[str] = None
    verdict: str = "INCONCLUSIVE"
    confidence: str = "UNKNOWN"
    confidence_score: float = 0.0
    detection_method: str = ""
    evidence_type: str = "unknown"
    version_based: bool = False
    behavioral: bool = False
    evidence: List[Any] = field(default_factory=list)
    expected_evidence: List[Any] = field(default_factory=list)
    response_status: Optional[int] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    cdn_context: Optional[Dict[str, Any]] = None
    waf_interference: Optional[Dict[str, Any]] = None
    origin_attribution_confidence: str = "UNKNOWN"
    origin_attribution_rationale: str = ""
    reproducibility: str = "unknown"
    validation: Dict[str, Any] = field(default_factory=dict)
    validation_rationale: str = ""
    contradictions: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    remediation: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    attack_path_type: str = "theoretical"
    attack_path_summary: str = ""
    exploit_chain_verified: bool = False
    exploitability: Dict[str, Any] = field(default_factory=dict)
    preconditions: List[str] = field(default_factory=list)
    impact: str = ""
    safe_validation: str = ""
    safe_validation_available: bool = False
    safe_validation_method: str = ""
    safe_validation_result: Optional[Dict[str, Any]] = None
    patched_version: Optional[str] = None
    synthetic: bool = False
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class TestOutcome:
    name: str
    status: str = "skipped"
    detail: str = ""
    requests: int = 0
    verdicts: List[str] = field(default_factory=list)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass


class RequestStats:
    attempts: int = 0
    responses: int = 0
    failures: int = 0
    redirects_refused: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    tls_attempts: int = 0
    tls_failures: int = 0
    budget_exceeded: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def summarize_report(findings: List[Any], tests: Optional[List[Any]] = None) -> Dict[str, Any]:
    counts = {verdict: 0 for verdict in VERDICTS}
    for finding in findings or []:
        verdict = getattr(finding, "verdict", "INCONCLUSIVE")
        counts[verdict] = counts.get(verdict, 0) + 1
    statuses: Dict[str, int] = {}
    for test in tests or []:
        status = getattr(test, "status", "unknown")
        statuses[status] = statuses.get(status, 0) + 1
    return {
        "findings_total": len(findings or []),
        "finding_counts": counts,
        "tests_total": len(tests or []),
        "test_status_counts": statuses,
        "has_vulnerable_findings": any(
            counts.get(verdict, 0) > 0
            for verdict in ("CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE", "POTENTIALLY_VULNERABLE")
        ),
    }


@dataclass


class ScanReport:
    tool: str = "php2SFScan"
    schema_version: str = "2.0"
    tool_version: str = "2.1.0"
    target: str = ""
    target_kind: str = "unknown"
    mode: str = "single"
    cdn_aware: bool = False
    author: str = TOOL_AUTHOR
    github: str = TOOL_GITHUB
    started_at: str = field(default_factory=utc_now)
    finished_at: Optional[str] = None
    synthetic: bool = False
    scope: Dict[str, Any] = field(default_factory=dict)
    infrastructure: Dict[str, Any] = field(default_factory=dict)
    fingerprint: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    tests: List[TestOutcome] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    request_stats: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    safe_validation: Optional[Dict[str, Any]] = None
    verdict_definitions: Dict[str, str] = field(default_factory=lambda: dict(VERDICT_DEFINITIONS))
    redaction_policy: str = (
        "Authorization, Cookie, Set-Cookie, Proxy-Authorization and X-Api-Key "
        "header values are redacted. Body excerpts are capped and common "
        "credential/query fields are masked."
    )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() if isinstance(f, Finding) else f for f in self.findings]
        d["tests"] = [t.to_dict() if isinstance(t, TestOutcome) else t for t in self.tests]
        d["summary"] = summarize_report(self.findings, self.tests)
        return d
