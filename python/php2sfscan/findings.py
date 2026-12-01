from __future__ import annotations

from typing import Any, Dict, List

from .http import redact_headers
from .knowledge import get_vulnerability
from .models import Evidence, Finding, ValidationDecision


def _requirement_state(
    ev: Evidence,
    decision: ValidationDecision,
    key: str,
) -> tuple[str, str]:
    extra = ev.extra if isinstance(ev.extra, dict) else {}
    reflection = extra.get("reflection") if isinstance(extra.get("reflection"), dict) else {}
    signature = str(extra.get("crash_signature") or "")
    cdn_state = getattr(ev.cdn, "state", "UNKNOWN") if ev.cdn is not None else "UNKNOWN"

    if key in ("php_affected_version", "wordpress_affected_version"):
        if ev.version_state in ("VULNERABLE", "EOL"):
            return "MET", f"the disclosed version is classified {ev.version_state}"
        if ev.version_state == "PATCHED":
            return "NOT_MET", "the disclosed version is at or above the fixed release"
        if ev.version_state == "NOT_AFFECTED":
            return "NOT_MET", "the disclosed version is below the first affected release"
        return "NOT_VERIFIED", "the installed version could not be established"

    if key == "oom_reachable":
        if signature == "php_memory_exhausted_unknown":
            return "MET", "the bounded probe produced the memory-exhaustion differential after a successful control"
        if signature:
            return "PARTIAL", f"only a generic worker differential was observed ({signature})"
        return "NOT_VERIFIED", "no behavioral OOM differential was produced"

    if key == "persistent_worker":
        if extra.get("persistent_worker") is True:
            return "MET", f"the disclosed SAPI ({extra.get('sapi') or 'unknown'}) reuses worker state"
        if extra.get("persistent_worker") is False:
            return "NOT_MET", "the disclosed SAPI handles a single request per process"
        return "NOT_VERIFIED", "no explicit persistent-worker SAPI evidence was observed"

    if key == "stale_state_sequence":
        return "NOT_VERIFIED", "multi-request stale-state shaping is an exploitation step this scanner does not perform"

    if key == "heap_shaping":
        return "NOT_VERIFIED", "heap/request shaping is an exploitation step this scanner does not perform"

    if key == "no_intermediary_block":
        if ev.blocked:
            return "NOT_MET", "a security control interfered with the relevant request"
        if cdn_state in ("DETECTED", "SUSPECTED"):
            return "PARTIAL", f"the analyzed response may be produced by a {cdn_state.lower()} edge"
        return "MET", "no blocking control was observed on the tested request"

    if key == "wp_login_reachable":
        if ev.control_ok:
            return "MET", "the benign control request reached wp-login.php"
        return "NOT_VERIFIED", "the benign control request did not complete"

    if key == "browser_execution":
        if reflection.get("live_element_marker"):
            return "PARTIAL", "the HTTP response contains a live element; browser JavaScript execution was not exercised"
        return "NOT_VERIFIED", "no live-element reflection was observed"

    if key == "admin_interaction":
        return "NOT_VERIFIED", "inducing a logged-in administrator is social engineering and is out of scope"

    return "NOT_VERIFIED", ""


_NEXT_STEPS = {
    "php_oom": [
        "Reproduce the OOM path on an owned lab build of the disclosed PHP version with request tracing.",
        "Confirm the effective patch level from the vendor changelog, not only from the version banner.",
        "Do not attempt heap shaping or code execution against systems you do not own.",
    ],
    "php_stale_state": [
        "Establish the real SAPI and worker model from the origin side (phpinfo, FPM pool config).",
        "Confirm the effective patch level from the vendor changelog, not only from the version banner.",
        "Treat worker instability as a precondition observation, never as code execution.",
    ],
    "wordpress_xss": [
        "Update core to the fixed release for the maintained branch and re-run the scanner.",
        "Reproduce the reflection manually in a browser only on a system you are authorized to test.",
        "Treat the documented XSS2Shell RCE stages as unverified; they require an administrator and social engineering.",
    ],
}


def build_exploitability(
    ev: Evidence,
    decision: ValidationDecision,
    info: Any,
) -> Dict[str, Any]:

    requirements = []
    for item in info.exploit_requirements:
        state, detail = _requirement_state(ev, decision, item["key"])
        requirements.append(
            {
                "key": item["key"],
                "description": item["description"],
                "state": state,
                "detail": detail,
            }
        )

    extra = ev.extra if isinstance(ev.extra, dict) else {}
    reflection = extra.get("reflection") if isinstance(extra.get("reflection"), dict) else {}
    if info.policy == "wordpress_xss":
        if decision.verdict == "CONFIRMED_VULNERABLE" and reflection.get("live_element_marker"):
            stage = "reflected_xss"
        elif reflection.get("live_element_marker") or reflection.get("payload_marker"):
            stage = "reflection_observed"
        elif ev.version_based:
            stage = "version_only"
        else:
            stage = "not_established"
    elif info.policy in ("php_oom", "php_stale_state"):
        if extra.get("crash_signature"):
            stage = "precondition_differential"
        elif ev.version_based:
            stage = "version_only"
        else:
            stage = "not_established"
    else:
        stage = "not_established"

    verified_steps = [item["description"] for item in requirements if item["state"] == "MET"]
    unverified_steps = [
        item["description"]
        for item in requirements
        if item["state"] in ("PARTIAL", "NOT_VERIFIED")
    ]
    met = sum(1 for item in requirements if item["state"] == "MET")
    return {
        "stage_reached": stage,
        "requirements_met": met,
        "requirements_total": len(requirements),
        "requirements": requirements,
        "verified_steps": verified_steps,
        "unverified_steps": unverified_steps,
        "next_steps": list(_NEXT_STEPS.get(info.policy, [])),
        "note": (
            "This is an exploitability assessment derived from the collected evidence, not an exploit. "
            "No exploitation step is executed and exploit_chain_verified remains false."
        ),
    }


def build_finding(
    ev: Evidence,
    decision: ValidationDecision,
    synthetic: bool = False,
) -> Finding:
    info = get_vulnerability(ev.vuln_id)
    limitations = list(decision.limitations)
    if synthetic:
        limitations.insert(
            0,
            "SYNTHETIC LAB FIXTURE — this finding was produced against a local test fixture, not a real target.",
        )

    attack_path_type = "theoretical"
    summary = info.attack_path_theoretical
    if decision.verdict in ("CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE"):
        attack_path_type = "inferred"
        summary = info.attack_path_inferred
    elif decision.verdict == "POTENTIALLY_VULNERABLE" and ev.version_based:
        attack_path_type = "theoretical"
        summary = info.attack_path_theoretical

    cdn_context = ev.cdn.to_dict() if ev.cdn is not None else None
    waf_context = ev.waf.to_dict() if ev.waf is not None else None
    origin_conf = ev.origin_attribution.confidence if ev.origin_attribution is not None else "UNKNOWN"
    origin_rationale = ev.origin_attribution.rationale if ev.origin_attribution is not None else ""
    if ev.behavioral and ev.version_based:
        evidence_type = "behavioral+version"
    elif ev.behavioral:
        evidence_type = "behavioral"
    elif ev.version_based:
        evidence_type = "version"
    elif isinstance(ev.extra, dict) and (
        ev.extra.get("php_detected") is False
        or ev.extra.get("wordpress_detected") is False
    ):
        evidence_type = "applicability"
    else:
        evidence_type = "unknown"
    eligible = decision.verdict in (
        "CONFIRMED_VULNERABLE",
        "LIKELY_VULNERABLE",
        "POTENTIALLY_VULNERABLE",
    )
    if ev.vuln_id == "CVE-2026-64638":
        validation_method = (
            "Repeat the benign control and two parser-differential login POSTs on "
            "wp-login.php. No authentication, write, plugin upload, shell, or RCE stage."
        )
    else:
        validation_method = (
            "Re-fetch the tested HTTP surface and verify the PHP version banner, SAPI "
            "and patch classification. No resource-exhaustion probe is resent."
        )

    limitations.append(info.chain_note)

    seen = set()
    unique_limitations: List[str] = []
    for item in limitations:
        if item and item not in seen:
            seen.add(item)
            unique_limitations.append(item)

    return Finding(
        vuln_id=ev.vuln_id,
        name=info.name,
        affected_component=info.affected_component,
        target=ev.target,
        endpoint=ev.endpoint,
        verdict=decision.verdict,
        confidence=decision.confidence,
        confidence_score=decision.confidence_score,
        detection_method=ev.detection_method,
        evidence_type=evidence_type,
        version_based=ev.version_based,
        behavioral=ev.behavioral,
        evidence=list(ev.observed),
        expected_evidence=list(ev.expected),
        response_status=ev.response_status,
        response_headers=redact_headers(ev.response_headers or {}),
        cdn_context=cdn_context,
        waf_interference=waf_context,
        origin_attribution_confidence=origin_conf,
        origin_attribution_rationale=origin_rationale,
        reproducibility=ev.reproducibility,
        validation=decision.to_dict(),
        validation_rationale=decision.rationale,
        contradictions=list(decision.contradictions),
        limitations=unique_limitations,
        remediation=list(info.remediation),
        references=list(info.references),
        attack_path_type=attack_path_type,
        attack_path_summary=summary,
        exploit_chain_verified=False,
        exploitability=build_exploitability(ev, decision, info),
        preconditions=list(info.preconditions),
        impact=info.impact,
        safe_validation=info.safe_validation,
        safe_validation_available=eligible,
        safe_validation_method=validation_method if eligible else "",
        patched_version=info.patched_version,
        synthetic=synthetic,
        timestamp=ev.timestamp,
    )
