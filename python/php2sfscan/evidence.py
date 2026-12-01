from __future__ import annotations

from typing import Any, Callable, Dict, List

from .knowledge import get_vulnerability
from .models import Evidence, ValidationDecision, VERDICTS

_COMMON_NOT_DETECTED_NOTE = (
    "NOT_DETECTED means the implemented test did not observe its criteria; it is not proof of safety."
)


def _confidence_for(verdict: str) -> tuple[str, float]:
    return {
        "CONFIRMED_VULNERABLE": ("HIGH", 0.9),
        "LIKELY_VULNERABLE": ("MEDIUM", 0.72),
        "POTENTIALLY_VULNERABLE": ("LOW", 0.45),
        "NOT_DETECTED": ("LOW", 0.2),
        "INCONCLUSIVE": ("UNKNOWN", 0.18),
        "MITIGATED_OR_BLOCKED": ("LOW", 0.35),
        "NOT_APPLICABLE": ("UNKNOWN", 0.1),
    }.get(verdict, ("UNKNOWN", 0.1))


class EvidenceValidationEngine:

    def __init__(self) -> None:
        self._policies: Dict[str, Callable[[Evidence, List[str], List[Dict[str, Any]]], ValidationDecision]] = {
            "php_oom": self._validate_php_oom,
            "php_stale_state": self._validate_php_stale_state,
            "wordpress_xss": self._validate_wordpress_xss,
        }

    def validate(self, ev: Evidence) -> ValidationDecision:
        checks: List[Dict[str, Any]] = []
        if not isinstance(ev.extra, dict):
            ev.extra = {}
        if not isinstance(ev.limitations, list):
            ev.limitations = []
        if not isinstance(ev.contradictions, list):
            ev.contradictions = []
        limitations = list(ev.limitations or [])
        contradictions = list(ev.contradictions or [])

        def check(name: str, passed: bool, detail: str = "") -> None:
            checks.append({"check": name, "passed": bool(passed), "detail": detail})

        ignored_claim = None
        if isinstance(ev.extra, dict):
            for key in ("claimed_verdict", "verdict", "override", "force_verdict"):
                if key in ev.extra:
                    ignored_claim = f"{key}={ev.extra.get(key)!r}"
                    break
        check("detector_claim_ignored", True, ignored_claim or "no detector-supplied verdict used")

        try:
            info = get_vulnerability(ev.vuln_id)
        except KeyError:
            check("registered_policy", False, f"no policy for {ev.vuln_id!r}")
            limitations.append("No validation policy is registered for this vulnerability identifier.")
            return self._decision(ev, "INCONCLUSIVE", "unregistered vulnerability ID; confirmation refused",
                                  limitations, contradictions, checks, policy="unregistered")

        policy_fn = self._policies.get(info.policy)
        if policy_fn is None:
            check("registered_policy", False, f"policy handler {info.policy!r} missing")
            return self._decision(ev, "INCONCLUSIVE", "validation policy handler missing",
                                  limitations, contradictions, checks, policy=info.policy)

        if ev.dns_failure:
            check("dns_available", False, "DNS resolution failed")
            limitations.append("DNS failure is not a vulnerability.")
            return self._decision(ev, "INCONCLUSIVE", "DNS resolution failed; no vulnerability conclusion is possible",
                                  limitations, contradictions, checks, policy=info.policy)
        if ev.timeout:
            check("request_completed", False, "request timed out")
            limitations.append("A timeout is not a vulnerability.")
            return self._decision(ev, "INCONCLUSIVE", "request timed out; evidence is incomplete",
                                  limitations, contradictions, checks, policy=info.policy)
        if ev.connection_error:
            check("request_completed", False, "connection error")
            limitations.append("A connection reset/refusal is not a vulnerability.")
            return self._decision(ev, "INCONCLUSIVE", "connection error; evidence is incomplete",
                                  limitations, contradictions, checks, policy=info.policy)

        if ev.blocked:
            if not (ev.control_ok and ev.block_reason):
                check("block_evidence", False, "blocked flag lacked a successful control and a reason")
                limitations.append("A blocking verdict requires a successful control request and an explicit reason.")
                return self._decision(ev, "INCONCLUSIVE", "blocked claim was not substantiated by a control/test differential",
                                      limitations, contradictions, checks, policy=info.policy)
            check("block_evidence", True, ev.block_reason)
            limitations.append(
                "MITIGATED_OR_BLOCKED reflects security-control interference only; origin vulnerability status is unknown."
            )
            return self._decision(ev, "MITIGATED_OR_BLOCKED", ev.block_reason,
                                  limitations, contradictions, checks, policy=info.policy)

        applicability_state = (
            str(ev.extra.get("applicability_state") or "").upper()
            if isinstance(ev.extra, dict)
            else ""
        )
        if applicability_state == "INSUFFICIENT_EVIDENCE":
            check("technology_applicable", False, "technology evidence was insufficient")
            limitations.append(
                "Technology detection was inconclusive, so the vulnerability-specific test was not executed."
            )
            return self._decision(
                ev, "INCONCLUSIVE", "insufficient technology evidence; the test was not executed",
                limitations, contradictions, checks, policy=info.policy,
            )
        if applicability_state in ("NOT_APPLICABLE", "NOT_DETECTED"):
            check("prerequisite_present", False, "required technology was not detected")
            limitations.append(
                "The prerequisite technology was not established, so the vulnerability-specific test was not executed."
            )
            limitations.append(_COMMON_NOT_DETECTED_NOTE)
            return self._decision(
                ev, "NOT_APPLICABLE", "the prerequisite technology was not detected; the test was not applicable",
                limitations, contradictions, checks, policy=info.policy,
            )

        if not ev.test_completed:
            check("test_completed", False, "detector reported an incomplete test")
            limitations.append("The test did not complete; no verdict is supported.")
            return self._decision(ev, "INCONCLUSIVE", "test did not complete",
                                  limitations, contradictions, checks, policy=info.policy)

        if ev.response_status == 500 and not ev.behavioral:
            check("http_500_insufficient", True, "HTTP 500 without behavioral evidence")
            limitations.append("HTTP 500 alone is not a vulnerability.")
            return self._decision(ev, "INCONCLUSIVE", "HTTP 500 alone is insufficient",
                                  limitations, contradictions, checks, policy=info.policy)

        generic_count = int(ev.extra.get("generic_error_count", 0) or 0) if isinstance(ev.extra, dict) else 0
        if generic_count >= 2 and not ev.behavioral:
            check("repeated_errors_insufficient", True, f"{generic_count} generic errors")
            limitations.append("Repeated generic errors are not proof of this vulnerability.")
            return self._decision(ev, "INCONCLUSIVE", "repeated generic errors without specific evidence",
                                  limitations, contradictions, checks, policy=info.policy)

        applicability_negative = bool(
            isinstance(ev.extra, dict)
            and (
                ev.extra.get("php_detected") is False
                or ev.extra.get("wordpress_detected") is False
            )
        )
        if ev.cdn is not None and not ev.version_based and not ev.behavioral and not applicability_negative:
            cdn_state = getattr(ev.cdn, "state", "UNKNOWN")
            if cdn_state in ("DETECTED", "SUSPECTED"):
                check("infrastructure_not_vuln_evidence", True, f"CDN state {cdn_state}")
                limitations.append("A CDN/WAF response alone is not vulnerability evidence.")
                return self._decision(ev, "INCONCLUSIVE", "CDN/WAF context alone is insufficient",
                                      limitations, contradictions, checks, policy=info.policy)

        if ev.version_based and not ev.behavioral and ev.version_state == "PATCHED":
            check("version_only_not_confirmed", True, "version reports patched")
            limitations.append(_COMMON_NOT_DETECTED_NOTE)
            return self._decision(ev, "NOT_DETECTED", "version evidence indicates a fixed release; no behavioral signal",
                                  limitations, contradictions, checks, policy=info.policy)

        if ev.version_based and ev.behavioral is False and ev.version_state == "UNKNOWN":
            check("version_evidence_complete", False, "version state unknown")
            limitations.append("The affected version/branch could not be established.")
            return self._decision(ev, "INCONCLUSIVE", "version evidence is incomplete",
                                  limitations, contradictions, checks, policy=info.policy)

        return policy_fn(ev, limitations, checks)

    def validate_php(self, ev: Evidence) -> ValidationDecision:
        return self.validate(ev)

    def validate_wordpress(self, ev: Evidence) -> ValidationDecision:
        return self.validate(ev)

    def _validate_php_oom(
        self, ev: Evidence, limitations: List[str], checks: List[Dict[str, Any]]
    ) -> ValidationDecision:
        return self._php_common(ev, limitations, checks, cve="CVE-2026-109618")

    def _validate_php_stale_state(
        self, ev: Evidence, limitations: List[str], checks: List[Dict[str, Any]]
    ) -> ValidationDecision:
        decision = self._php_common(ev, limitations, checks, cve="CVE-2026-109619")
        if decision.verdict == "LIKELY_VULNERABLE" and ev.extra.get("persistent_worker") is not True:
            limitations.append(
                "CVE-2026-109619 requires a persistent worker SAPI; persistence was not established."
            )
            limitations.append("A worker crash alone does not demonstrate stale global state reuse.")
            return self._decision(
                ev, "POTENTIALLY_VULNERABLE",
                "behavioral signal is compatible with worker instability, but persistent-worker stale-state reuse was not established",
                limitations, decision.contradictions, checks, policy="php_stale_state",
            )
        return decision

    def _php_common(
        self, ev: Evidence, limitations: List[str], checks: List[Dict[str, Any]], cve: str
    ) -> ValidationDecision:
        def check(name: str, passed: bool, detail: str = "") -> None:
            checks.append({"check": name, "passed": bool(passed), "detail": detail})

        policy = "php_oom" if cve == "CVE-2026-109618" else "php_stale_state"
        version_state = ev.version_state
        backport_risk = bool(ev.extra.get("backport_risk")) if isinstance(ev.extra, dict) else False

        if ev.behavioral:
            signature = str(ev.extra.get("crash_signature") or "") if isinstance(ev.extra, dict) else ""
            check("control_request", bool(ev.control_ok), "a successful control request is required")
            if not ev.control_ok:
                limitations.append("No successful control request; differential evidence cannot be interpreted.")
                return self._decision(ev, "INCONCLUSIVE", "behavioral signal lacked a successful control",
                                      limitations, ev.contradictions, checks, policy=policy)

            if version_state == "NOT_AFFECTED":
                contradiction = (
                    "The disclosed PHP version is below this CVE's affected range, but a generic "
                    "worker/memory differential was observed; the signal is not CVE-specific."
                )
                ev.contradictions.append(contradiction)
                check("not_affected_version_contradiction", True, contradiction)
                return self._decision(
                    ev,
                    "INCONCLUSIVE",
                    "version range and behavioral signal are contradictory",
                    limitations,
                    ev.contradictions,
                    checks,
                    policy=policy,
                )

            if version_state == "PATCHED":
                contradiction = (
                    "The advertised/known PHP version appears patched, but the active probe produced a "
                    "worker/memory differential. This can be a memory_limit false positive or a masked origin."
                )
                ev.contradictions.append(contradiction)
                check("patched_version_contradiction", True, contradiction)
                limitations.append(
                    "Assetnote documents false positives when a multipart probe exceeds memory_limit even on patched PHP."
                )
                return self._decision(ev, "INCONCLUSIVE", "contradictory version and behavioral evidence",
                                      limitations, ev.contradictions, checks, policy=policy)

            if signature == "php_memory_exhausted_unknown":
                check("specific_oom_signature", True, signature)
                limitations.append(
                    "A PHP memory-exhaustion signature can be induced by request size on a correctly patched host; "
                    "it is a precondition observation, not proof of RCE."
                )
                limitations.append("No code execution, heap shaping, or exploit chain was attempted.")
                return self._decision(
                    ev, "LIKELY_VULNERABLE",
                    "opt-in bounded probe produced the vulnerability-specific memory-exhaustion differential "
                    "with a successful control; RCE was not demonstrated",
                    limitations, ev.contradictions, checks, policy=policy,
                )

            if signature in ("differential_empty_500", "differential_empty_200", "fpm_worker_failure"):
                check("generic_worker_differential", True, signature)
                limitations.append(
                    "An empty/differential response or 5xx can be caused by load, memory limits, proxies or restarts; "
                    "it is not vulnerability-specific."
                )
                return self._decision(
                    ev, "POTENTIALLY_VULNERABLE",
                    "generic worker differential observed, but it is not specific enough for a strong conclusion",
                    limitations, ev.contradictions, checks, policy=policy,
                )

            check("behavioral_signature", False, "no recognized vulnerability-specific signature")
            return self._decision(ev, "INCONCLUSIVE", "behavioral claim lacked a recognized signature",
                                  limitations, ev.contradictions, checks, policy=policy)

        if ev.version_based:
            check("version_evidence", version_state != "UNKNOWN", f"version_state={version_state}")
            if version_state == "NOT_AFFECTED":
                limitations.append(
                    "The observed version is outside this CVE's affected range."
                )
                limitations.append(_COMMON_NOT_DETECTED_NOTE)
                return self._decision(
                    ev,
                    "NOT_DETECTED",
                    "the disclosed version is below this CVE's first affected release",
                    limitations,
                    ev.contradictions,
                    checks,
                    policy=policy,
                )
            if version_state in ("VULNERABLE", "EOL"):
                if backport_risk:
                    limitations.append(
                        "A distribution marker is present; a vendor backport may have fixed the issue without a version bump."
                    )
                    return self._decision(
                        ev, "POTENTIALLY_VULNERABLE",
                        "affected-looking version with a possible distribution backport; behavioral verification absent",
                        limitations, ev.contradictions, checks, policy=policy,
                    )
                limitations.append(
                    "A version banner alone does not establish exploitability; no behavioral verification was performed."
                )
                return self._decision(
                    ev, "POTENTIALLY_VULNERABLE",
                    f"version evidence is consistent with the affected range ({version_state}), but no behavioral verification was performed",
                    limitations, ev.contradictions, checks, policy=policy,
                )
            if version_state == "PATCHED":
                limitations.append(_COMMON_NOT_DETECTED_NOTE)
                return self._decision(ev, "NOT_DETECTED", "version evidence indicates a fixed release",
                                      limitations, ev.contradictions, checks, policy=policy)
            return self._decision(ev, "INCONCLUSIVE", "version state could not be established",
                                  limitations, ev.contradictions, checks, policy=policy)

        if ev.extra.get("php_detected") is False:
            limitations.append("No PHP signal was observed on the tested surface.")
            limitations.append(_COMMON_NOT_DETECTED_NOTE)
            return self._decision(ev, "INCONCLUSIVE", "the detector ran without a PHP signal or version evidence",
                                  limitations, ev.contradictions, checks, policy=policy)

        return self._decision(ev, "INCONCLUSIVE", "no version or behavioral evidence was supplied",
                              limitations, ev.contradictions, checks, policy=policy)

    def _validate_wordpress_xss(
        self, ev: Evidence, limitations: List[str], checks: List[Dict[str, Any]]
    ) -> ValidationDecision:
        def check(name: str, passed: bool, detail: str = "") -> None:
            checks.append({"check": name, "passed": bool(passed), "detail": detail})

        policy = "wordpress_xss"
        reflection = ev.extra.get("reflection", {}) if isinstance(ev.extra, dict) else {}
        if not isinstance(reflection, dict):
            reflection = {}
        version_state = ev.version_state

        if ev.behavioral:
            live_marker = bool(reflection.get("live_element_marker"))
            control_reflected = bool(reflection.get("control_reflected"))
            html = bool(reflection.get("content_type_html"))
            successes = int(reflection.get("successes", 0) or 0)
            attempts = int(reflection.get("attempts", 0) or 0)
            escaped = bool(reflection.get("payload_escaped"))

            check("control_request", bool(ev.control_ok), "benign control request")
            check("live_element_marker", live_marker, "exact parser-differential marker")
            check("control_not_reflected", not control_reflected, "benign username is not reflected the same way")
            check("html_content_type", html, "response is text/html")
            check("reproducibility", successes >= 2 and attempts >= 2, f"{successes}/{attempts} successful probes")
            check("payload_not_escaped", not escaped, "live element is not entity-escaped")

            if not ev.control_ok:
                limitations.append("No successful benign control; reflection specificity cannot be established.")
                return self._decision(ev, "INCONCLUSIVE", "behavioral signal lacked a successful control",
                                      limitations, ev.contradictions, checks, policy=policy)
            if escaped and not live_marker:
                limitations.append("The payload appears entity-escaped; the live-element condition was not met.")
                if (
                    ev.extra.get("wordpress_detected") is False
                    and version_state == "UNKNOWN"
                ):
                    limitations.append(
                        "WordPress itself was not established on the tested surface; the escaped response is not a negative result for an unidentified application."
                    )
                    limitations.append(_COMMON_NOT_DETECTED_NOTE)
                    return self._decision(
                        ev, "INCONCLUSIVE",
                        "the forced detector received an escaped response but did not identify WordPress",
                        limitations, ev.contradictions, checks, policy=policy,
                    )
                limitations.append(_COMMON_NOT_DETECTED_NOTE)
                return self._decision(ev, "NOT_DETECTED", "payload was escaped or normalized",
                                      limitations, ev.contradictions, checks, policy=policy)
            if not live_marker:
                if version_state in ("VULNERABLE", "EOL"):
                    limitations.append(
                        "Only weak reflection/substring evidence was observed, not the exact live-element parser differential."
                    )
                    return self._decision(
                        ev, "POTENTIALLY_VULNERABLE",
                        "affected version plus weak reflection evidence; the live-element condition was not established",
                        limitations, ev.contradictions, checks, policy=policy,
                    )
                limitations.append("The exact parser-differential live-element marker was not observed.")
                return self._decision(ev, "INCONCLUSIVE", "reflection evidence was not specific enough",
                                      limitations, ev.contradictions, checks, policy=policy)

            if control_reflected:
                contradiction = "The benign control was reflected in the same way as the payload, so the marker is not payload-specific."
                ev.contradictions.append(contradiction)
                return self._decision(ev, "INCONCLUSIVE", contradiction,
                                      limitations, ev.contradictions, checks, policy=policy)

            if not html:
                limitations.append("The login response was not clearly text/html, so browser execution is not supported.")
                return self._decision(ev, "INCONCLUSIVE", "HTML content type was not established",
                                      limitations, ev.contradictions, checks, policy=policy)

            if successes < 2 or attempts < 2:
                limitations.append("Only one successful observation; reproducibility was not established.")
                return self._decision(ev, "LIKELY_VULNERABLE",
                                      "live-element reflection observed, but reproducibility was not established",
                                      limitations, ev.contradictions, checks, policy=policy)

            if version_state == "PATCHED":
                contradiction = (
                    "The generator/version evidence says patched, but the live parser-differential marker was reproduced. "
                    "The version banner may be stale or spoofed."
                )
                ev.contradictions.append(contradiction)
                limitations.append(contradiction)
                return self._decision(
                    ev, "LIKELY_VULNERABLE",
                    "live-element reflection reproduced, but it contradicts the advertised patched version",
                    limitations, ev.contradictions, checks, policy=policy,
                )

            limitations.append(
                "The reflected XSS stage is confirmed behaviorally. Browser JavaScript execution and the downstream "
                "XSS2Shell RCE chain were NOT tested; no admin victim, OAuth flow, plugin upload or shell exists."
            )
            limitations.append(
                "An XSS perspective (script execution in a browser) was not exercised by this HTTP-only scanner."
            )
            return self._decision(
                ev, "CONFIRMED_VULNERABLE",
                "benign control plus two reproduced parser-differential responses containing a live element with an HTML content type",
                limitations, ev.contradictions, checks, policy=policy,
            )

        if ev.version_based:
            check("version_evidence", version_state != "UNKNOWN", f"version_state={version_state}")
            if version_state in ("VULNERABLE", "EOL"):
                limitations.append(
                    "A WordPress version banner or generator tag is not proof of the XSS; the login endpoint was not confirmed vulnerable."
                )
                return self._decision(
                    ev, "POTENTIALLY_VULNERABLE",
                    "WordPress version is in the affected range, but no behavioral reflection was observed",
                    limitations, ev.contradictions, checks, policy=policy,
                )
            if version_state == "PATCHED":
                limitations.append(_COMMON_NOT_DETECTED_NOTE)
                return self._decision(ev, "NOT_DETECTED", "WordPress version indicates a fixed release and no reflection was observed",
                                      limitations, ev.contradictions, checks, policy=policy)
            return self._decision(ev, "INCONCLUSIVE", "WordPress version could not be established",
                                  limitations, ev.contradictions, checks, policy=policy)

        if ev.extra.get("wordpress_detected") is False:
            limitations.append("No WordPress signal was observed on the tested surface.")
            limitations.append(_COMMON_NOT_DETECTED_NOTE)
            return self._decision(ev, "INCONCLUSIVE", "the detector ran without a WordPress signal or version evidence",
                                  limitations, ev.contradictions, checks, policy=policy)

        return self._decision(ev, "INCONCLUSIVE", "no version or behavioral evidence was supplied",
                              limitations, ev.contradictions, checks, policy=policy)

    def _decision(
        self,
        ev: Evidence,
        verdict: str,
        rationale: str,
        limitations: List[str],
        contradictions: List[str],
        checks: List[Dict[str, Any]],
        policy: str,
    ) -> ValidationDecision:
        if verdict not in VERDICTS:
            verdict = "INCONCLUSIVE"
        confidence, score = _confidence_for(verdict)
        unique_limitations: List[str] = []
        for item in limitations:
            if item and item not in unique_limitations:
                unique_limitations.append(item)
        unique_contradictions: List[str] = []
        for item in contradictions:
            if item and item not in unique_contradictions:
                unique_contradictions.append(item)
        return ValidationDecision(
            vuln_id=ev.vuln_id,
            verdict=verdict,
            confidence=confidence,
            confidence_score=score,
            rationale=rationale,
            limitations=unique_limitations,
            contradictions=unique_contradictions,
            checks=checks,
            policy=policy,
        )
