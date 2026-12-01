import pytest

from php2sfscan.evidence import EvidenceValidationEngine
from php2sfscan.models import CDNResult, Evidence, WAFResult


def evidence(vuln_id: str = "CVE-2026-109618", **kwargs) -> Evidence:
    base = dict(
        vuln_id=vuln_id,
        target="https://example.com/",
        endpoint="https://example.com/",
        detection_method="unit-test",
        response_status=200,
    )
    base.update(kwargs)
    return Evidence(**base)


def validate(ev: Evidence):
    return EvidenceValidationEngine().validate(ev)


def php_reflection(**overrides):
    reflection = {
        "live_element_marker": True,
        "control_reflected": False,
        "content_type_html": True,
        "successes": 2,
        "attempts": 2,
        "payload_escaped": False,
    }
    reflection.update(overrides)
    return reflection


def test_unknown_vulnerability_is_never_confirmed():
    ev = evidence(
        "CVE-9999-99999",
        behavioral=True,
        control_ok=True,
        extra={"claimed_verdict": "CONFIRMED_VULNERABLE"},
    )
    decision = validate(ev)
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.policy == "unregistered"


def test_detector_supplied_verdict_is_ignored():
    ev = evidence(extra={"claimed_verdict": "CONFIRMED_VULNERABLE", "override": "HIGH"})
    decision = validate(ev)
    assert decision.verdict == "INCONCLUSIVE"
    check = {item["check"]: item for item in decision.checks}
    assert check["detector_claim_ignored"]["passed"] is True
    assert "claimed_verdict" in check["detector_claim_ignored"]["detail"]


def test_generic_http_500_is_inconclusive():
    decision = validate(evidence(response_status=500, observed=["HTTP 500"]))
    assert decision.verdict == "INCONCLUSIVE"
    assert any("500" in item for item in decision.limitations)


def test_http_500_is_not_special_when_behavioral():
    decision = validate(
        evidence(
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={"crash_signature": "php_memory_exhausted_unknown"},
        )
    )
    assert decision.verdict == "LIKELY_VULNERABLE"


@pytest.mark.parametrize("flag", ["timeout", "dns_failure", "connection_error"])


def test_network_failures_are_inconclusive(flag):
    decision = validate(evidence(**{flag: True}))
    assert decision.verdict == "INCONCLUSIVE"


def test_incomplete_test_is_inconclusive():
    decision = validate(evidence(test_completed=False))
    assert decision.verdict == "INCONCLUSIVE"


def test_repeated_generic_errors_are_inconclusive():
    decision = validate(evidence(extra={"generic_error_count": 2}))
    assert decision.verdict == "INCONCLUSIVE"


def test_blocked_requires_control_and_reason():
    decision = validate(evidence(blocked=True))
    assert decision.verdict == "INCONCLUSIVE"

    decision = validate(
        evidence(blocked=True, control_ok=True, block_reason="WAF blocked the probe")
    )
    assert decision.verdict == "MITIGATED_OR_BLOCKED"
    assert any("unknown" in item.lower() for item in decision.limitations)


def test_cdn_alone_proves_nothing():
    ev = evidence(cdn=CDNResult(state="DETECTED", provider="Cloudflare"))
    decision = validate(ev)
    assert decision.verdict == "INCONCLUSIVE"


def test_waf_alone_proves_nothing():
    ev = evidence(waf=WAFResult(state="DETECTED", provider="Cloudflare WAF"))
    decision = validate(ev)
    assert decision.verdict == "INCONCLUSIVE"


def test_applicability_negative_is_not_masked_by_cdn():
    ev = evidence(
        cdn=CDNResult(state="DETECTED", provider="Cloudflare"),
        extra={"php_detected": False},
    )
    decision = validate(ev)
    assert decision.verdict == "INCONCLUSIVE"
    assert any("No PHP signal" in item for item in decision.limitations)


def test_absent_prerequisite_is_not_applicable_not_negative():
    ev = evidence(
        cdn=CDNResult(state="DETECTED", provider="Cloudflare"),
        test_completed=False,
        extra={"php_detected": False, "applicability_state": "NOT_APPLICABLE"},
    )
    decision = validate(ev)
    assert decision.verdict == "NOT_APPLICABLE"
    assert any("not executed" in item for item in decision.limitations)


def test_insufficient_technology_evidence_is_inconclusive():
    ev = evidence(
        test_completed=False,
        extra={"php_detected": False, "applicability_state": "INSUFFICIENT_EVIDENCE"},
    )
    decision = validate(ev)
    assert decision.verdict == "INCONCLUSIVE"


def test_version_only_is_potential_not_confirmed():
    decision = validate(
        evidence(version_based=True, version_state="VULNERABLE", version_value="8.3.14")
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"
    assert any("does not establish exploitability" in item for item in decision.limitations)


def test_eol_version_is_potential():
    decision = validate(evidence(version_based=True, version_state="EOL", version_value="7.4.33"))
    assert decision.verdict == "POTENTIALLY_VULNERABLE"


def test_patched_version_is_not_detected():
    decision = validate(
        evidence(version_based=True, version_state="PATCHED", version_value="8.4.27")
    )
    assert decision.verdict == "NOT_DETECTED"
    assert any("not proof of safety" in item for item in decision.limitations)


def test_version_with_distro_backport_is_only_potential():
    decision = validate(
        evidence(
            version_based=True,
            version_state="VULNERABLE",
            extra={"backport_risk": True},
        )
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"
    assert any("backport" in item.lower() for item in decision.limitations)


def test_php_memory_signature_with_control_is_likely():
    decision = validate(
        evidence(
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            version_value="8.3.14",
            extra={"crash_signature": "php_memory_exhausted_unknown"},
        )
    )
    assert decision.verdict == "LIKELY_VULNERABLE"
    assert all(item != "CONFIRMED_VULNERABLE" for item in [decision.verdict])
    assert "RCE was not demonstrated" in decision.rationale
    assert any("exploit chain was attempted" in item for item in decision.limitations)


def test_php_signature_without_control_is_inconclusive():
    decision = validate(
        evidence(
            behavioral=True,
            control_ok=False,
            version_state="VULNERABLE",
            extra={"crash_signature": "php_memory_exhausted_unknown"},
        )
    )
    assert decision.verdict == "INCONCLUSIVE"


def test_php_signature_on_patched_version_is_contradictory():
    decision = validate(
        evidence(
            behavioral=True,
            control_ok=True,
            version_state="PATCHED",
            version_value="8.4.27",
            extra={"crash_signature": "php_memory_exhausted_unknown"},
        )
    )
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.contradictions


def test_php_generic_differential_is_only_potential():
    decision = validate(
        evidence(
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={"crash_signature": "differential_empty_500"},
        )
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"


def test_php_unknown_signature_is_inconclusive():
    decision = validate(
        evidence(
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={"crash_signature": "something-else"},
        )
    )
    assert decision.verdict == "INCONCLUSIVE"


def test_stale_state_without_persistent_worker_capped_at_potential():
    decision = validate(
        evidence(
            "CVE-2026-109619",
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={
                "crash_signature": "php_memory_exhausted_unknown",
                "persistent_worker": False,
            },
        )
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"
    assert any("persistent worker" in item.lower() for item in decision.limitations)


def test_stale_state_with_persistent_worker_can_be_likely():
    decision = validate(
        evidence(
            "CVE-2026-109619",
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={
                "crash_signature": "php_memory_exhausted_unknown",
                "persistent_worker": True,
            },
        )
    )
    assert decision.verdict == "LIKELY_VULNERABLE"


def test_stale_state_with_none_persistent_worker_is_capped():
    decision = validate(
        evidence(
            "CVE-2026-109619",
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={
                "crash_signature": "php_memory_exhausted_unknown",
                "persistent_worker": None,
            },
        )
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"
    assert any("persistence was not established" in item for item in decision.limitations)


def test_stale_state_with_missing_persistent_worker_is_capped():
    decision = validate(
        evidence(
            "CVE-2026-109619",
            behavioral=True,
            control_ok=True,
            version_state="VULNERABLE",
            extra={"crash_signature": "php_memory_exhausted_unknown"},
        )
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"
    assert any("persistence was not established" in item for item in decision.limitations)


def wp_evidence(**kwargs) -> Evidence:
    params = dict(
        vuln_id="CVE-2026-64638",
        behavioral=True,
        control_ok=True,
        version_based=True,
        version_state="VULNERABLE",
        version_value="6.9.4",
        reproducibility="reproducible",
        extra={"reflection": php_reflection()},
    )
    params.update(kwargs)
    return evidence(**params)


def test_wordpress_live_marker_is_confirmed_stage_only():
    decision = validate(wp_evidence())
    assert decision.verdict == "CONFIRMED_VULNERABLE"
    assert any("RCE chain" in item for item in decision.limitations)
    assert any("browser" in item.lower() for item in decision.limitations)


def test_wordpress_requires_control():
    decision = validate(wp_evidence(control_ok=False))
    assert decision.verdict == "INCONCLUSIVE"


def test_wordpress_weak_reflection_is_potential():
    decision = validate(
        wp_evidence(
            extra={
                "reflection": php_reflection(
                    live_element_marker=False,
                    payload_escaped=False,
                    successes=1,
                    attempts=2,
                )
            }
        )
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"


def test_wordpress_control_reflection_is_contradictory():
    decision = validate(
        wp_evidence(extra={"reflection": php_reflection(control_reflected=True)})
    )
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.contradictions


def test_wordpress_single_success_is_likely():
    decision = validate(
        wp_evidence(
            extra={"reflection": php_reflection(successes=1, attempts=2)},
            reproducibility="intermittent",
        )
    )
    assert decision.verdict == "LIKELY_VULNERABLE"
    assert any("reproducibility" in item.lower() for item in decision.limitations)


def test_wordpress_escaped_payload_is_not_detected():
    decision = validate(
        wp_evidence(
            extra={
                "reflection": php_reflection(
                    live_element_marker=False,
                    payload_escaped=True,
                    successes=0,
                    attempts=2,
                )
            }
        )
    )
    assert decision.verdict == "NOT_DETECTED"


def test_wordpress_html_content_type_required():
    decision = validate(
        wp_evidence(extra={"reflection": php_reflection(content_type_html=False)})
    )
    assert decision.verdict == "INCONCLUSIVE"


def test_wordpress_patched_but_live_is_contradictory_likely():
    decision = validate(
        wp_evidence(version_state="PATCHED", version_value="7.0.3")
    )
    assert decision.verdict == "LIKELY_VULNERABLE"
    assert decision.contradictions


def test_wordpress_version_only_is_potential():
    decision = validate(
        wp_evidence(behavioral=False, extra={"reflection": {}})
    )
    assert decision.verdict == "POTENTIALLY_VULNERABLE"


def test_wordpress_patched_version_only_is_not_detected():
    decision = validate(
        wp_evidence(
            behavioral=False,
            version_state="PATCHED",
            version_value="7.0.3",
            extra={"reflection": {}},
        )
    )
    assert decision.verdict == "NOT_DETECTED"


def test_wordpress_no_signal_is_inconclusive_when_detector_ran():
    decision = validate(
        evidence(
            "CVE-2026-64638",
            behavioral=False,
            version_based=False,
            extra={"wordpress_detected": False},
        )
    )
    assert decision.verdict == "INCONCLUSIVE"


def test_confidence_is_derived_by_engine():
    confirmed = validate(wp_evidence())
    potential = validate(
        evidence(version_based=True, version_state="VULNERABLE")
    )
    assert confirmed.confidence == "HIGH"
    assert potential.confidence == "LOW"
    assert confirmed.confidence_score > potential.confidence_score
