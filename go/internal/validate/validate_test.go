package validate

import (
	"testing"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

func baseEvidence(vulnID string) *model.Evidence {
	return &model.Evidence{
		VulnID:         vulnID,
		Target:         "https://example.test/",
		TestCompleted:  true,
		Observed:       []string{},
		Expected:       []string{},
		Limitations:    []string{},
		Contradictions: []string{},
		Extra:          map[string]any{},
	}
}

func TestWordPressXSSConfirmedOnlyWithFullDifferential(t *testing.T) {
	ev := baseEvidence("CVE-2026-64638")
	ev.Behavioral = true
	ev.VersionBased = true
	ev.VersionState = "VULNERABLE"
	ev.ControlOK = true
	ev.Extra["wordpress_detected"] = true
	ev.Extra["reflection"] = map[string]any{
		"live_element_marker": true,
		"control_reflected":   false,
		"content_type_html":   true,
		"successes":           2,
		"attempts":            2,
		"payload_escaped":     false,
	}
	decided := (&Engine{}).Validate(ev)
	if decided.Verdict != "CONFIRMED_VULNERABLE" {
		t.Fatalf("expected CONFIRMED_VULNERABLE, got %s (%s)", decided.Verdict, decided.Rationale)
	}
	if decided.Confidence != "HIGH" {
		t.Fatalf("expected HIGH confidence, got %s", decided.Confidence)
	}
}

func TestWordPressXSSNotConfirmedWithoutControl(t *testing.T) {
	ev := baseEvidence("CVE-2026-64638")
	ev.Behavioral = true
	ev.ControlOK = false
	ev.Extra["reflection"] = map[string]any{
		"live_element_marker": true, "successes": 2, "attempts": 2, "content_type_html": true,
	}
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "INCONCLUSIVE" {
		t.Fatalf("expected INCONCLUSIVE without a control, got %s", decided.Verdict)
	}
}

func TestWordPressXSSPatchedVersionWithReflectionIsOnlyLikely(t *testing.T) {
	ev := baseEvidence("CVE-2026-64638")
	ev.Behavioral = true
	ev.VersionBased = true
	ev.VersionState = "PATCHED"
	ev.ControlOK = true
	ev.Extra["reflection"] = map[string]any{
		"live_element_marker": true, "control_reflected": false,
		"content_type_html": true, "successes": 2, "attempts": 2,
	}
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "LIKELY_VULNERABLE" {
		t.Fatalf("expected LIKELY_VULNERABLE for a patched banner, got %s", decided.Verdict)
	}
}

func TestPHPVersionOnlyIsPotential(t *testing.T) {
	ev := baseEvidence("CVE-2026-109618")
	ev.VersionBased = true
	ev.VersionState = "VULNERABLE"
	ev.Extra["php_detected"] = true
	decided := (&Engine{}).Validate(ev)
	if decided.Verdict != "POTENTIALLY_VULNERABLE" {
		t.Fatalf("expected POTENTIALLY_VULNERABLE, got %s", decided.Verdict)
	}
}

func TestPHPBackportRiskIsAlsoPotential(t *testing.T) {
	ev := baseEvidence("CVE-2026-109618")
	ev.VersionBased = true
	ev.VersionState = "VULNERABLE"
	ev.Extra["php_detected"] = true
	ev.Extra["backport_risk"] = true
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "POTENTIALLY_VULNERABLE" {
		t.Fatalf("expected POTENTIALLY_VULNERABLE, got %s", decided.Verdict)
	}
}

func TestPHPProbeOOMIsCappedAtLikely(t *testing.T) {
	ev := baseEvidence("CVE-2026-109618")
	ev.Behavioral = true
	ev.ControlOK = true
	ev.VersionBased = true
	ev.VersionState = "VULNERABLE"
	ev.Extra["php_detected"] = true
	ev.Extra["crash_signature"] = "php_memory_exhausted_unknown"
	decided := (&Engine{}).Validate(ev)
	if decided.Verdict != "LIKELY_VULNERABLE" {
		t.Fatalf("expected LIKELY_VULNERABLE, got %s", decided.Verdict)
	}
}

func TestStaleStateWithoutPersistentWorkerIsDowngraded(t *testing.T) {
	ev := baseEvidence("CVE-2026-109619")
	ev.Behavioral = true
	ev.ControlOK = true
	ev.VersionBased = true
	ev.VersionState = "VULNERABLE"
	ev.Extra["php_detected"] = true
	ev.Extra["crash_signature"] = "php_memory_exhausted_unknown"
	ev.Extra["persistent_worker"] = nil
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "POTENTIALLY_VULNERABLE" {
		t.Fatalf("expected POTENTIALLY_VULNERABLE, got %s", decided.Verdict)
	}
}

func TestNetworkFailureIsInconclusive(t *testing.T) {
	cases := []func(*model.Evidence){
		func(ev *model.Evidence) { ev.DNSFailure = true },
		func(ev *model.Evidence) { ev.Timeout = true },
		func(ev *model.Evidence) { ev.ConnectionError = true },
	}
	for _, set := range cases {
		ev := baseEvidence("CVE-2026-64638")
		set(ev)
		if decided := (&Engine{}).Validate(ev); decided.Verdict != "INCONCLUSIVE" {
			t.Fatalf("expected INCONCLUSIVE for a network failure, got %s", decided.Verdict)
		}
	}
}

func TestBlockRequiresSubstantiation(t *testing.T) {
	ev := baseEvidence("CVE-2026-64638")
	ev.Blocked = true
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "INCONCLUSIVE" {
		t.Fatalf("expected INCONCLUSIVE for an unsubstantiated block, got %s", decided.Verdict)
	}
	ev.ControlOK = true
	ev.BlockReason = "control succeeded but the probe received HTTP 403"
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "MITIGATED_OR_BLOCKED" {
		t.Fatalf("expected MITIGATED_OR_BLOCKED, got %s", decided.Verdict)
	}
}

func TestUnknownVulnerabilityIsRefused(t *testing.T) {
	ev := baseEvidence("CVE-9999-0001")
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "INCONCLUSIVE" {
		t.Fatalf("expected INCONCLUSIVE for an unregistered ID, got %s", decided.Verdict)
	}
}

func TestDetectorSuppliedVerdictIsIgnored(t *testing.T) {
	ev := baseEvidence("CVE-2026-109618")
	ev.VersionBased = true
	ev.VersionState = "PATCHED"
	ev.Extra["php_detected"] = true
	ev.Extra["claimed_verdict"] = "CONFIRMED_VULNERABLE"
	decided := (&Engine{}).Validate(ev)
	if decided.Verdict != "NOT_DETECTED" {
		t.Fatalf("expected NOT_DETECTED, got %s", decided.Verdict)
	}
	found := false
	for _, check := range decided.Checks {
		if check.Check == "detector_claim_ignored" && check.Passed {
			found = true
		}
	}
	if !found {
		t.Fatal("expected the detector_claim_ignored check")
	}
}

func TestGenericHTTP500IsInsufficient(t *testing.T) {
	ev := baseEvidence("CVE-2026-109618")
	status := 500
	ev.ResponseStatus = &status
	ev.Extra["php_detected"] = true
	if decided := (&Engine{}).Validate(ev); decided.Verdict != "INCONCLUSIVE" {
		t.Fatalf("expected INCONCLUSIVE for a bare HTTP 500, got %s", decided.Verdict)
	}
}
