// Package findings assembles the user-facing finding from evidence and a decision.
package findings

import (
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/httpx"
	"github.com/hunt0x110/php2sfscan/go/internal/knowledge"
	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

var nextSteps = map[string][]string{
	"php_oom": {
		"Reproduce the OOM path on an owned lab build of the disclosed PHP version with request tracing.",
		"Confirm the effective patch level from the vendor changelog, not only from the version banner.",
		"Do not attempt heap shaping or code execution against systems you do not own.",
	},
	"php_stale_state": {
		"Establish the real SAPI and worker model from the origin side (phpinfo, FPM pool config).",
		"Confirm the effective patch level from the vendor changelog, not only from the version banner.",
		"Treat worker instability as a precondition observation, never as code execution.",
	},
	"wordpress_xss": {
		"Update core to the fixed release for the maintained branch and re-run the scanner.",
		"Reproduce the reflection manually in a browser only on a system you are authorized to test.",
		"Treat the documented XSS2Shell RCE stages as unverified; they require an administrator and social engineering.",
	},
}

func requirementState(ev *model.Evidence, key string) (string, string) {
	extra := ev.Extra
	if extra == nil {
		extra = map[string]any{}
	}
	reflection := mapOf(extra["reflection"])
	signature := stringOf(extra["crash_signature"])
	cdnState := "UNKNOWN"
	if ev.CDN != nil {
		cdnState = ev.CDN.State
	}
	switch key {
	case "php_affected_version", "wordpress_affected_version":
		switch ev.VersionState {
		case "VULNERABLE", "EOL":
			return "MET", "the disclosed version is classified " + ev.VersionState
		case "PATCHED":
			return "NOT_MET", "the disclosed version is at or above the fixed release"
		case "NOT_AFFECTED":
			return "NOT_MET", "the disclosed version is below the first affected release"
		}
		return "NOT_VERIFIED", "the installed version could not be established"
	case "oom_reachable":
		if signature == "php_memory_exhausted_unknown" {
			return "MET", "the bounded probe produced the memory-exhaustion differential after a successful control"
		}
		if signature != "" {
			return "PARTIAL", "only a generic worker differential was observed (" + signature + ")"
		}
		return "NOT_VERIFIED", "no behavioral OOM differential was produced"
	case "persistent_worker":
		switch truthOf(extra["persistent_worker"]) {
		case "true":
			return "MET", "the disclosed SAPI reuses worker state"
		case "false":
			return "NOT_MET", "the disclosed SAPI handles a single request per process"
		}
		return "NOT_VERIFIED", "no explicit persistent-worker SAPI evidence was observed"
	case "stale_state_sequence":
		return "NOT_VERIFIED", "multi-request stale-state shaping is an exploitation step this scanner does not perform"
	case "heap_shaping":
		return "NOT_VERIFIED", "heap/request shaping is an exploitation step this scanner does not perform"
	case "no_intermediary_block":
		if ev.Blocked {
			return "NOT_MET", "a security control interfered with the relevant request"
		}
		if cdnState == "DETECTED" || cdnState == "SUSPECTED" {
			return "PARTIAL", "the analyzed response may be produced by a " + strings.ToLower(cdnState) + " edge"
		}
		return "MET", "no blocking control was observed on the tested request"
	case "wp_login_reachable":
		if ev.ControlOK {
			return "MET", "the benign control request reached wp-login.php"
		}
		return "NOT_VERIFIED", "the benign control request did not complete"
	case "browser_execution":
		if truthOf(reflection["live_element_marker"]) == "true" {
			return "PARTIAL", "the HTTP response contains a live element; browser JavaScript execution was not exercised"
		}
		return "NOT_VERIFIED", "no live-element reflection was observed"
	case "admin_interaction":
		return "NOT_VERIFIED", "inducing a logged-in administrator is social engineering and is out of scope"
	}
	return "NOT_VERIFIED", ""
}

// Exploitability summarises observed and missing prerequisites.
func Exploitability(ev *model.Evidence, decision model.ValidationDecision, info *knowledge.Info) model.Exploitability {
	requirements := make([]model.ExploitRequirement, 0, len(info.ExploitRequirements))
	for _, item := range info.ExploitRequirements {
		state, detail := requirementState(ev, item.Key)
		requirements = append(requirements, model.ExploitRequirement{
			Key: item.Key, Description: item.Description, State: state, Detail: detail,
		})
	}
	extra := ev.Extra
	if extra == nil {
		extra = map[string]any{}
	}
	reflection := mapOf(extra["reflection"])
	stage := "not_established"
	switch info.Policy {
	case "wordpress_xss":
		switch {
		case decision.Verdict == "CONFIRMED_VULNERABLE" && truthOf(reflection["live_element_marker"]) == "true":
			stage = "reflected_xss"
		case truthOf(reflection["live_element_marker"]) == "true" || truthOf(reflection["payload_marker"]) == "true":
			stage = "reflection_observed"
		case ev.VersionBased:
			stage = "version_only"
		}
	case "php_oom", "php_stale_state":
		switch {
		case stringOf(extra["crash_signature"]) != "":
			stage = "precondition_differential"
		case ev.VersionBased:
			stage = "version_only"
		}
	}

	verified := []string{}
	unverified := []string{}
	met := 0
	for _, item := range requirements {
		switch item.State {
		case "MET":
			met++
			verified = append(verified, item.Description)
		case "PARTIAL", "NOT_VERIFIED":
			unverified = append(unverified, item.Description)
		}
	}
	return model.Exploitability{
		StageReached:      stage,
		RequirementsMet:   met,
		RequirementsTotal: len(requirements),
		Requirements:      requirements,
		VerifiedSteps:     verified,
		UnverifiedSteps:   unverified,
		NextSteps:         nextSteps[info.Policy],
		Note: "This is an exploitability assessment derived from the collected evidence, not an exploit. " +
			"No exploitation step is executed and exploit_chain_verified remains false.",
	}
}

// Build assembles a finding from evidence and its validation decision.
func Build(ev *model.Evidence, decision model.ValidationDecision, synthetic bool) model.Finding {
	info, err := knowledge.Get(ev.VulnID)
	if err != nil {
		info = &knowledge.Info{VulnID: ev.VulnID, Name: ev.VulnID}
	}
	limitations := append([]string{}, decision.Limitations...)
	if synthetic {
		limitations = append([]string{
			"SYNTHETIC LAB FIXTURE — this finding was produced against a local test fixture, not a real target.",
		}, limitations...)
	}

	attackPathType := "theoretical"
	summary := info.AttackPathTheoretical
	switch decision.Verdict {
	case "CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE":
		attackPathType = "inferred"
		summary = info.AttackPathInferred
	case "POTENTIALLY_VULNERABLE":
		if ev.VersionBased {
			attackPathType = "theoretical"
			summary = info.AttackPathTheoretical
		}
	}

	originConfidence := "UNKNOWN"
	originRationale := ""
	if ev.OriginAttribution != nil {
		originConfidence = ev.OriginAttribution.Confidence
		originRationale = ev.OriginAttribution.Rationale
	}

	evidenceType := "unknown"
	switch {
	case ev.Behavioral && ev.VersionBased:
		evidenceType = "behavioral+version"
	case ev.Behavioral:
		evidenceType = "behavioral"
	case ev.VersionBased:
		evidenceType = "version"
	case truthOf(ev.Extra["php_detected"]) == "false" || truthOf(ev.Extra["wordpress_detected"]) == "false":
		evidenceType = "applicability"
	}

	eligible := decision.Verdict == "CONFIRMED_VULNERABLE" ||
		decision.Verdict == "LIKELY_VULNERABLE" ||
		decision.Verdict == "POTENTIALLY_VULNERABLE"
	validationMethod := ""
	if eligible {
		if ev.VulnID == "CVE-2026-64638" {
			validationMethod = "Repeat the benign control and two parser-differential login POSTs on wp-login.php. No authentication, write, plugin upload, shell, or RCE stage."
		} else {
			validationMethod = "Re-fetch the tested HTTP surface and verify the PHP version banner, SAPI and patch classification. No resource-exhaustion probe is resent."
		}
	}

	limitations = append(limitations, info.ChainNote)
	limitations = unique(limitations)

	headers := httpx.RedactHeaders(ev.ResponseHeaders)

	return model.Finding{
		VulnID:                     ev.VulnID,
		Name:                       info.Name,
		AffectedComponent:          info.AffectedComponent,
		Target:                     ev.Target,
		Endpoint:                   ev.Endpoint,
		Verdict:                    decision.Verdict,
		Confidence:                 decision.Confidence,
		ConfidenceScore:            decision.ConfidenceScore,
		DetectionMethod:            ev.DetectionMethod,
		EvidenceType:               evidenceType,
		VersionBased:               ev.VersionBased,
		Behavioral:                 ev.Behavioral,
		Evidence:                   append([]string{}, ev.Observed...),
		ExpectedEvidence:           append([]string{}, ev.Expected...),
		ResponseStatus:             ev.ResponseStatus,
		ResponseHeaders:            headers,
		CDNContext:                 ev.CDN,
		WAFInterference:            ev.WAF,
		OriginAttributionConf:      originConfidence,
		OriginAttributionRationale: originRationale,
		Reproducibility:            ev.Reproducibility,
		Validation:                 decision,
		ValidationRationale:        decision.Rationale,
		Contradictions:             append([]string{}, decision.Contradictions...),
		Limitations:                limitations,
		Remediation:                append([]string{}, info.Remediation...),
		References:                 append([]string{}, info.References...),
		AttackPathType:             attackPathType,
		AttackPathSummary:          summary,
		ExploitChainVerified:       false,
		Exploitability:             Exploitability(ev, decision, info),
		Preconditions:              append([]string{}, info.Preconditions...),
		Impact:                     info.Impact,
		SafeValidation:             info.SafeValidation,
		SafeValidationAvailable:    eligible,
		SafeValidationMethod:       validationMethod,
		PatchedVersion:             strPtrOrNil(info.PatchedVersion),
		Synthetic:                  synthetic,
		Timestamp:                  ev.Timestamp,
	}
}

func unique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, item := range values {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func strPtrOrNil(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func mapOf(value any) map[string]any {
	if typed, ok := value.(map[string]any); ok {
		return typed
	}
	return map[string]any{}
}

func stringOf(value any) string {
	if value == nil {
		return ""
	}
	if typed, ok := value.(string); ok {
		return typed
	}
	return ""
}

func truthOf(value any) string {
	switch typed := value.(type) {
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case string:
		return strings.ToLower(typed)
	}
	return "unknown"
}
