// Package validate is the sole verdict authority. Detectors submit evidence;
// only this package may assign a verdict.
package validate

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/knowledge"
	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

const commonNotDetectedNote = "NOT_DETECTED means the implemented test did not observe its criteria; it is not proof of safety."

func confidenceFor(verdict string) (string, float64) {
	switch verdict {
	case "CONFIRMED_VULNERABLE":
		return "HIGH", 0.9
	case "LIKELY_VULNERABLE":
		return "MEDIUM", 0.72
	case "POTENTIALLY_VULNERABLE":
		return "LOW", 0.45
	case "NOT_DETECTED":
		return "LOW", 0.2
	case "INCONCLUSIVE":
		return "UNKNOWN", 0.18
	case "MITIGATED_OR_BLOCKED":
		return "LOW", 0.35
	case "NOT_APPLICABLE":
		return "UNKNOWN", 0.1
	default:
		return "UNKNOWN", 0.1
	}
}

type checker struct {
	checks []model.Check
}

func (c *checker) add(name string, passed bool, detail string) {
	c.checks = append(c.checks, model.Check{Check: name, Passed: passed, Detail: detail})
}

func (c *checker) has(name string) bool {
	for _, check := range c.checks {
		if check.Check == name {
			return true
		}
	}
	return false
}

// Engine validates evidence against registered policies.
type Engine struct{}

// Validate assigns a verdict for one piece of evidence.
func (e *Engine) Validate(ev *model.Evidence) model.ValidationDecision {
	if ev.Extra == nil {
		ev.Extra = map[string]any{}
	}
	if ev.Limitations == nil {
		ev.Limitations = []string{}
	}
	if ev.Contradictions == nil {
		ev.Contradictions = []string{}
	}
	limitations := append([]string{}, ev.Limitations...)
	contradictions := append([]string{}, ev.Contradictions...)
	c := &checker{}

	ignored := ""
	for _, key := range []string{"claimed_verdict", "verdict", "override", "force_verdict"} {
		if value, found := ev.Extra[key]; found {
			ignored = fmt.Sprintf("%s=%v", key, value)
			break
		}
	}
	detail := ignored
	if detail == "" {
		detail = "no detector-supplied verdict used"
	}
	c.add("detector_claim_ignored", true, detail)

	info, err := knowledge.Get(ev.VulnID)
	if err != nil {
		c.add("registered_policy", false, fmt.Sprintf("no policy for %q", ev.VulnID))
		limitations = append(limitations, "No validation policy is registered for this vulnerability identifier.")
		return decision(ev, "INCONCLUSIVE", "unregistered vulnerability ID; confirmation refused",
			limitations, contradictions, c.checks, "unregistered")
	}

	switch {
	case ev.DNSFailure:
		c.add("dns_available", false, "DNS resolution failed")
		limitations = append(limitations, "DNS failure is not a vulnerability.")
		return decision(ev, "INCONCLUSIVE", "DNS resolution failed; no vulnerability conclusion is possible",
			limitations, contradictions, c.checks, info.Policy)
	case ev.Timeout:
		c.add("request_completed", false, "request timed out")
		limitations = append(limitations, "A timeout is not a vulnerability.")
		return decision(ev, "INCONCLUSIVE", "request timed out; evidence is incomplete",
			limitations, contradictions, c.checks, info.Policy)
	case ev.ConnectionError:
		c.add("request_completed", false, "connection error")
		limitations = append(limitations, "A connection reset/refusal is not a vulnerability.")
		return decision(ev, "INCONCLUSIVE", "connection error; evidence is incomplete",
			limitations, contradictions, c.checks, info.Policy)
	}

	if ev.Blocked {
		if !(ev.ControlOK && ev.BlockReason != "") {
			c.add("block_evidence", false, "blocked flag lacked a successful control and a reason")
			limitations = append(limitations, "A blocking verdict requires a successful control request and an explicit reason.")
			return decision(ev, "INCONCLUSIVE", "blocked claim was not substantiated by a control/test differential",
				limitations, contradictions, c.checks, info.Policy)
		}
		c.add("block_evidence", true, ev.BlockReason)
		limitations = append(limitations,
			"MITIGATED_OR_BLOCKED reflects security-control interference only; origin vulnerability status is unknown.")
		return decision(ev, "MITIGATED_OR_BLOCKED", ev.BlockReason,
			limitations, contradictions, c.checks, info.Policy)
	}

	applicability := strings.ToUpper(stringValue(ev.Extra["applicability_state"]))
	if applicability == "INSUFFICIENT_EVIDENCE" {
		c.add("technology_applicable", false, "technology evidence was insufficient")
		limitations = append(limitations,
			"Technology detection was inconclusive, so the vulnerability-specific test was not executed.")
		return decision(ev, "INCONCLUSIVE", "insufficient technology evidence; the test was not executed",
			limitations, contradictions, c.checks, info.Policy)
	}
	if applicability == "NOT_APPLICABLE" || applicability == "NOT_DETECTED" {
		c.add("prerequisite_present", false, "required technology was not detected")
		limitations = append(limitations,
			"The prerequisite technology was not established, so the vulnerability-specific test was not executed.")
		limitations = append(limitations, commonNotDetectedNote)
		return decision(ev, "NOT_APPLICABLE", "the prerequisite technology was not detected; the test was not applicable",
			limitations, contradictions, c.checks, info.Policy)
	}

	if !ev.TestCompleted {
		c.add("test_completed", false, "detector reported an incomplete test")
		limitations = append(limitations, "The test did not complete; no verdict is supported.")
		return decision(ev, "INCONCLUSIVE", "test did not complete",
			limitations, contradictions, c.checks, info.Policy)
	}

	if ev.ResponseStatus != nil && *ev.ResponseStatus == 500 && !ev.Behavioral {
		c.add("http_500_insufficient", true, "HTTP 500 without behavioral evidence")
		limitations = append(limitations, "HTTP 500 alone is not a vulnerability.")
		return decision(ev, "INCONCLUSIVE", "HTTP 500 alone is insufficient",
			limitations, contradictions, c.checks, info.Policy)
	}

	generic := intValue(ev.Extra["generic_error_count"])
	if generic >= 2 && !ev.Behavioral {
		c.add("repeated_errors_insufficient", true, fmt.Sprintf("%d generic errors", generic))
		limitations = append(limitations, "Repeated generic errors are not proof of this vulnerability.")
		return decision(ev, "INCONCLUSIVE", "repeated generic errors without specific evidence",
			limitations, contradictions, c.checks, info.Policy)
	}

	applicabilityNegative := boolValue(ev.Extra["php_detected"]) == "false" ||
		boolValue(ev.Extra["wordpress_detected"]) == "false"
	if ev.CDN != nil && !ev.VersionBased && !ev.Behavioral && !applicabilityNegative {
		if ev.CDN.State == "DETECTED" || ev.CDN.State == "SUSPECTED" {
			c.add("infrastructure_not_vuln_evidence", true, "CDN state "+ev.CDN.State)
			limitations = append(limitations, "A CDN/WAF response alone is not vulnerability evidence.")
			return decision(ev, "INCONCLUSIVE", "CDN/WAF context alone is insufficient",
				limitations, contradictions, c.checks, info.Policy)
		}
	}

	if ev.VersionBased && !ev.Behavioral && ev.VersionState == "PATCHED" {
		c.add("version_only_not_confirmed", true, "version reports patched")
		limitations = append(limitations, commonNotDetectedNote)
		return decision(ev, "NOT_DETECTED", "version evidence indicates a fixed release; no behavioral signal",
			limitations, contradictions, c.checks, info.Policy)
	}

	if ev.VersionBased && !ev.Behavioral && ev.VersionState == "UNKNOWN" {
		c.add("version_evidence_complete", false, "version state unknown")
		limitations = append(limitations, "The affected version/branch could not be established.")
		return decision(ev, "INCONCLUSIVE", "version evidence is incomplete",
			limitations, contradictions, c.checks, info.Policy)
	}

	switch info.Policy {
	case "php_oom":
		return validatePHP(ev, limitations, contradictions, c, "CVE-2026-109618", "php_oom")
	case "php_stale_state":
		decided := validatePHP(ev, limitations, contradictions, c, "CVE-2026-109619", "php_stale_state")
		if decided.Verdict == "LIKELY_VULNERABLE" && boolValue(ev.Extra["persistent_worker"]) != "true" {
			decided.Limitations = append(decided.Limitations,
				"CVE-2026-109619 requires a persistent worker SAPI; persistence was not established.")
			decided.Limitations = append(decided.Limitations,
				"A worker crash alone does not demonstrate stale global state reuse.")
			return decision(ev, "POTENTIALLY_VULNERABLE",
				"behavioral signal is compatible with worker instability, but persistent-worker stale-state reuse was not established",
				decided.Limitations, decided.Contradictions, c.checks, "php_stale_state")
		}
		return decided
	case "wordpress_xss":
		return validateWordPressXSS(ev, limitations, contradictions, c)
	default:
		c.add("registered_policy", false, fmt.Sprintf("policy handler %q missing", info.Policy))
		return decision(ev, "INCONCLUSIVE", "validation policy handler missing",
			limitations, contradictions, c.checks, info.Policy)
	}
}

func validatePHP(ev *model.Evidence, limitations, contradictions []string,
	c *checker, cve, policy string) model.ValidationDecision {
	versionState := ev.VersionState
	backportRisk := boolValue(ev.Extra["backport_risk"]) == "true"

	if ev.Behavioral {
		signature := stringValue(ev.Extra["crash_signature"])
		c.add("control_request", ev.ControlOK, "a successful control request is required")
		if !ev.ControlOK {
			limitations = append(limitations, "No successful control request; differential evidence cannot be interpreted.")
			return decision(ev, "INCONCLUSIVE", "behavioral signal lacked a successful control",
				limitations, contradictions, c.checks, policy)
		}
		if versionState == "NOT_AFFECTED" {
			contradiction := "The disclosed PHP version is below this CVE's affected range, but a generic worker/memory differential was observed; the signal is not CVE-specific."
			ev.Contradictions = append(ev.Contradictions, contradiction)
			contradictions = append(contradictions, contradiction)
			c.add("not_affected_version_contradiction", true, contradiction)
			return decision(ev, "INCONCLUSIVE", "version range and behavioral signal are contradictory",
				limitations, contradictions, c.checks, policy)
		}
		if versionState == "PATCHED" {
			contradiction := "The advertised/known PHP version appears patched, but the active probe produced a worker/memory differential. This can be a memory_limit false positive or a masked origin."
			ev.Contradictions = append(ev.Contradictions, contradiction)
			contradictions = append(contradictions, contradiction)
			c.add("patched_version_contradiction", true, contradiction)
			limitations = append(limitations,
				"Assetnote documents false positives when a multipart probe exceeds memory_limit even on patched PHP.")
			return decision(ev, "INCONCLUSIVE", "contradictory version and behavioral evidence",
				limitations, contradictions, c.checks, policy)
		}
		if signature == "php_memory_exhausted_unknown" {
			c.add("specific_oom_signature", true, signature)
			limitations = append(limitations,
				"A PHP memory-exhaustion signature can be induced by request size on a correctly patched host; it is a precondition observation, not proof of RCE.")
			limitations = append(limitations, "No code execution, heap shaping, or exploit chain was attempted.")
			return decision(ev, "LIKELY_VULNERABLE",
				"opt-in bounded probe produced the vulnerability-specific memory-exhaustion differential with a successful control; RCE was not demonstrated",
				limitations, contradictions, c.checks, policy)
		}
		if signature == "differential_empty_500" || signature == "differential_empty_200" || signature == "fpm_worker_failure" {
			c.add("generic_worker_differential", true, signature)
			limitations = append(limitations,
				"An empty/differential response or 5xx can be caused by load, memory limits, proxies or restarts; it is not vulnerability-specific.")
			return decision(ev, "POTENTIALLY_VULNERABLE",
				"generic worker differential observed, but it is not specific enough for a strong conclusion",
				limitations, contradictions, c.checks, policy)
		}
		c.add("behavioral_signature", false, "no recognized vulnerability-specific signature")
		return decision(ev, "INCONCLUSIVE", "behavioral claim lacked a recognized signature",
			limitations, contradictions, c.checks, policy)
	}

	if ev.VersionBased {
		c.add("version_evidence", versionState != "UNKNOWN", "version_state="+versionState)
		switch versionState {
		case "NOT_AFFECTED":
			limitations = append(limitations, "The observed version is outside this CVE's affected range.")
			limitations = append(limitations, commonNotDetectedNote)
			return decision(ev, "NOT_DETECTED", "the disclosed version is below this CVE's first affected release",
				limitations, contradictions, c.checks, policy)
		case "VULNERABLE", "EOL":
			if backportRisk {
				limitations = append(limitations,
					"A distribution marker is present; a vendor backport may have fixed the issue without a version bump.")
				return decision(ev, "POTENTIALLY_VULNERABLE",
					"affected-looking version with a possible distribution backport; behavioral verification absent",
					limitations, contradictions, c.checks, policy)
			}
			limitations = append(limitations,
				"A version banner alone does not establish exploitability; no behavioral verification was performed.")
			return decision(ev, "POTENTIALLY_VULNERABLE",
				fmt.Sprintf("version evidence is consistent with the affected range (%s), but no behavioral verification was performed", versionState),
				limitations, contradictions, c.checks, policy)
		case "PATCHED":
			limitations = append(limitations, commonNotDetectedNote)
			return decision(ev, "NOT_DETECTED", "version evidence indicates a fixed release",
				limitations, contradictions, c.checks, policy)
		default:
			return decision(ev, "INCONCLUSIVE", "version state could not be established",
				limitations, contradictions, c.checks, policy)
		}
	}

	if boolValue(ev.Extra["php_detected"]) == "false" {
		limitations = append(limitations, "No PHP signal was observed on the tested surface.")
		limitations = append(limitations, commonNotDetectedNote)
		return decision(ev, "INCONCLUSIVE", "the detector ran without a PHP signal or version evidence",
			limitations, contradictions, c.checks, policy)
	}
	return decision(ev, "INCONCLUSIVE", "no version or behavioral evidence was supplied",
		limitations, contradictions, c.checks, policy)
}

func validateWordPressXSS(ev *model.Evidence, limitations, contradictions []string,
	c *checker) model.ValidationDecision {
	policy := "wordpress_xss"
	reflection := mapValue(ev.Extra["reflection"])
	versionState := ev.VersionState

	if ev.Behavioral {
		liveMarker := boolValue(reflection["live_element_marker"]) == "true"
		controlReflected := boolValue(reflection["control_reflected"]) == "true"
		html := boolValue(reflection["content_type_html"]) == "true"
		successes := intValue(reflection["successes"])
		attempts := intValue(reflection["attempts"])
		escaped := boolValue(reflection["payload_escaped"]) == "true"

		c.add("control_request", ev.ControlOK, "benign control request")
		c.add("live_element_marker", liveMarker, "exact parser-differential marker")
		c.add("control_not_reflected", !controlReflected, "benign username is not reflected the same way")
		c.add("html_content_type", html, "response is text/html")
		c.add("reproducibility", successes >= 2 && attempts >= 2,
			fmt.Sprintf("%d/%d successful probes", successes, attempts))
		c.add("payload_not_escaped", !escaped, "live element is not entity-escaped")

		if !ev.ControlOK {
			limitations = append(limitations, "No successful benign control; reflection specificity cannot be established.")
			return decision(ev, "INCONCLUSIVE", "behavioral signal lacked a successful control",
				limitations, contradictions, c.checks, policy)
		}
		if escaped && !liveMarker {
			limitations = append(limitations, "The payload appears entity-escaped; the live-element condition was not met.")
			if boolValue(ev.Extra["wordpress_detected"]) == "false" && versionState == "UNKNOWN" {
				limitations = append(limitations,
					"WordPress itself was not established on the tested surface; the escaped response is not a negative result for an unidentified application.")
				limitations = append(limitations, commonNotDetectedNote)
				return decision(ev, "INCONCLUSIVE", "the forced detector received an escaped response but did not identify WordPress",
					limitations, contradictions, c.checks, policy)
			}
			limitations = append(limitations, commonNotDetectedNote)
			return decision(ev, "NOT_DETECTED", "payload was escaped or normalized",
				limitations, contradictions, c.checks, policy)
		}
		if !liveMarker {
			if versionState == "VULNERABLE" || versionState == "EOL" {
				limitations = append(limitations,
					"Only weak reflection/substring evidence was observed, not the exact live-element parser differential.")
				return decision(ev, "POTENTIALLY_VULNERABLE",
					"affected version plus weak reflection evidence; the live-element condition was not established",
					limitations, contradictions, c.checks, policy)
			}
			limitations = append(limitations, "The exact parser-differential live-element marker was not observed.")
			return decision(ev, "INCONCLUSIVE", "reflection evidence was not specific enough",
				limitations, contradictions, c.checks, policy)
		}
		if controlReflected {
			contradiction := "The benign control was reflected in the same way as the payload, so the marker is not payload-specific."
			ev.Contradictions = append(ev.Contradictions, contradiction)
			contradictions = append(contradictions, contradiction)
			return decision(ev, "INCONCLUSIVE", contradiction, limitations, contradictions, c.checks, policy)
		}
		if !html {
			limitations = append(limitations, "The login response was not clearly text/html, so browser execution is not supported.")
			return decision(ev, "INCONCLUSIVE", "HTML content type was not established",
				limitations, contradictions, c.checks, policy)
		}
		if successes < 2 || attempts < 2 {
			limitations = append(limitations, "Only one successful observation; reproducibility was not established.")
			return decision(ev, "LIKELY_VULNERABLE",
				"live-element reflection observed, but reproducibility was not established",
				limitations, contradictions, c.checks, policy)
		}
		if versionState == "PATCHED" {
			contradiction := "The generator/version evidence says patched, but the live parser-differential marker was reproduced. The version banner may be stale or spoofed."
			ev.Contradictions = append(ev.Contradictions, contradiction)
			contradictions = append(contradictions, contradiction)
			limitations = append(limitations, contradiction)
			return decision(ev, "LIKELY_VULNERABLE",
				"live-element reflection reproduced, but it contradicts the advertised patched version",
				limitations, contradictions, c.checks, policy)
		}
		limitations = append(limitations,
			"The reflected XSS stage is confirmed behaviorally. Browser JavaScript execution and the downstream XSS2Shell RCE chain were NOT tested; no admin victim, OAuth flow, plugin upload or shell exists.")
		limitations = append(limitations,
			"An XSS perspective (script execution in a browser) was not exercised by this HTTP-only scanner.")
		return decision(ev, "CONFIRMED_VULNERABLE",
			"benign control plus two reproduced parser-differential responses containing a live element with an HTML content type",
			limitations, contradictions, c.checks, policy)
	}

	if ev.VersionBased {
		c.add("version_evidence", versionState != "UNKNOWN", "version_state="+versionState)
		switch versionState {
		case "VULNERABLE", "EOL":
			limitations = append(limitations,
				"A WordPress version banner or generator tag is not proof of the XSS; the login endpoint was not confirmed vulnerable.")
			return decision(ev, "POTENTIALLY_VULNERABLE",
				"WordPress version is in the affected range, but no behavioral reflection was observed",
				limitations, contradictions, c.checks, policy)
		case "PATCHED":
			limitations = append(limitations, commonNotDetectedNote)
			return decision(ev, "NOT_DETECTED", "WordPress version indicates a fixed release and no reflection was observed",
				limitations, contradictions, c.checks, policy)
		default:
			return decision(ev, "INCONCLUSIVE", "WordPress version could not be established",
				limitations, contradictions, c.checks, policy)
		}
	}

	if boolValue(ev.Extra["wordpress_detected"]) == "false" {
		limitations = append(limitations, "No WordPress signal was observed on the tested surface.")
		limitations = append(limitations, commonNotDetectedNote)
		return decision(ev, "INCONCLUSIVE", "the detector ran without a WordPress signal or version evidence",
			limitations, contradictions, c.checks, policy)
	}
	return decision(ev, "INCONCLUSIVE", "no version or behavioral evidence was supplied",
		limitations, contradictions, c.checks, policy)
}

func decision(ev *model.Evidence, verdict, rationale string, limitations, contradictions []string,
	checks []model.Check, policy string) model.ValidationDecision {
	valid := false
	for _, item := range model.Verdicts {
		if item == verdict {
			valid = true
			break
		}
	}
	if !valid {
		verdict = "INCONCLUSIVE"
	}
	confidence, score := confidenceFor(verdict)
	return model.ValidationDecision{
		VulnID:          ev.VulnID,
		Verdict:         verdict,
		Confidence:      confidence,
		ConfidenceScore: score,
		Rationale:       rationale,
		Limitations:     unique(limitations),
		Contradictions:  unique(contradictions),
		Checks:          checks,
		Policy:          policy,
		DecidedAt:       model.Now(),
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

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func boolValue(value any) string {
	if value == nil {
		return "unknown"
	}
	switch typed := value.(type) {
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case string:
		return strings.ToLower(typed)
	default:
		return "unknown"
	}
}

func intValue(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	case string:
		parsed, err := strconv.Atoi(typed)
		if err == nil {
			return parsed
		}
	}
	return 0
}

func mapValue(value any) map[string]any {
	if typed, ok := value.(map[string]any); ok {
		return typed
	}
	return map[string]any{}
}
