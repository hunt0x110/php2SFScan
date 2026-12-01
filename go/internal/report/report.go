// Package report renders the terminal report and JSON payload.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

// Terminal renders a report for the console.
func Terminal(scan *model.ScanReport, verbose bool) string {
	lines := []string{}
	lines = append(lines, fmt.Sprintf("php2SFScan %s (schema %s)", scan.ToolVersion, scan.SchemaVersion))
	lines = append(lines, "Target: "+sanitize(scan.Target))
	lines = append(lines, fmt.Sprintf("Target kind: %s   Mode: %s", scan.TargetKind, scan.Mode))
	cdnAware := "no"
	if scan.CDNAware {
		cdnAware = "yes"
	}
	lines = append(lines, "CDN-aware: "+cdnAware)
	if scan.Synthetic {
		lines = append(lines, "*** SYNTHETIC LAB FIXTURE — findings below are test data, not real vulnerabilities ***")
	}
	lines = append(lines, "")

	scope := scan.Scope
	lines = append(lines, "Scope:")
	lines = append(lines, fmt.Sprintf("  Authorized attestation: %v", scope["authorized_attestation"]))
	lines = append(lines, "  Resolved addresses: "+joinStrings(stringSlice(scope["resolved_addresses"])))
	if truthy(scope["allow_private"]) {
		lines = append(lines, "  Private-address testing: ENABLED (lab/testing only)")
	}
	if origin := stringOf(scope["origin_ip"]); origin != "" {
		lines = append(lines, "  Explicit origin IP: "+origin)
	}
	lines = append(lines, "")

	infra := scan.Infrastructure
	cdn := mapOf(infra["cdn"])
	waf := mapOf(infra["waf"])
	origin := mapOf(infra["origin_attribution"])
	proxy := mapOf(infra["reverse_proxy"])

	lines = append(lines, "Infrastructure:")
	lines = append(lines, "  CDN: "+defaultString(stringOf(cdn["state"]), "UNKNOWN"))
	lines = append(lines, "  Provider: "+defaultString(stringOf(cdn["provider"]), "unknown"))
	lines = append(lines, "  CDN confidence: "+defaultString(stringOf(cdn["confidence"]), "UNKNOWN"))
	if truthy(cdn["cdn_aware"]) {
		lines = append(lines, "  CDN-aware observations: enabled")
	}
	lines = append(lines, "  WAF: "+defaultString(stringOf(waf["state"]), "UNKNOWN"))
	if provider := stringOf(waf["provider"]); provider != "" {
		lines = append(lines, "  WAF provider: "+provider)
	}
	if truthy(waf["blocked"]) {
		lines = append(lines, "  WAF interference: "+wrap(stringOf(waf["blocked_reason"]), 400))
	}
	proxyState := "not detected"
	if truthy(proxy["detected"]) {
		proxyState = "DETECTED"
	}
	lines = append(lines, "  Reverse proxy: "+proxyState)
	lines = append(lines, "  Origin attribution: "+defaultString(stringOf(origin["confidence"]), "UNKNOWN"))
	if rationale := stringOf(origin["rationale"]); rationale != "" {
		lines = append(lines, "    "+wrap(rationale, 400))
	}
	tlsData := mapOf(infra["tls"])
	httpData := mapOf(infra["http"])
	if errText := stringOf(tlsData["error"]); errText != "" {
		lines = append(lines, "  TLS metadata: FAILED — "+wrap(errText, 400))
	} else if len(tlsData) > 0 {
		state := "certificate metadata unavailable"
		if truthy(tlsData["metadata_complete"]) {
			state = "certificate parsed"
		}
		lines = append(lines, fmt.Sprintf("  TLS metadata: %s; %s; expires=%s",
			defaultString(stringOf(tlsData["version"]), "handshake completed"), state,
			defaultString(stringOf(tlsData["not_after"]), "unknown")))
	}
	if errText := stringOf(httpData["error"]); errText != "" {
		lines = append(lines, "  HTTP discovery: FAILED — "+wrap(errText, 400))
	} else if len(httpData) > 0 {
		redirects := len(anySlice(httpData["redirects"]))
		suffix := ""
		if redirects > 0 {
			suffix = fmt.Sprintf(" (redirects=%d)", redirects)
		}
		lines = append(lines, "  HTTP final endpoint: "+
			defaultString(stringOf(httpData["final_url"]), stringOf(httpData["url"]))+suffix)
	}
	lines = append(lines, "")

	fingerprint := scan.Fingerprint
	php := mapOf(fingerprint["php"])
	wp := mapOf(fingerprint["wordpress"])
	lines = append(lines, "Technology:")
	lines = append(lines, "  PHP: "+describeTechnology(php))
	if marker := stringOf(php["distro_marker"]); marker != "" {
		lines = append(lines, "    Distribution marker: "+marker+" (backport risk)")
	}
	lines = append(lines, "  WordPress: "+describeTechnology(wp))
	lines = append(lines, "")

	lines = append(lines, "Vulnerability findings:")
	if len(scan.Findings) == 0 {
		lines = append(lines, "  [NOT_DETECTED] No vulnerability findings were produced by the implemented tests.")
		lines = append(lines, "  This is not proof that the target is safe.")
	}
	for _, finding := range scan.Findings {
		lines = append(lines, findingLines(finding, verbose)...)
		lines = append(lines, "")
	}

	summary := scan.Summary
	if summary == nil {
		summary = model.Summarize(scan.Findings, scan.Tests)
	}
	counts := mapOf(summary["finding_counts"])
	lines = append(lines, "Summary:")
	for _, verdict := range model.Verdicts {
		lines = append(lines, fmt.Sprintf("  %s: %v", verdict, counts[verdict]))
	}
	lines = append(lines, fmt.Sprintf("  Findings total: %v", summary["findings_total"]))
	stats := scan.RequestStats
	lines = append(lines, fmt.Sprintf(
		"  Requests: attempted=%d, completed=%d, failed=%d, redirects_refused=%d, tls_attempted=%d, tls_failed=%d",
		stats.Attempts, stats.Responses, stats.Failures, stats.RedirectsRefused, stats.TLSAttempts, stats.TLSFailures))
	lines = append(lines, "")

	if scan.SafeValidation != nil {
		safe := scan.SafeValidation
		lines = append(lines, "Safe validation:")
		lines = append(lines, "  Status: "+defaultString(stringOf(safe["status"]), "unavailable"))
		lines = append(lines, fmt.Sprintf("  Requests: %v", safe["requests"]))
		for _, item := range anySlice(safe["results"]) {
			entry := mapOf(item)
			lines = append(lines, fmt.Sprintf("  - [%s] %s: original=%s, fresh=%s",
				stringOf(entry["outcome"]), stringOf(entry["vuln_id"]),
				stringOf(entry["original_verdict"]), stringOf(entry["fresh_verdict"])))
			if rationale := stringOf(entry["rationale"]); rationale != "" {
				lines = append(lines, "    "+wrap(rationale, 500))
			}
		}
		lines = append(lines, "")
	}

	if verbose && len(scan.Tests) > 0 {
		lines = append(lines, "Tests:")
		for _, test := range scan.Tests {
			detail := ""
			if test.Detail != "" {
				detail = " — " + wrap(test.Detail, 300)
			}
			lines = append(lines, fmt.Sprintf("  - %s: %s%s (requests=%d)", test.Name, test.Status, detail, test.Requests))
		}
		lines = append(lines, "")
	}

	if len(scan.Errors) > 0 {
		lines = append(lines, "Errors:")
		for _, item := range scan.Errors {
			lines = append(lines, "  - "+wrap(item, 400))
		}
		lines = append(lines, "")
	}

	lines = append(lines, "Limitations:")
	for _, item := range scan.Limitations {
		lines = append(lines, "  - "+wrap(item, 400))
	}
	lines = append(lines, "")
	lines = append(lines,
		"Verdict note: NOT_DETECTED is not proof of safety. POTENTIALLY_VULNERABLE is not "+
			"confirmation. CONFIRMED_VULNERABLE refers only to the evidenced stage; no complete "+
			"exploit chain is claimed.")
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("php2SFScan by %s — %s", scan.Author, scan.GitHub))
	return strings.Join(lines, "\n")
}

func describeTechnology(data map[string]any) string {
	assessment := stringOf(data["assessment"])
	detected := truthy(data["detected"])
	if detected {
		text := "detected (" + defaultString(stringOf(data["version"]), "version hidden") +
			", source=" + defaultString(stringOf(data["source"]), "unknown")
		if sapi := stringOf(data["sapi"]); sapi != "" {
			text += ", sapi=" + sapi + " (source=" + defaultString(stringOf(data["sapi_source"]), "unknown") +
				", confidence=" + defaultString(stringOf(data["sapi_confidence"]), "UNKNOWN") + ")"
		}
		return text + ")"
	}
	switch assessment {
	case "POSSIBLE":
		return "possible (indicators present but not conclusive)"
	case "INSUFFICIENT_EVIDENCE":
		return "insufficient evidence (response was empty, errored or uninformative)"
	}
	return "not detected"
}

func findingLines(finding model.Finding, verbose bool) []string {
	lines := []string{}
	lines = append(lines, fmt.Sprintf("  [%s] %s — %s", finding.Verdict, sanitize(finding.VulnID), sanitize(finding.Name)))
	lines = append(lines, "    Component: "+sanitize(finding.AffectedComponent))
	if finding.Endpoint != nil {
		lines = append(lines, "    Endpoint: "+sanitize(*finding.Endpoint))
	}
	lines = append(lines, fmt.Sprintf("    Confidence: %s (%.2f)", finding.Confidence, finding.ConfidenceScore))
	lines = append(lines, "    Evidence type: "+finding.EvidenceType)
	lines = append(lines, "    Reproducibility: "+finding.Reproducibility)
	lines = append(lines, "    Origin attribution: "+finding.OriginAttributionConf)
	if finding.Synthetic {
		lines = append(lines, "    SYNTHETIC LAB FINDING — not a real vulnerability")
	}
	lines = append(lines, "    Evidence:")
	for _, item := range finding.Evidence {
		lines = append(lines, "      - "+wrap(item, 400))
	}
	if finding.ValidationRationale != "" {
		lines = append(lines, "    Validation rationale: "+wrap(finding.ValidationRationale, 500))
	}
	if len(finding.Contradictions) > 0 {
		lines = append(lines, "    Contradictions:")
		for _, item := range finding.Contradictions {
			lines = append(lines, "      - "+wrap(item, 400))
		}
	}
	if len(finding.Limitations) > 0 {
		lines = append(lines, "    Limitations:")
		for _, item := range finding.Limitations {
			lines = append(lines, "      - "+wrap(item, 400))
		}
	}
	lines = append(lines, fmt.Sprintf("    Attack path (%s): %s", finding.AttackPathType, wrap(finding.AttackPathSummary, 700)))
	verified := "no"
	if finding.ExploitChainVerified {
		verified = "yes"
	}
	lines = append(lines, "    Exploit chain verified: "+verified)
	lines = append(lines, fmt.Sprintf("    Exploitability stage: %s (%d/%d prerequisites met)",
		finding.Exploitability.StageReached, finding.Exploitability.RequirementsMet,
		finding.Exploitability.RequirementsTotal))
	for _, item := range finding.Exploitability.Requirements {
		lines = append(lines, fmt.Sprintf("      - %s: %s (%s)", item.Key, item.State, wrap(item.Detail, 240)))
	}
	if len(finding.Preconditions) > 0 {
		lines = append(lines, "    Preconditions:")
		for _, item := range finding.Preconditions {
			lines = append(lines, "      - "+wrap(item, 400))
		}
	}
	if finding.Impact != "" {
		lines = append(lines, "    Impact: "+wrap(finding.Impact, 700))
	}
	if len(finding.Remediation) > 0 {
		lines = append(lines, "    Remediation:")
		for _, item := range finding.Remediation {
			lines = append(lines, "      - "+wrap(item, 400))
		}
	}
	if finding.PatchedVersion != nil {
		lines = append(lines, "    Patched version: "+sanitize(*finding.PatchedVersion))
	}
	lines = append(lines, "    Detection method: "+sanitize(finding.DetectionMethod))
	if len(finding.References) > 0 {
		lines = append(lines, "    References:")
		for _, item := range finding.References {
			lines = append(lines, "      - "+sanitize(item))
		}
	}
	if verbose {
		lines = append(lines, "    Validation checks:")
		for _, check := range finding.Validation.Checks {
			mark := "FAIL"
			if check.Passed {
				mark = "PASS"
			}
			suffix := ""
			if check.Detail != "" {
				suffix = " (" + wrap(check.Detail, 300) + ")"
			}
			lines = append(lines, fmt.Sprintf("      - %s: %s%s", check.Check, mark, suffix))
		}
	}
	return lines
}

// JSON renders a single report.
func JSON(scan *model.ScanReport) ([]byte, error) {
	return json.MarshalIndent(scan, "", "  ")
}

// Envelope renders one or many reports.
func Envelope(reports []*model.ScanReport) any {
	if len(reports) == 1 {
		return reports[0]
	}
	return map[string]any{
		"tool":           model.ToolName,
		"schema_version": model.SchemaVersion,
		"tool_version":   model.ToolVersion,
		"report_count":   len(reports),
		"reports":        reports,
	}
}

func sanitize(value string) string {
	out := []rune{}
	for _, ch := range value {
		if ch < ' ' || ch == 0x7f {
			out = append(out, []rune(fmt.Sprintf("\\x%02x", ch))...)
			continue
		}
		out = append(out, ch)
	}
	return string(out)
}

func wrap(value string, limit int) string {
	text := sanitize(value)
	if len(text) <= limit {
		return text
	}
	return text[:limit-3] + "..."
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
	return fmt.Sprintf("%v", value)
}

func truthy(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return typed == "true" || typed == "True"
	}
	return false
}

func anySlice(value any) []any {
	if typed, ok := value.([]any); ok {
		return typed
	}
	return []any{}
}

func stringSlice(value any) []string {
	out := []string{}
	for _, item := range anySlice(value) {
		out = append(out, stringOf(item))
	}
	return out
}

func joinStrings(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	sort.SliceStable(values, func(i, j int) bool { return false })
	return strings.Join(values, ", ")
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
