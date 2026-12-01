package scan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hunt0x110/php2sfscan/go/internal/detect"
	"github.com/hunt0x110/php2sfscan/go/internal/dnsx"
	"github.com/hunt0x110/php2sfscan/go/internal/fingerprint"
	"github.com/hunt0x110/php2sfscan/go/internal/httpx"
	"github.com/hunt0x110/php2sfscan/go/internal/model"
	"github.com/hunt0x110/php2sfscan/go/internal/scope"
	"github.com/hunt0x110/php2sfscan/go/internal/validate"
)

var safeValidationVerdicts = map[string]bool{
	"CONFIRMED_VULNERABLE": true, "LIKELY_VULNERABLE": true, "POTENTIALLY_VULNERABLE": true,
}

// HasSafeValidation reports whether any finding has an available pass.
func HasSafeValidation(reports []*model.ScanReport) bool {
	for _, report := range reports {
		for _, finding := range report.Findings {
			if finding.SafeValidationAvailable && safeValidationVerdicts[finding.Verdict] {
				return true
			}
		}
	}
	return false
}

func classifyOutcome(vulnID, fresh string) string {
	if vulnID == "CVE-2026-109618" || vulnID == "CVE-2026-109619" {
		switch fresh {
		case "NOT_DETECTED":
			return "NOT_REPRODUCED"
		case "MITIGATED_OR_BLOCKED":
			return "BLOCKED"
		case "CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE", "POTENTIALLY_VULNERABLE":
			return "CONSISTENT"
		}
		return "INCONCLUSIVE"
	}
	switch fresh {
	case "CONFIRMED_VULNERABLE", "LIKELY_VULNERABLE":
		return "REPRODUCED"
	case "NOT_DETECTED":
		return "NOT_REPRODUCED"
	case "MITIGATED_OR_BLOCKED":
		return "BLOCKED"
	}
	return "INCONCLUSIVE"
}

// RunSafeValidation re-observes findings without any destructive stage.
func RunSafeValidation(ctx context.Context, reports []*model.ScanReport, opts Options) map[string]any {
	started := model.Now()
	summary := map[string]any{
		"status": "unavailable", "started_at": started, "finished_at": nil,
		"requests": 0, "bytes_sent": 0, "bytes_received": 0,
		"scope_revalidated": false, "results": []any{}, "targets": []any{}, "limitations": []string{},
	}
	eligible := map[*model.ScanReport][]*model.Finding{}
	total := 0
	for _, report := range reports {
		for index := range report.Findings {
			finding := &report.Findings[index]
			if finding.SafeValidationAvailable && safeValidationVerdicts[finding.Verdict] {
				eligible[report] = append(eligible[report], finding)
				total++
			}
		}
	}
	if total == 0 {
		summary["limitations"] = []string{"No finding with an available safe-validation procedure was present."}
		summary["finished_at"] = model.Now()
		for _, report := range reports {
			report.SafeValidation = cloneSummary(summary)
		}
		return summary
	}

	for _, report := range reports {
		items := eligible[report]
		if len(items) == 0 {
			continue
		}
		target := validateTarget(ctx, report, items, opts)
		report.SafeValidation = target
		summary["targets"] = append(summary["targets"].([]any), target)
		for _, item := range target["results"].([]any) {
			summary["results"] = append(summary["results"].([]any), item)
		}
		summary["requests"] = intValue(summary["requests"]) + intValue(target["requests"])
	}
	results := summary["results"].([]any)
	completed := 0
	for _, item := range results {
		entry := item.(map[string]any)
		if stringValue(entry["outcome"]) != "UNAVAILABLE" {
			completed++
		}
	}
	if completed > 0 {
		summary["status"] = "completed"
	}
	summary["scope_revalidated"] = true
	summary["finished_at"] = model.Now()
	summary["limitations"] = []string{
		"Safe validation is an additional observation pass; it does not turn a version signal into proof of exploitation and it never runs a destructive or RCE-stage test.",
	}
	for _, report := range reports {
		if report.SafeValidation == nil {
			report.SafeValidation = cloneSummary(summary)
		}
	}
	return summary
}

func validateTarget(ctx context.Context, report *model.ScanReport, items []*model.Finding, opts Options) map[string]any {
	started := model.Now()
	summary := map[string]any{
		"target": report.Target, "status": "failed", "started_at": started, "finished_at": nil,
		"requests": 0, "results": []any{}, "limitations": []string{}, "scope_revalidated": false,
	}
	scanScope, err := scope.BuildScope(report.Target, opts.ScopeFile, opts.Authorized, opts.AllowPrivate, "")
	if err != nil {
		summary["limitations"] = []string{err.Error()}
		summary["finished_at"] = model.Now()
		return summary
	}
	resolver := dnsx.Resolver{Timeout: minDuration(2*time.Second, opts.Timeout)}
	dnsInfo := resolver.Resolve(scanScope.Host)
	if len(dnsInfo.Addresses) == 0 {
		summary["limitations"] = []string{defaultString(pointerValue(dnsInfo.Error), "DNS resolution failed")}
		summary["finished_at"] = model.Now()
		return summary
	}
	if _, err := scanScope.ValidateResolution(dnsInfo.Addresses); err != nil {
		summary["limitations"] = []string{err.Error()}
		summary["finished_at"] = model.Now()
		return summary
	}
	summary["scope_revalidated"] = true
	pins := map[string]string{strings.ToLower(scanScope.Host): dnsInfo.Addresses[0]}
	client := httpx.NewClient(opts.Timeout, opts.ConnectTimeout, !opts.Insecure, opts.Rate,
		minInt(opts.MaxRequests, 15), opts.Retries, 200_000, pins, opts.Limiter)
	defer client.CloseIdleConnections()
	home := client.Request(ctx, scanScope.TargetURL, "GET", nil, nil, opts.FollowRedirects, 3)
	if home.Err != "" {
		summary["limitations"] = []string{"safe-validation discovery failed: " + home.Err}
		summary["requests"] = client.Stats.Attempts
		summary["status"] = "failed"
		summary["finished_at"] = model.Now()
		return summary
	}

	engine := &validate.Engine{}
	surface := home.URL
	if surface == "" {
		surface = scanScope.TargetURL
	}
	phpItems := []*model.Finding{}
	wpItems := []*model.Finding{}
	for _, item := range items {
		if item.VulnID == "CVE-2026-64638" {
			wpItems = append(wpItems, item)
		} else {
			phpItems = append(phpItems, item)
		}
	}

	if len(phpItems) > 0 {
		phpFP := fingerprint.PHP(home.Headers, home.Text(), home.StatusCode)
		detector := &detect.PHPDetector{Client: client}
		evidence, err := detector.Detect(ctx, surface, home, phpFP, nil, nil, nil, false, opts.Authorized, 1, true)
		if err == nil {
			byCVE := map[string]*model.Evidence{}
			for _, item := range evidence {
				byCVE[item.VulnID] = item
			}
			summary["limitations"] = append(summary["limitations"].([]string),
				"PHP safe validation re-read the passive version/SAPI evidence and did not resend the active probe.")
			for _, item := range phpItems {
				ev := byCVE[item.VulnID]
				if ev == nil {
					summary["results"] = append(summary["results"].([]any), unavailableResult(report.Target, item.VulnID, item.Verdict, "no fresh PHP evidence was produced"))
					continue
				}
				decided := engine.Validate(ev)
				entry := resultItem(report.Target, item.VulnID, item.Verdict, decided, ev.Observed)
				summary["results"] = append(summary["results"].([]any), entry)
				item.SafeValidationResult = entry
			}
		}
	}
	if len(wpItems) > 0 {
		wpFP := fingerprint.WordPress(home.Headers, home.Text(), home.StatusCode)
		detector := &detect.WordPressDetector{Client: client}
		evidence, err := detector.Detect(ctx, surface, home, wpFP, nil, nil, nil, true)
		if err == nil {
			byCVE := map[string]*model.Evidence{}
			for _, item := range evidence {
				byCVE[item.VulnID] = item
			}
			summary["limitations"] = append(summary["limitations"].([]string),
				"WordPress safe validation repeated the benign control and two parser-differential login POSTs; it did not authenticate, write, upload a plugin or request a shell.")
			for _, item := range wpItems {
				ev := byCVE[item.VulnID]
				if ev == nil {
					summary["results"] = append(summary["results"].([]any), unavailableResult(report.Target, item.VulnID, item.Verdict, "no fresh WordPress evidence was produced"))
					continue
				}
				decided := engine.Validate(ev)
				entry := resultItem(report.Target, item.VulnID, item.Verdict, decided, ev.Observed)
				summary["results"] = append(summary["results"].([]any), entry)
				item.SafeValidationResult = entry
			}
		}
	}
	summary["requests"] = client.Stats.Attempts
	summary["bytes_sent"] = client.Stats.BytesSent
	summary["bytes_received"] = client.Stats.BytesReceived
	if len(summary["results"].([]any)) > 0 {
		summary["status"] = "completed"
	} else {
		summary["status"] = "unavailable"
	}
	summary["finished_at"] = model.Now()
	finished, _ := summary["finished_at"].(string)
	report.Tests = append(report.Tests, model.TestOutcome{
		Name: "safe_validation", Status: stringValue(summary["status"]),
		Detail:   fmt.Sprintf("%d safe-validation result(s)", len(summary["results"].([]any))),
		Requests: client.Stats.Attempts, StartedAt: &started, FinishedAt: &finished,
		Verdicts: []string{}, Limitations: []string{},
	})
	return summary
}

func resultItem(target, vulnID, original string, decided model.ValidationDecision, observations []string) map[string]any {
	return map[string]any{
		"target": target, "vuln_id": vulnID,
		"original_verdict": original, "fresh_verdict": decided.Verdict,
		"outcome":    classifyOutcome(vulnID, decided.Verdict),
		"confidence": decided.Confidence, "rationale": decided.Rationale,
		"observations": observations, "limitations": decided.Limitations,
	}
}

func unavailableResult(target, vulnID, original, rationale string) map[string]any {
	return map[string]any{
		"target": target, "vuln_id": vulnID, "original_verdict": original,
		"fresh_verdict": nil, "outcome": "UNAVAILABLE", "confidence": "UNKNOWN",
		"rationale": rationale, "observations": []string{}, "limitations": []string{},
	}
}

func cloneSummary(summary map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range summary {
		out[key] = value
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
