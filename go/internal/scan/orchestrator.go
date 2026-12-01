// Package scan coordinates one authorized scan from scope validation to a report.
package scan

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/hunt0x110/php2sfscan/go/internal/detect"
	"github.com/hunt0x110/php2sfscan/go/internal/dnsx"
	"github.com/hunt0x110/php2sfscan/go/internal/findings"
	"github.com/hunt0x110/php2sfscan/go/internal/fingerprint"
	"github.com/hunt0x110/php2sfscan/go/internal/httpx"
	"github.com/hunt0x110/php2sfscan/go/internal/infra"
	"github.com/hunt0x110/php2sfscan/go/internal/knowledge"
	"github.com/hunt0x110/php2sfscan/go/internal/model"
	"github.com/hunt0x110/php2sfscan/go/internal/scope"
	"github.com/hunt0x110/php2sfscan/go/internal/validate"
)

// Options are the bounded scan settings.
type Options struct {
	Timeout         time.Duration
	ConnectTimeout  time.Duration
	Rate            float64
	MaxRequests     int
	Retries         int
	FollowRedirects bool
	Insecure        bool
	ActiveProbes    bool
	Authorized      bool
	ProbeSizeMiB    int
	AllowPrivate    bool
	OriginIP        string
	ScopeFile       string
	ForcePHP        bool
	ForceWP         bool
	CDNAware        bool
	DeepFingerprint bool
	Mode            string
	Synthetic       bool
	// Limiter is shared across targets so --threads does not multiply the rate.
	Limiter *scope.Limiter
}

// DefaultOptions returns the conservative defaults.
func DefaultOptions() Options {
	return Options{
		Timeout:         10 * time.Second,
		ConnectTimeout:  5 * time.Second,
		Rate:            2.0,
		MaxRequests:     60,
		Retries:         1,
		FollowRedirects: true,
		ProbeSizeMiB:    1,
		Mode:            "single",
	}
}

func timeNow() string { return model.Now() }

func strPtr(value string) *string { return &value }

// Scan performs one authorized scan and returns its report.
func Scan(ctx context.Context, target string, opts Options) (*model.ScanReport, error) {
	report := model.NewReport(target, opts.Synthetic)
	scanScope, err := scope.BuildScope(target, opts.ScopeFile, opts.Authorized, opts.AllowPrivate, opts.OriginIP)
	if err != nil {
		return nil, err
	}
	if opts.ActiveProbes && !opts.Authorized {
		return nil, &scope.AuthorizationError{Message: "--active-probes requires --authorized"}
	}

	report.Target = scanScope.TargetURL
	report.Scope = scanScope.ToMap()
	report.TargetKind = scanScope.TargetKind
	report.Mode = opts.Mode
	report.CDNAware = opts.CDNAware
	report.Limitations = append(report.Limitations, scanScope.Limitations...)

	resolver := dnsx.Resolver{Timeout: minDuration(2*time.Second, opts.Timeout)}
	dnsInfo := resolver.Resolve(scanScope.Host)
	report.Scope["resolved_addresses"] = dnsInfo.Addresses
	if dnsInfo.Error != nil {
		report.Errors = append(report.Errors, *dnsInfo.Error)
	}
	dnsTest := newTest("dns_resolution")
	if len(dnsInfo.Addresses) == 0 {
		dnsTest.Status = "failed"
		dnsTest.Detail = defaultString(pointerValue(dnsInfo.Error), "no addresses returned")
		finishTest(&dnsTest)
		report.Tests = append(report.Tests, dnsTest)
		addUnreachable(report, scanScope, "dns",
			"DNS resolution failed; no vulnerability conclusion is possible.", nil, nil)
		report.Finalize()
		return report, nil
	}
	if _, err := scanScope.ValidateResolution(dnsInfo.Addresses); err != nil {
		return nil, err
	}
	dnsTest.Status = "completed"
	dnsTest.Detail = fmt.Sprintf("%d address(es); cname_chain=%v", len(dnsInfo.Addresses), dnsInfo.CNAMEChain)
	finishTest(&dnsTest)
	report.Tests = append(report.Tests, dnsTest)

	pins := map[string]string{strings.ToLower(scanScope.Host): dnsInfo.Addresses[0]}

	var tlsInfo *model.TLSInfo
	tlsAttempted := false
	tlsTest := newTest("tls_metadata")
	tlsTest.Status = "skipped"
	if scanScope.Scheme == "https" {
		tlsAttempted = true
		tlsTest.Requests = 1
		tlsInfo = httpx.FetchTLSInfo(scanScope.Host, scanScope.Port, pins[strings.ToLower(scanScope.Host)],
			opts.ConnectTimeout, !opts.Insecure)
		if tlsInfo.Error != nil {
			tlsTest.Status = "failed"
			tlsTest.Detail = *tlsInfo.Error
		} else if !tlsInfo.MetadataComplete {
			tlsTest.Status = "completed"
			tlsTest.Detail = "TLS handshake completed; peer certificate metadata unavailable"
		} else {
			tlsTest.Status = "completed"
			tlsTest.Detail = fmt.Sprintf("TLS %s; cipher=%s; issuer=%s; expires=%s",
				pointerValue(tlsInfo.Version), pointerValue(tlsInfo.Cipher),
				defaultString(tlsInfo.Issuer["commonName"], "unknown"), pointerValue(tlsInfo.NotAfter))
		}
	}
	finishTest(&tlsTest)
	report.Tests = append(report.Tests, tlsTest)

	validateURL := func(candidate string) error {
		parsed, err := url.Parse(candidate)
		if err != nil {
			return err
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("unsupported redirect scheme")
		}
		if parsed.Scheme != scanScope.Scheme {
			return fmt.Errorf("redirect scheme change refused")
		}
		if !strings.EqualFold(parsed.Hostname(), scanScope.Host) {
			return fmt.Errorf("redirect to an unrelated host refused")
		}
		port := 80
		if parsed.Scheme == "https" {
			port = 443
		}
		if parsed.Port() != "" {
			fmt.Sscanf(parsed.Port(), "%d", &port)
		}
		if port != scanScope.Port {
			return fmt.Errorf("redirect to a different port refused")
		}
		return nil
	}

	client := httpx.NewClient(opts.Timeout, opts.ConnectTimeout, !opts.Insecure, opts.Rate,
		opts.MaxRequests, opts.Retries, 200_000, pins, opts.Limiter)
	client.ValidateURL = validateURL
	defer client.CloseIdleConnections()

	httpTest := newTest("http_discovery")
	home := client.Request(ctx, scanScope.TargetURL, "GET", nil, nil, opts.FollowRedirects, 3)
	httpTest.Requests = client.Stats.Attempts
	if home.Err != "" {
		httpTest.Status = "failed"
		httpTest.Detail = fmt.Sprintf("%s (%s)", home.Err, home.ErrKind)
	} else {
		httpTest.Status = "completed"
		redirectNote := ""
		if len(home.Redirects) > 0 {
			redirectNote = fmt.Sprintf(", redirects=%d, final=%s", len(home.Redirects), home.URL)
		}
		httpTest.Detail = fmt.Sprintf("HTTP %d, %d body bytes%s", derefInt(home.StatusCode), len(home.Body), redirectNote)
	}
	finishTest(&httpTest)
	report.Tests = append(report.Tests, httpTest)

	if home.Err != "" {
		kind := map[string]string{
			"dns": "dns", "timeout": "timeout", "connection": "connection", "tls": "connection",
			"protocol": "connection", "scope": "connection", "redirect": "redirect", "budget": "budget",
		}[home.ErrKind]
		if kind == "" {
			kind = "connection"
		}
		addUnreachable(report, scanScope, kind,
			"HTTP discovery failed: "+home.Err, tlsInfo, home)
		report.RequestStats = client.Stats
		report.RequestStats.TLSAttempts = boolToInt(tlsAttempted)
		if tlsInfo != nil && tlsInfo.Error != nil {
			report.RequestStats.TLSFailures = 1
		}
		report.Finalize()
		return report, nil
	}

	surfaceURL := home.URL
	if surfaceURL == "" {
		surfaceURL = scanScope.TargetURL
	}

	cdnTest := newTest("cdn_detection")
	cdn := infra.Detect(dnsInfo, home.Headers, true, tlsInfo)
	if cdn.State != "UNKNOWN" {
		cdnTest.Status = "completed"
	} else {
		cdnTest.Status = "failed"
	}
	cdnTest.Detail = fmt.Sprintf("state=%s, provider=%s, confidence=%s",
		cdn.State, pointerValue(cdn.Provider), cdn.Confidence)
	finishTest(&cdnTest)
	report.Tests = append(report.Tests, cdnTest)

	proxy := infra.DetectReverseProxy(home.Headers)

	wafTest := newTest("waf_assessment")
	waf := (infra.WAFDetector{}).Assess(home.StatusCode, home.Headers, home.Text(), nil, true)
	wafTest.Status = "completed"
	wafTest.Detail = fmt.Sprintf("state=%s, provider=%s, blocked=%v",
		waf.State, pointerValue(waf.Provider), waf.Blocked)
	finishTest(&wafTest)
	report.Tests = append(report.Tests, wafTest)

	var originProbe map[string]any
	originTest := newTest("origin_attribution")
	originBefore := client.Stats.Attempts
	if scanScope.OriginIP != "" {
		originPins := map[string]string{strings.ToLower(scanScope.Host): scanScope.OriginIP}
		originClient := httpx.NewClient(opts.Timeout, opts.ConnectTimeout, !opts.Insecure, opts.Rate,
			2, 0, 200_000, originPins, nil)
		originResponse := originClient.Request(ctx, scanScope.TargetURL, "GET", nil, nil, opts.FollowRedirects, 3)
		originClient.CloseIdleConnections()
		if originResponse.Err == "" {
			originProbe = map[string]any{
				"tested":      true,
				"status_code": originResponse.StatusCode,
				"headers":     httpx.RedactHeaders(originResponse.Headers),
				"url":         originResponse.URL,
			}
			originPHP := fingerprint.PHP(originResponse.Headers, originResponse.Text(), originResponse.StatusCode)
			originWP := fingerprint.WordPress(originResponse.Headers, originResponse.Text(), originResponse.StatusCode)
			report.Infrastructure["origin_response"] = originResponse.ToMap(false)
			report.Infrastructure["origin_fingerprint"] = map[string]any{
				"php": originPHP, "wordpress": originWP,
			}
			originTest.Status = "completed"
			originTest.Detail = fmt.Sprintf("explicit origin %s returned HTTP %d",
				scanScope.OriginIP, derefInt(originResponse.StatusCode))
		} else {
			originTest.Status = "failed"
			originTest.Detail = originResponse.Err
		}
	} else {
		originTest.Status = "skipped"
		originTest.Detail = "no explicit --origin-ip was supplied; no origin discovery/bypass attempted"
	}
	originTest.Requests = client.Stats.Attempts - originBefore
	finishTest(&originTest)
	report.Tests = append(report.Tests, originTest)

	origin := infra.AssessOrigin(cdn, proxy, waf, false)
	var explicitOrigin *model.OriginAttribution
	if originProbe != nil {
		explicitOrigin = infra.AssessOrigin(cdn, proxy, waf, true)
	}
	cdn = infra.Enrich(cdn, dnsInfo, home.ToMap(false), tlsInfo, waf, origin, proxy, opts.CDNAware)
	cdnTest.Detail = fmt.Sprintf("state=%s, provider=%s, confidence=%s, cdn_aware=%v",
		cdn.State, pointerValue(cdn.Provider), cdn.Confidence, cdn.CDNAware)
	report.Tests[len(report.Tests)-4] = cdnTest
	report.Infrastructure = map[string]any{
		"cdn":                         cdn,
		"waf":                         waf,
		"reverse_proxy":               proxy,
		"origin_attribution":          origin,
		"explicit_origin_attribution": explicitOrigin,
		"http":                        home.ToMap(false),
		"tls":                         tlsInfo,
		"explicit_origin":             originProbe,
	}
	if originProbe != nil {
		report.Limitations = append(report.Limitations,
			"The explicit origin response was collected separately for attribution and fingerprinting; "+
				"vulnerability findings describe the primary tested response, not the direct-origin response.")
	}

	phpFP := fingerprint.PHP(home.Headers, home.Text(), home.StatusCode)
	wpFP := fingerprint.WordPress(home.Headers, home.Text(), home.StatusCode)
	report.Fingerprint = map[string]any{"php": phpFP, "wordpress": wpFP}

	if opts.DeepFingerprint {
		deepTest := newTest("deep_fingerprint")
		deepBefore := client.Stats.Attempts
		extraPHP := []*fingerprint.PHPFingerprint{}
		extraWP := []*fingerprint.WordPressFingerprint{}
		observed := 0
		for _, path := range []string{"/index.php", "/wp-json/"} {
			deepURL := joinURL(scanScope.TargetURL, path)
			deep := client.Request(ctx, deepURL, "GET", nil, nil, opts.FollowRedirects, 3)
			if deep.Err != "" {
				continue
			}
			observed++
			extraPHP = append(extraPHP, fingerprint.PHP(deep.Headers, deep.Text(), deep.StatusCode))
			extraWP = append(extraWP, fingerprint.WordPress(deep.Headers, deep.Text(), deep.StatusCode))
		}
		phpFP = fingerprint.MergePHP(phpFP, extraPHP)
		wpFP = fingerprint.MergeWP(wpFP, extraWP)
		report.Fingerprint = map[string]any{"php": phpFP, "wordpress": wpFP}
		deepTest.Requests = client.Stats.Attempts - deepBefore
		if observed > 0 {
			deepTest.Status = "completed"
		} else {
			deepTest.Status = "skipped"
		}
		deepTest.Detail = fmt.Sprintf("%d additional same-origin observation(s) merged into the fingerprint", observed)
		finishTest(&deepTest)
		report.Tests = append(report.Tests, deepTest)
	}

	evidences := []*model.Evidence{}

	phpTest := newTest("php_detection")
	phpBefore := client.Stats.Attempts
	if phpFP.Detected || opts.ForcePHP {
		detector := &detect.PHPDetector{Client: client}
		phpEvidence, detectErr := detector.Detect(ctx, surfaceURL, home, phpFP, cdn, waf, origin,
			opts.ActiveProbes, opts.Authorized, opts.ProbeSizeMiB, opts.ForcePHP)
		if detectErr != nil {
			return nil, detectErr
		}
		evidences = append(evidences, phpEvidence...)
		phpTest.Status = "completed"
		phpTest.Detail = fmt.Sprintf("PHP detected=%v, version=%s", phpFP.Detected, pointerValue(phpFP.Version))
	} else {
		phpTest.Status = "skipped"
		switch phpFP.Assessment {
		case "POSSIBLE":
			phpTest.Detail = "PHP indicators were possible but not conclusive; no vulnerability-specific test was run. Use --force-php to run the detector anyway."
		case "INSUFFICIENT_EVIDENCE":
			phpTest.Detail = "PHP detection had insufficient response evidence; no vulnerability-specific test was run. Use --force-php to run the detector anyway."
		default:
			phpTest.Detail = "no PHP signal; use --force-php to run the detector anyway"
		}
		evidences = append(evidences, notApplicable(detect.PHPCVEs, scanScope, cdn, waf, origin,
			"php_detected", phpFP.Assessment, opts.Synthetic)...)
	}
	phpTest.Requests = client.Stats.Attempts - phpBefore
	finishTest(&phpTest)
	report.Tests = append(report.Tests, phpTest)

	wpTest := newTest("wordpress_detection")
	wpBefore := client.Stats.Attempts
	if wpFP.Detected || opts.ForceWP {
		detector := &detect.WordPressDetector{Client: client}
		wpEvidence, detectErr := detector.Detect(ctx, surfaceURL, home, wpFP, cdn, waf, origin, opts.ForceWP)
		if detectErr != nil {
			return nil, detectErr
		}
		evidences = append(evidences, wpEvidence...)
		wpTest.Status = "completed"
		wpTest.Detail = fmt.Sprintf("WordPress detected=%v, version=%s", wpFP.Detected, pointerValue(wpFP.Version))
	} else {
		wpTest.Status = "skipped"
		switch wpFP.Assessment {
		case "POSSIBLE":
			wpTest.Detail = "WordPress indicators were possible but not conclusive; no vulnerability-specific test was run. Use --force-wp to run the detector anyway."
		case "INSUFFICIENT_EVIDENCE":
			wpTest.Detail = "WordPress detection had insufficient response evidence; no vulnerability-specific test was run. Use --force-wp to run the detector anyway."
		default:
			wpTest.Detail = "no WordPress signal; use --force-wp to run the detector anyway"
		}
		evidences = append(evidences, notApplicable(detect.WordPressCVEs, scanScope, cdn, waf, origin,
			"wordpress_detected", wpFP.Assessment, opts.Synthetic)...)
	}
	wpTest.Requests = client.Stats.Attempts - wpBefore
	finishTest(&wpTest)
	report.Tests = append(report.Tests, wpTest)

	activeTest := newTest("bounded_active_probe")
	switch {
	case !opts.ActiveProbes:
		activeTest.Status = "skipped"
		activeTest.Detail = "not requested; default scan is non-destructive"
	case !(phpFP.Detected || opts.ForcePHP):
		activeTest.Status = "not_applicable"
		activeTest.Detail = "PHP was not detected, so no compatible active-probe target was established; no active request was sent. Use --force-php to run the probe anyway."
	default:
		var phpEvidence *model.Evidence
		for _, item := range evidences {
			if item.VulnID == "CVE-2026-109618" || item.VulnID == "CVE-2026-109619" {
				phpEvidence = item
				break
			}
		}
		extra := map[string]any{}
		if phpEvidence != nil && phpEvidence.Extra != nil {
			extra = phpEvidence.Extra
		}
		activeTest.Requests = intValue(extra["active_attempts"])
		switch {
		case phpTest.Status == "blocked":
			activeTest.Status = "blocked"
			activeTest.Detail = "the request budget prevented the active probe from completing"
		case phpEvidence == nil:
			activeTest.Status = "failed"
			activeTest.Detail = "the active probe was requested but the PHP detector did not execute it"
		case intValue(extra["probe_status"]) == 0:
			activeTest.Status = "failed"
			activeTest.Detail = defaultString(stringValue(extra["probe_error"]),
				"the control request did not complete; the probe was not sent")
		case intValue(extra["probe_rejected_status"]) != 0:
			activeTest.Status = "completed"
			activeTest.Detail = fmt.Sprintf("control and bounded %d MiB probe were sent; the probe was rejected with HTTP %d before PHP parsed it; no vulnerability conclusion",
				opts.ProbeSizeMiB, intValue(extra["probe_rejected_status"]))
		case stringValue(extra["crash_signature"]) != "":
			activeTest.Status = "completed"
			activeTest.Detail = fmt.Sprintf("control and bounded %d MiB probe were sent; differential signature=%s; verdicts remain capped below CONFIRMED",
				opts.ProbeSizeMiB, stringValue(extra["crash_signature"]))
		default:
			activeTest.Status = "completed"
			activeTest.Detail = fmt.Sprintf("control and bounded %d MiB probe were sent; no recognized vulnerability-specific differential was observed", opts.ProbeSizeMiB)
		}
	}
	if activeTest.Requests > 0 {
		phpTest.Requests = maxInt(0, phpTest.Requests-activeTest.Requests)
		report.Tests[len(report.Tests)-3] = phpTest
	}
	finishTest(&activeTest)
	report.Tests = append(report.Tests, activeTest)

	engine := &validate.Engine{}
	for _, evidence := range evidences {
		evidence.Synthetic = opts.Synthetic
		decided := engine.Validate(evidence)
		report.Findings = append(report.Findings, findings.Build(evidence, decided, opts.Synthetic))
		switch evidence.VulnID {
		case "CVE-2026-64638":
			wpTest.Verdicts = append(wpTest.Verdicts, decided.Verdict)
		default:
			phpTest.Verdicts = append(phpTest.Verdicts, decided.Verdict)
		}
	}
	report.Tests[len(report.Tests)-3] = phpTest
	report.Tests[len(report.Tests)-2] = wpTest

	report.RequestStats = client.Stats
	report.RequestStats.TLSAttempts = boolToInt(tlsAttempted)
	if tlsInfo != nil && tlsInfo.Error != nil {
		report.RequestStats.TLSFailures = 1
	}
	report.Limitations = append(report.Limitations, cdn.Limitations...)
	report.Limitations = append(report.Limitations, waf.Limitations...)
	report.Limitations = append(report.Limitations, proxy.Limitations...)
	report.Limitations = append(report.Limitations, origin.Limitations...)
	if opts.CDNAware {
		report.Limitations = append(report.Limitations,
			"CDN-aware mode was requested: DNS, HTTP and TLS edge observations are recorded separately from WAF detection and origin attribution.")
		if cdn.State == "DETECTED" || cdn.State == "SUSPECTED" {
			report.Limitations = append(report.Limitations,
				"The primary response was served through a "+strings.ToLower(cdn.State)+" CDN edge; the origin's PHP/WordPress state can differ from what the edge returned.")
		}
	}
	report.Limitations = append(report.Limitations, "NOT_DETECTED is not proof of safety.")
	report.Limitations = append(report.Limitations,
		"This scanner supports only the vulnerabilities listed in the documentation; it is not a complete PHP/WordPress audit.")
	if !opts.ActiveProbes {
		report.Limitations = append(report.Limitations,
			"No resource-exhaustion/active probe was executed; behavioral PHP verification was not performed.")
	}
	report.Finalize()
	return report, nil
}

func addUnreachable(report *model.ScanReport, scanScope *scope.Scope, kind, detail string,
	tlsInfo *model.TLSInfo, home *httpx.Result) {
	infrastructure := map[string]any{
		"cdn":                         map[string]any{"state": "UNKNOWN"},
		"waf":                         map[string]any{"state": "UNKNOWN"},
		"reverse_proxy":               map[string]any{"detected": false, "confidence": "UNKNOWN"},
		"origin_attribution":          map[string]any{"confidence": "UNKNOWN"},
		"explicit_origin_attribution": nil,
		"http":                        nil,
		"tls":                         nil,
		"explicit_origin":             nil,
	}
	if home != nil {
		infrastructure["http"] = home.ToMap(false)
	}
	if tlsInfo != nil {
		infrastructure["tls"] = tlsInfo
	}
	report.Infrastructure = infrastructure
	engine := &validate.Engine{}
	for vulnID := range knowledge.Vulnerabilities {
		evidence := &model.Evidence{
			VulnID:          vulnID,
			Target:          scanScope.TargetURL,
			Endpoint:        strPtr(scanScope.TargetURL),
			DetectionMethod: "discovery_failure",
			Observed:        []string{detail},
			Expected:        []string{},
			TestCompleted:   false,
			Timeout:         kind == "timeout",
			DNSFailure:      kind == "dns",
			ConnectionError: kind == "connection",
			Limitations:     []string{"The target could not be reached reliably; no vulnerability conclusion is possible."},
			Contradictions:  []string{},
			Extra:           map[string]any{},
			Synthetic:       report.Synthetic,
			Timestamp:       model.Now(),
		}
		report.Findings = append(report.Findings, findings.Build(evidence, engine.Validate(evidence), report.Synthetic))
	}
	report.Errors = append(report.Errors, detail)
	report.Limitations = append(report.Limitations,
		"Discovery failed; no vulnerability test was completed.",
		"NOT_DETECTED is not proof of safety.")
}

func notApplicable(vulnIDs []string, scanScope *scope.Scope, cdn *model.CDNResult,
	waf *model.WAFResult, origin *model.OriginAttribution, detectedKey, assessment string,
	synthetic bool) []*model.Evidence {
	state := "NOT_APPLICABLE"
	if assessment != "NOT_DETECTED" {
		state = "INSUFFICIENT_EVIDENCE"
	}
	out := []*model.Evidence{}
	for _, vulnID := range vulnIDs {
		out = append(out, &model.Evidence{
			VulnID:            vulnID,
			Target:            scanScope.TargetURL,
			Endpoint:          strPtr(scanScope.TargetURL),
			DetectionMethod:   "applicability_check",
			Observed:          []string{detectedKey + "=false", "technology_assessment=" + assessment},
			Expected:          []string{},
			CDN:               cdn,
			WAF:               waf,
			OriginAttribution: origin,
			Reproducibility:   "unknown",
			VersionState:      "UNKNOWN",
			TestCompleted:     false,
			Limitations: []string{
				"The technology was not established on the tested HTTP surface; the vulnerability-specific test was not executed.",
				"Technology detection is not exhaustive; use --force-php/--force-wp if you know the component is present.",
			},
			Extra: map[string]any{
				detectedKey:             false,
				"applicability_state":   state,
				"technology_assessment": assessment,
			},
			Synthetic: synthetic,
			Timestamp: model.Now(),
		})
	}
	return out
}

func newTest(name string) model.TestOutcome {
	started := timeNow()
	return model.TestOutcome{
		Name: name, Status: "skipped", Verdicts: []string{},
		StartedAt: &started, Limitations: []string{},
	}
}

func finishTest(test *model.TestOutcome) {
	finished := timeNow()
	test.FinishedAt = &finished
}

func joinURL(base, path string) string {
	parsed, err := url.Parse(base)
	if err != nil {
		return base
	}
	parsed.Path = path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func pointerValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func derefInt(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func intValue(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	}
	return 0
}

func stringValue(value any) string {
	if typed, ok := value.(string); ok {
		return typed
	}
	return ""
}
