package detect

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/fingerprint"
	"github.com/hunt0x110/php2sfscan/go/internal/httpx"
	"github.com/hunt0x110/php2sfscan/go/internal/infra"
	"github.com/hunt0x110/php2sfscan/go/internal/knowledge"
	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

// Payload is the benign parser-differential marker, not an exploit.
const Payload = "< area id=ajaxurl href=/?rest_route=/>"

// ControlName is a benign username used as the differential control.
const ControlName = "php2sfscan_control_0001"

var (
	liveElementRe = regexp.MustCompile(`(?i)<\s*area\b`)
	payloadMarkRe = regexp.MustCompile(`(?i)area\s+id\s*=\s*["']?ajaxurl`)
	idAjaxurlRe   = regexp.MustCompile(`(?i)id\s*=\s*["']?ajaxurl["']?`)
	weakRe        = regexp.MustCompile(`(?i)ajaxurl`)
	escapedRe     = regexp.MustCompile(`(?i)&lt;\s*area|&amp;lt;\s*area`)
)

// LoginURLFor derives wp-login.php from the scanned URL.
func LoginURLFor(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}
	path := parsed.Path
	switch {
	case strings.HasSuffix(path, "/wp-login.php"):
	case path == "" || path == "/":
		path = "/wp-login.php"
	default:
		path = strings.TrimRight(path, "/") + "/wp-login.php"
	}
	parsed.Path = path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

// WordPressDetector assesses CVE-2026-64638's reflected-XSS stage.
type WordPressDetector struct {
	Client *httpx.Client
	WAF    infra.WAFDetector
}

// CVEs lists the identifiers this detector covers.
var WordPressCVEs = []string{"CVE-2026-64638"}

// Detect builds WordPress evidence.
func (d *WordPressDetector) Detect(ctx context.Context, targetURL string, home *httpx.Result,
	fp *fingerprint.WordPressFingerprint, cdn *model.CDNResult, waf *model.WAFResult,
	origin *model.OriginAttribution, force bool) ([]*model.Evidence, error) {
	if !fp.Detected && !force {
		return nil, nil
	}
	loginURL := LoginURLFor(targetURL)
	info, _ := knowledge.Get("CVE-2026-64638")

	versionState := normalizeVersionState(fp.Classification.Status)
	versionBased := versionState == "VULNERABLE" || versionState == "PATCHED"

	post := func(username string) *httpx.Result {
		body := []byte(url.Values{
			"log":       {username},
			"pwd":       {"x"},
			"wp-submit": {"Log In"},
		}.Encode())
		return d.Client.Request(ctx, loginURL, "POST",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			body, false, 0)
	}

	var control *httpx.Result
	probes := []*httpx.Result{}
	requestNotes := []string{}
	controlOK := false
	timeoutFlag := false
	dnsFlag := false
	connectionFlag := false
	blocked := false
	blockReason := ""
	var probeWAF *model.WAFResult

	control = post(ControlName)
	if control.Err == "" && control.StatusCode != nil {
		controlOK = *control.StatusCode < 500
		if !controlOK {
			requestNotes = append(requestNotes, "control request returned HTTP "+itoa(*control.StatusCode))
		}
		for i := 0; i < 2; i++ {
			probes = append(probes, post(Payload))
		}
	} else if control.Err != "" {
		requestNotes = append(requestNotes, "control request failed: "+control.Err)
	}

	all := append([]*httpx.Result{control}, probes...)
	for _, response := range all {
		if response == nil {
			continue
		}
		switch response.ErrKind {
		case "timeout":
			timeoutFlag = true
		case "dns":
			dnsFlag = true
		case "connection", "tls", "protocol":
			connectionFlag = true
		}
	}

	type analysis struct {
		live        bool
		payloadMark bool
		weak        bool
		escaped     bool
		html        bool
	}
	analyse := func(response *httpx.Result) analysis {
		if response == nil || response.Err != "" {
			return analysis{}
		}
		text := response.Text()
		contentType := strings.ToLower(response.Header("Content-Type"))
		lowered := strings.ToLower(text)
		live := liveElementRe.MatchString(text) && idAjaxurlRe.MatchString(text) &&
			(strings.Contains(lowered, "error:") || strings.Contains(lowered, "login_error"))
		return analysis{
			live:        live,
			payloadMark: payloadMarkRe.MatchString(text),
			weak:        weakRe.MatchString(text),
			escaped:     escapedRe.MatchString(text) && !live,
			html:        strings.Contains(contentType, "text/html"),
		}
	}

	controlAnalysis := analyse(control)
	probeAnalyses := make([]analysis, 0, len(probes))
	successes := 0
	for _, probe := range probes {
		item := analyse(probe)
		probeAnalyses = append(probeAnalyses, item)
		if item.live {
			successes++
		}
	}
	attempts := len(probes)
	liveMarker := successes >= 1
	payloadMarker := false
	weakMarker := false
	escaped := false
	html := false
	for _, item := range probeAnalyses {
		if (item.payloadMark || item.escaped) && !controlAnalysis.payloadMark {
			payloadMarker = true
		}
		if item.weak && !controlAnalysis.weak {
			weakMarker = true
		}
		if item.escaped {
			escaped = true
		}
		if item.html {
			html = true
		}
	}
	escaped = escaped && !liveMarker
	if len(probes) == 0 {
		html = false
	}

	if len(probes) > 0 && controlOK {
		first := probes[0]
		probeWAF = d.WAF.AssessInterference(true, first.StatusCode, first.Headers, first.Text(), true)
		if probeWAF.Blocked {
			blocked = true
			blockReason = probeWAF.BlockedReason
		} else if first.Err == "" && first.StatusCode != nil {
			switch *first.StatusCode {
			case 403, 406, 429:
				requestNotes = append(requestNotes,
					"probe received HTTP "+itoa(*first.StatusCode)+" while the control succeeded; could be a WAF, rate limit, or application policy")
			case 404:
				requestNotes = append(requestNotes,
					"wp-login.php returned 404; the endpoint may be hidden or WordPress may be installed elsewhere")
			}
		}
	}

	behavioural := liveMarker || payloadMarker
	observed := []string{}
	expected := []string{}
	limitations := append([]string{}, requestNotes...)
	contradictions := []string{}

	if fp.Detected {
		observed = append(observed, "wordpress_detected=true source="+deref(fp.Source))
		if fp.Version != nil {
			observed = append(observed, "wordpress_version="+*fp.Version+" source="+deref(fp.Source))
		}
		expected = append(expected, "WordPress version below its branch fixed release or unverified backport state")
	} else {
		observed = append(observed, "wordpress_detected=false")
	}
	status := home.StatusCode
	if len(probes) > 0 {
		status = probes[0].StatusCode
	} else if control != nil {
		status = control.StatusCode
	}
	observed = append(observed,
		"wp_login_status="+itoa(derefInt(status)),
		"live_element_marker="+boolString(liveMarker),
		"weak_ajaxurl_marker="+boolString(weakMarker),
		"payload_escaped="+boolString(escaped),
		"content_type_html="+boolString(html),
		"probe_successes="+itoa(successes)+"/"+itoa(attempts),
	)
	if weakMarker && !liveMarker {
		limitations = append(limitations,
			"Only a generic 'ajaxurl' substring was observed; normal WordPress pages can contain it, so it is weak evidence.")
	}
	if escaped && !liveMarker {
		limitations = append(limitations,
			"The payload was entity-escaped in the response; no live-element reflection was observed.")
	}
	if liveMarker {
		expected = append(expected, "live parser-differential element on wp-login.php")
		limitations = append(limitations,
			"The reflected XSS stage is HTTP-observable; browser execution and the XSS2Shell RCE chain were not tested.")
	}
	if versionBased {
		limitations = append(limitations, "A WordPress version/generator tag is suspicion only and can be stale or spoofed.")
		limitations = append(limitations,
			"A maintained branch may have received the vendor backport without a version change; verify the package/changelog.")
	}
	if versionState == "PATCHED" && liveMarker {
		contradictions = append(contradictions,
			"The WordPress version appears patched for its branch, but the live-element marker was reproduced.")
	}

	testCompleted := control != nil && !(control.Err != "" && len(probes) == 0)
	if len(probes) > 0 && probes[0].Err == "" && probes[0].StatusCode != nil && !liveMarker {
		switch *probes[0].StatusCode {
		case 400, 403, 406, 413, 429:
			testCompleted = false
			limitations = append(limitations,
				"probe received HTTP "+itoa(*probes[0].StatusCode)+" before a usable HTML reflection response; the test is inconclusive")
		}
	}
	if control != nil && control.ErrKind == "dns" {
		testCompleted = false
	}

	reproducibility := "unknown"
	if successes >= 2 {
		reproducibility = "reproducible"
	} else if successes == 1 {
		reproducibility = "intermittent"
	}

	responseHeaders := home.Headers
	if len(probes) > 0 {
		responseHeaders = probes[0].Headers
	} else if control != nil {
		responseHeaders = control.Headers
	}
	chosenWAF := waf
	if probeWAF != nil {
		chosenWAF = probeWAF
	}
	attackPath := "theoretical"
	if behavioural {
		attackPath = "inferred"
	}

	ev := &model.Evidence{
		VulnID:            "CVE-2026-64638",
		Target:            targetURL,
		Endpoint:          strPtr(loginURL),
		DetectionMethod:   "safe_wp_login_control_diff",
		Observed:          observed,
		Expected:          expected,
		ResponseStatus:    status,
		ResponseHeaders:   responseHeaders,
		CDN:               cdn,
		WAF:               chosenWAF,
		OriginAttribution: origin,
		Reproducibility:   reproducibility,
		Behavioral:        behavioural,
		VersionBased:      versionBased,
		VersionState:      versionState,
		VersionValue:      fp.Version,
		VersionSource:     fp.Source,
		Blocked:           blocked,
		BlockReason:       blockReason,
		ControlOK:         controlOK && control != nil && control.Err == "",
		Timeout:           timeoutFlag,
		DNSFailure:        dnsFlag,
		ConnectionError:   connectionFlag,
		TestCompleted:     testCompleted,
		Contradictions:    contradictions,
		Limitations:       limitations,
		AttackPathType:    attackPath,
		Extra: map[string]any{
			"wordpress_detected": fp.Detected,
			"active_detail":      itoa(successes) + "/" + itoa(attempts) + " probe reflections",
			"reflection": map[string]any{
				"live_element_marker": liveMarker,
				"payload_marker":      payloadMarker,
				"weak_ajaxurl_marker": weakMarker,
				"control_reflected":   controlAnalysis.live,
				"payload_escaped":     escaped,
				"content_type_html":   html,
				"successes":           successes,
				"attempts":            attempts,
			},
			"generator_version": stringPointerValue(fp.Version),
			"knowledge":         knowledgeMap(info),
		},
		Timestamp: model.Now(),
	}
	return []*model.Evidence{ev}, nil
}

func derefInt(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
