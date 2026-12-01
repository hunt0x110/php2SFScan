// Package infra assesses CDN, WAF, reverse proxy and origin attribution.
// Infrastructure evidence is never vulnerability evidence.
package infra

import (
	"sort"
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

type headerRule struct {
	header   string
	contains []string
	weight   float64
	label    string
}

type provider struct {
	name       string
	cnameParts []string
	headers    []headerRule
	tlsIssuers []string
}

var providers = []provider{
	{"Cloudflare",
		[]string{"cloudflare.net", "cloudflare.com", "cdn.cloudflare.net"},
		[]headerRule{
			{"cf-ray", nil, 0.65, "Cloudflare ray identifier"},
			{"cf-cache-status", nil, 0.40, "Cloudflare cache status"},
			{"cf-request-id", nil, 0.45, "Cloudflare request identifier"},
			{"server", []string{"cloudflare"}, 0.55, "Cloudflare edge server"},
			{"cf-mitigated", nil, 0.35, "Cloudflare mitigation header"},
		},
		[]string{"cloudflare"}},
	{"Akamai",
		[]string{"akamai.net", "akamaiedge.net", "edgesuite.net", "edgekey.net", "akamaihd.net"},
		[]headerRule{
			{"server", []string{"akamaighost"}, 0.60, "AkamaiGHost edge server"},
			{"x-akamai-transformed", nil, 0.55, "Akamai transformation header"},
			{"x-akamai-request-id", nil, 0.55, "Akamai request identifier"},
			{"x-akamai-session-info", nil, 0.45, "Akamai session header"},
		},
		[]string{"akamai"}},
	{"Fastly",
		[]string{"fastly.net", "fastlylb.net", "fastly-edge.com"},
		[]headerRule{
			{"x-fastly-request-id", nil, 0.65, "Fastly request identifier"},
			{"x-served-by", []string{"cache-", "fastly"}, 0.50, "Fastly cache node"},
			{"x-timer", []string{"S", "VS"}, 0.30, "Fastly timing header"},
			{"server", []string{"fastly"}, 0.55, "Fastly edge server"},
		},
		[]string{"fastly"}},
	{"Amazon CloudFront",
		[]string{"cloudfront.net"},
		[]headerRule{
			{"x-amz-cf-id", nil, 0.65, "CloudFront request identifier"},
			{"x-amz-cf-pop", nil, 0.55, "CloudFront point of presence"},
			{"via", []string{"cloudfront"}, 0.45, "CloudFront Via header"},
			{"server", []string{"cloudfront"}, 0.55, "CloudFront edge server"},
		},
		[]string{"amazon"}},
	{"Azure Front Door",
		[]string{"azurefd.net", "azureedge.net", "msecnd.net"},
		[]headerRule{
			{"x-azure-ref", nil, 0.65, "Azure Front Door reference"},
			{"server", []string{"azurefd", "windows-azure"}, 0.45, "Azure edge server"},
		},
		[]string{"microsoft"}},
	{"Sucuri",
		[]string{"sucuri.net", "cloudproxy.sucuri.net"},
		[]headerRule{
			{"x-sucuri-id", nil, 0.65, "Sucuri site identifier"},
			{"x-sucuri-cache", nil, 0.40, "Sucuri cache status"},
			{"server", []string{"sucuri"}, 0.50, "Sucuri edge server"},
		},
		[]string{"sucuri"}},
	{"Imperva",
		[]string{"incapdns.net", "impervadns.net"},
		[]headerRule{
			{"x-iinfo", nil, 0.65, "Imperva incident info"},
			{"x-cdn", []string{"incapsula", "imperva"}, 0.55, "Imperva CDN identifier"},
		},
		[]string{"imperva", "incapsula"}},
	{"Bunny CDN",
		[]string{"b-cdn.net", "bunnycdn.com"},
		[]headerRule{
			{"server", []string{"bunnycdn"}, 0.60, "Bunny CDN edge server"},
			{"cdn-pullzone", nil, 0.55, "Bunny pull zone"},
			{"cdn-requestid", nil, 0.50, "Bunny request identifier"},
		},
		[]string{"bunny"}},
}

func matchesSuffix(value string, suffixes []string) (string, bool) {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	for _, suffix := range suffixes {
		suffix = strings.ToLower(suffix)
		if value == suffix || strings.HasSuffix(value, "."+suffix) {
			return suffix, true
		}
	}
	return "", false
}

func headerValue(headers map[string]string, name string) string {
	target := strings.ToLower(name)
	for key, value := range headers {
		if strings.ToLower(key) == target {
			return value
		}
	}
	return ""
}

// Detect assesses CDN presence from DNS, HTTP headers and TLS metadata.
func Detect(dnsInfo *model.DNSInfo, headers map[string]string, httpOK bool, tlsInfo *model.TLSInfo) *model.CDNResult {
	result := &model.CDNResult{
		State:              "UNKNOWN",
		Confidence:         "UNKNOWN",
		Signals:            []model.Signal{},
		Sources:            []string{},
		ProviderScores:     map[string]float64{},
		AmbiguousProviders: []string{},
		Collection: map[string]any{
			"dns_checked":  true,
			"dns_error":    dnsInfo.Error,
			"http_checked": httpOK,
			"tls_checked":  tlsInfo != nil && tlsInfo.Error == nil,
		},
		Errors:      []string{},
		Limitations: []string{},
		DetectedAt:  model.Now(),
		AssessedAt:  model.Now(),
	}
	result.Limitations = append(result.Limitations,
		"IP/ASN ownership was not verified; DNS, HTTP and TLS metadata are the only sources")
	result.Limitations = append(result.Limitations, "correlated signals from one source type are counted once")
	result.Limitations = append(result.Limitations, "absence of CDN indicators does not prove direct origin access")

	signals := []model.Signal{}
	for _, item := range providers {
		for _, cname := range dnsInfo.CNAMEChain {
			if suffix, ok := matchesSuffix(cname, item.cnameParts); ok {
				signals = append(signals, signal("dns", "cname", cname, 0.55, item.name,
					"dns:"+item.name, "CNAME chain contains provider suffix "+suffix))
				break
			}
		}
		if httpOK {
			for _, rule := range item.headers {
				value := headerValue(headers, rule.header)
				if value == "" {
					continue
				}
				if rule.contains != nil && !containsAny(value, rule.contains) {
					continue
				}
				signals = append(signals, signal("http_header", rule.header, truncate(value, 200),
					rule.weight, item.name, "http:"+item.name, rule.label))
			}
		}
		if tlsInfo != nil && tlsInfo.Error == nil {
			blob := strings.ToLower(joinValues(tlsInfo.Issuer) + " " + joinValues(tlsInfo.Subject))
			for _, marker := range item.tlsIssuers {
				if strings.Contains(blob, marker) {
					signals = append(signals, signal("tls", "certificate_issuer", truncate(blob, 200),
						0.30, item.name, "tls:"+item.name, "certificate issuer/subject matches provider marker"))
					break
				}
			}
		}
	}
	result.Signals = signals
	if len(signals) == 0 {
		if !httpOK {
			result.State = "UNKNOWN"
			result.Limitations = append(result.Limitations,
				"HTTP collection failed, so header/TLS indicators are unavailable")
			return result
		}
		result.State = "NOT_DETECTED"
		result.Confidence = "LOW"
		result.ConfidenceScore = 0.1
		return result
	}

	byProvider := map[string]map[string][]model.Signal{}
	for _, item := range signals {
		if item.Provider == nil {
			continue
		}
		if byProvider[*item.Provider] == nil {
			byProvider[*item.Provider] = map[string][]model.Signal{}
		}
		byProvider[*item.Provider][item.Source] = append(byProvider[*item.Provider][item.Source], item)
	}
	scores := map[string]float64{}
	for name, groups := range byProvider {
		total := 0.0
		for _, group := range groups {
			best := 0.0
			for _, item := range group {
				if item.Weight > best {
					best = item.Weight
				}
			}
			total += best
		}
		if total > 1.0 {
			total = 1.0
		}
		scores[name] = round3(total)
	}
	result.ProviderScores = scores
	sourceSet := map[string]bool{}
	for _, item := range signals {
		sourceSet[item.Source] = true
	}
	for source := range sourceSet {
		result.Sources = append(result.Sources, source)
	}
	sort.Strings(result.Sources)

	ranked := make([]string, 0, len(scores))
	for name := range scores {
		ranked = append(ranked, name)
	}
	sort.SliceStable(ranked, func(i, j int) bool { return scores[ranked[i]] > scores[ranked[j]] })
	if len(ranked) == 0 {
		result.State = "SUSPECTED"
		result.Confidence = "LOW"
		return result
	}
	top := ranked[0]
	topScore := scores[top]
	groups := byProvider[top]
	strongHTTP := 0
	for _, item := range groups["http_header"] {
		if item.Weight >= 0.5 {
			strongHTTP++
		}
	}
	independent := len(groups)
	name := top
	result.Provider = &name

	if len(ranked) > 1 && (topScore-scores[ranked[1]]) < 0.20 && scores[ranked[1]] >= 0.30 {
		result.State = "SUSPECTED"
		result.Confidence = "LOW"
		result.ConfidenceScore = topScore
		result.AmbiguousProviders = []string{ranked[0], ranked[1]}
		result.Limitations = append(result.Limitations,
			"provider attribution is ambiguous: multiple providers have similar independent evidence")
		return result
	}
	if independent >= 2 && topScore >= 0.70 && strongHTTP >= 1 {
		result.State = "DETECTED"
		if topScore >= 0.85 {
			result.Confidence = "HIGH"
		} else {
			result.Confidence = "MEDIUM"
		}
		result.ConfidenceScore = topScore
		return result
	}
	if independent == 1 && len(groups["http_header"]) >= 1 && strongHTTP >= 2 && topScore >= 0.55 {
		result.State = "DETECTED"
		result.Confidence = "MEDIUM"
		result.ConfidenceScore = topScore
		result.Limitations = append(result.Limitations,
			"provider identification relies on correlated HTTP headers; no independent DNS/TLS confirmation was available")
		return result
	}
	if independent >= 3 && topScore >= 0.60 {
		result.State = "DETECTED"
		result.Confidence = "MEDIUM"
		result.ConfidenceScore = topScore
		return result
	}
	result.State = "SUSPECTED"
	result.Confidence = "LOW"
	result.ConfidenceScore = topScore
	if independent == 1 {
		result.Limitations = append(result.Limitations,
			"only one independent evidence source is available; provider identification is not conclusive")
	} else if strongHTTP == 0 {
		result.Limitations = append(result.Limitations,
			"no strong provider-specific header was observed; identification is not conclusive")
	}
	return result
}

// Enrich records collection metadata in the CDN result.
func Enrich(result *model.CDNResult, dnsInfo *model.DNSInfo, httpResult map[string]any,
	tlsInfo *model.TLSInfo, waf *model.WAFResult, origin *model.OriginAttribution,
	reverseProxy *model.ReverseProxyResult, cdnAware bool) *model.CDNResult {
	result.CDNAware = cdnAware
	result.AssessedAt = model.Now()
	result.DNSObservations = map[string]any{
		"host":        dnsInfo.Host,
		"addresses":   dnsInfo.Addresses,
		"cname_chain": dnsInfo.CNAMEChain,
		"nameservers": dnsInfo.Nameservers,
		"error":       dnsInfo.Error,
		"checked_at":  dnsInfo.CheckedAt,
	}
	if httpResult != nil {
		result.HTTPObservations = httpResult
	}
	if tlsInfo != nil {
		result.TLSObservations = map[string]any{
			"subject": tlsInfo.Subject, "issuer": tlsInfo.Issuer, "san": tlsInfo.SAN,
			"version": tlsInfo.Version, "cipher": tlsInfo.Cipher, "not_after": tlsInfo.NotAfter,
			"metadata_complete": tlsInfo.MetadataComplete, "error": tlsInfo.Error,
			"checked_at": tlsInfo.CheckedAt,
		}
	}
	if reverseProxy != nil {
		if result.Collection == nil {
			result.Collection = map[string]any{}
		}
		if _, found := result.Collection["reverse_proxy"]; !found {
			result.Collection["reverse_proxy"] = reverseProxy
		}
	}
	if waf != nil {
		result.WAFInterference = map[string]any{
			"state": waf.State, "provider": waf.Provider,
			"blocked": waf.Blocked, "blocked_reason": waf.BlockedReason,
		}
	}
	if origin != nil {
		result.OriginAttribution = map[string]any{
			"confidence": origin.Confidence, "rationale": origin.Rationale,
			"method": origin.Method, "direct_origin": origin.DirectOrigin,
		}
	}
	errors := []string{}
	if dnsInfo.Error != nil {
		errors = append(errors, "dns: "+*dnsInfo.Error)
	}
	if tlsInfo != nil && tlsInfo.Error != nil {
		errors = append(errors, "tls: "+*tlsInfo.Error)
	}
	result.Errors = errors
	if result.State != "UNKNOWN" {
		result.DetectedAt = result.AssessedAt
	}
	return result
}

var reverseProxyMarkers = []headerRule{
	{"via", nil, 0.50, "Via header indicates an intermediary"},
	{"x-forwarded-for", nil, 0.45, "X-Forwarded-For indicates proxying"},
	{"x-real-ip", nil, 0.40, "X-Real-IP indicates proxying"},
	{"forwarded", nil, 0.45, "Forwarded header indicates proxying"},
	{"x-varnish", nil, 0.50, "Varnish cache/proxy header"},
	{"x-cache", nil, 0.25, "cache header indicates an intermediary"},
	{"age", nil, 0.15, "Age header suggests a cache"},
	{"server", []string{"nginx", "varnish", "haproxy", "traefik", "envoy"}, 0.30, "reverse-proxy server banner"},
}

// DetectReverseProxy reports intermediary evidence.
func DetectReverseProxy(headers map[string]string) *model.ReverseProxyResult {
	result := &model.ReverseProxyResult{Detected: false, Confidence: "UNKNOWN", Signals: []model.Signal{}, Limitations: []string{}}
	best := map[string]float64{}
	for _, rule := range reverseProxyMarkers {
		value := headerValue(headers, rule.header)
		if value == "" {
			continue
		}
		if rule.contains != nil && !containsAny(value, rule.contains) {
			continue
		}
		result.Signals = append(result.Signals, signal("http_header", rule.header, truncate(value, 200),
			rule.weight, "", "reverse_proxy", rule.label))
		if rule.weight > best[rule.header] {
			best[rule.header] = rule.weight
		}
	}
	score := 0.0
	for _, weight := range best {
		score += weight
	}
	result.Detected = score >= 0.45
	switch {
	case score >= 0.70:
		result.Confidence = "MEDIUM"
	case result.Detected:
		result.Confidence = "LOW"
	}
	if result.Detected {
		result.Limitations = append(result.Limitations,
			"reverse-proxy detection is heuristic; the immediate origin is not identified")
	} else {
		result.Limitations = append(result.Limitations,
			"no reverse-proxy indicators observed; this does not prove a direct connection")
	}
	return result
}

// WAFDetector assesses WAF interference.
type WAFDetector struct{}

var blockingStatuses = map[int]bool{403: true, 406: true, 409: true, 418: true, 429: true, 503: true}

type wafRule struct {
	header   string
	contains []string
	weight   float64
	detail   string
}

var wafMarkerHeaders = map[string][]wafRule{
	"Cloudflare WAF": {{"cf-mitigated", []string{"challenge", "block"}, 0.7, "Cloudflare mitigation header"}},
	"AWS WAF":        {{"x-amzn-waf-action", nil, 0.7, "AWS WAF action header"}},
	"Imperva": {
		{"x-iinfo", nil, 0.45, "Imperva incident info"},
		{"x-cdn", []string{"incapsula", "imperva"}, 0.4, "Imperva CDN"},
	},
	"Sucuri":      {{"x-sucuri-id", nil, 0.4, "Sucuri site id"}},
	"ModSecurity": {{"server", []string{"mod_security", "modsecurity"}, 0.5, "ModSecurity server marker"}},
}

var wafMarkerBody = map[string][]struct {
	token  string
	weight float64
	detail string
}{
	"Cloudflare WAF": {
		{"attention required! | cloudflare", 0.6, "Cloudflare block page"},
		{"cf-error-details", 0.5, "Cloudflare error details"},
		{"error 1020", 0.6, "Cloudflare access denied"},
	},
	"Akamai WAF": {
		{"reference #", 0.6, "Akamai reference number"},
		{"you don't have permission to access", 0.35, "Akamai-style access denial"},
	},
	"AWS WAF": {{"request blocked", 0.4, "AWS WAF block text"}},
	"Imperva": {
		{"incapsula incident id", 0.65, "Imperva incident identifier"},
		{"_incapsula_resource", 0.55, "Imperva challenge resource"},
	},
	"Sucuri": {
		{"access denied - sucuri website firewall", 0.7, "Sucuri block page"},
		{"sucuri website firewall", 0.5, "Sucuri firewall text"},
	},
	"ModSecurity": {
		{"modsecurity", 0.6, "ModSecurity signature"},
		{"not acceptable", 0.2, "generic 406 text"},
	},
	"F5 BIG-IP ASM": {
		{"the requested url was rejected", 0.55, "F5 rejection page"},
		{"support id", 0.3, "F5 support identifier"},
	},
}

// Assess evaluates WAF interference for one response.
func (WAFDetector) Assess(statusCode *int, headers map[string]string, body string,
	controlOK *bool, testWasSent bool) *model.WAFResult {
	result := &model.WAFResult{
		State: "UNKNOWN", Confidence: "UNKNOWN", Signals: []model.Signal{},
		StatusCode: statusCode, Limitations: []string{}, AssessedAt: model.Now(),
	}
	bodyLower := strings.ToLower(truncate(body, 20000))
	for provider, rules := range wafMarkerHeaders {
		for _, rule := range rules {
			value := headerValue(headers, rule.header)
			if value == "" {
				continue
			}
			if rule.contains != nil && !containsAny(value, rule.contains) {
				continue
			}
			name := provider
			group := "waf_header:" + provider
			result.Signals = append(result.Signals, model.Signal{
				Source: "http_header", Indicator: rule.header, Value: truncate(value, 200),
				Weight: rule.weight, Provider: &name, CorrelatedGroup: &group,
				Detail: rule.detail, Timestamp: model.Now(),
			})
		}
		for _, rule := range wafMarkerBody[provider] {
			if strings.Contains(bodyLower, rule.token) {
				name := provider
				group := "waf_body:" + provider
				result.Signals = append(result.Signals, model.Signal{
					Source: "http_body", Indicator: "block_page", Value: rule.token,
					Weight: rule.weight, Provider: &name, CorrelatedGroup: &group,
					Detail: rule.detail, Timestamp: model.Now(),
				})
			}
		}
	}

	scores := map[string]float64{}
	for _, item := range result.Signals {
		if item.Provider == nil {
			continue
		}
		if item.Weight > scores[*item.Provider] {
			scores[*item.Provider] = item.Weight
		}
	}
	blocking := statusCode != nil && blockingStatuses[*statusCode]
	if len(scores) > 0 {
		best := ""
		for name, score := range scores {
			if best == "" || score > scores[best] {
				best = name
			}
		}
		result.Provider = &best
		if blocking && scores[best] >= 0.5 {
			result.State = "DETECTED"
			result.Confidence = "MEDIUM"
		} else {
			result.State = "SUSPECTED"
			result.Confidence = "LOW"
		}
	} else if blocking && testWasSent {
		result.State = "SUSPECTED"
		result.Confidence = "LOW"
	} else {
		result.State = "NOT_DETECTED"
		result.Confidence = "LOW"
	}

	if testWasSent && controlOK != nil && *controlOK && blocking &&
		(len(scores) > 0 || (statusCode != nil && (*statusCode == 406 || *statusCode == 429))) {
		result.Blocked = true
		reason := "control request succeeded but the relevant test received HTTP " + itoa(*statusCode)
		if result.Provider != nil {
			reason += " with " + *result.Provider + " markers"
		} else {
			reason += " with a block-like status"
		}
		result.BlockedReason = reason
	}
	if len(result.Signals) == 0 {
		result.Limitations = append(result.Limitations, "no WAF-specific markers observed")
	}
	result.Limitations = append(result.Limitations,
		"WAF assessment is heuristic; an edge, origin or application may produce similar responses")
	if result.Blocked {
		result.Limitations = append(result.Limitations,
			"MITIGATED_OR_BLOCKED describes control interference only; origin vulnerability status is unknown")
	}
	return result
}

// AssessInterference compares a control request with the test request.
func (d WAFDetector) AssessInterference(controlOK bool, statusCode *int, headers map[string]string, body string, sent bool) *model.WAFResult {
	return d.Assess(statusCode, headers, body, &controlOK, sent)
}

// AssessOrigin attributes the analysed response to edge or origin.
func AssessOrigin(cdn *model.CDNResult, reverseProxy *model.ReverseProxyResult,
	waf *model.WAFResult, explicitOrigin bool) *model.OriginAttribution {
	limitations := []string{"a response attributed to the origin still reflects only the tested endpoint"}
	if explicitOrigin {
		return &model.OriginAttribution{
			Confidence: "HIGH", ConfidenceScore: 0.9,
			Rationale:    "The owner supplied an explicit origin IP and the scanner connected directly to it while presenting the target Host/SNI.",
			DirectOrigin: true, Method: "explicit_origin_ip",
			Limitations: append(limitations,
				"direct-origin testing was authorized explicitly; results do not describe the CDN edge",
				"the origin IP may still be shared, load-balanced, or fronted by another control"),
		}
	}
	switch cdn.State {
	case "DETECTED":
		provider := "A CDN"
		if cdn.Provider != nil {
			provider = *cdn.Provider
		}
		return &model.OriginAttribution{
			Confidence: "LOW", ConfidenceScore: 0.2,
			Rationale: provider + " was detected with multiple independent signals; the analyzed response is likely generated by the edge, not the origin.",
			Method:    "cdn_edge",
			Limitations: append(limitations,
				"the response may not represent origin software or configuration",
				"no origin bypass was attempted"),
		}
	case "SUSPECTED":
		provider := "unknown"
		if cdn.Provider != nil {
			provider = *cdn.Provider
		}
		rationale := "CDN/provider attribution (" + provider + ") is only suspected; the response might be an edge response."
		extra := []string{"ambiguous CDN evidence prevents high-confidence origin attribution"}
		if reverseProxy != nil && reverseProxy.Detected {
			rationale += " Reverse-proxy indicators were also observed."
		}
		return &model.OriginAttribution{
			Confidence: "LOW", ConfidenceScore: 0.35, Rationale: rationale,
			Method: "likely_edge", Limitations: append(limitations, extra...),
		}
	case "NOT_DETECTED":
		rationale := "No CDN indicators were detected, but this does not prove direct origin access; CNAME flattening, unlisted providers and reverse proxies can hide an edge."
		extra := []string{"absence of CDN indicators is not proof of direct origin access"}
		if reverseProxy != nil && reverseProxy.Detected {
			rationale += " A reverse proxy was detected."
			extra = append(extra, "a reverse proxy was observed, so the immediate origin is unknown")
		}
		if waf != nil && (waf.State == "DETECTED" || waf.State == "SUSPECTED") {
			rationale += " A WAF may still normalize or block responses."
			extra = append(extra, "WAF presence can alter response content")
		}
		return &model.OriginAttribution{
			Confidence: "MEDIUM", ConfidenceScore: 0.55, Rationale: rationale,
			Method: "no_cdn_detected", Limitations: append(limitations, extra...),
		}
	default:
		return &model.OriginAttribution{
			Confidence: "UNKNOWN", ConfidenceScore: 0.1,
			Rationale: "CDN infrastructure could not be assessed reliably; origin attribution is unknown.",
			Method:    "unknown",
			Limitations: append(limitations,
				"DNS or HTTP collection failed, so edge attribution is unknown"),
		}
	}
}

func signal(source, indicator, value string, weight float64, provider, group, detail string) model.Signal {
	item := model.Signal{
		Source: source, Indicator: indicator, Value: value, Weight: weight,
		Detail: detail, Timestamp: model.Now(),
	}
	if provider != "" {
		item.Provider = &provider
	}
	if group != "" {
		item.CorrelatedGroup = &group
	}
	return item
}

func containsAny(value string, tokens []string) bool {
	lowered := strings.ToLower(value)
	for _, token := range tokens {
		if strings.Contains(lowered, strings.ToLower(token)) {
			return true
		}
	}
	return false
}

func joinValues(values map[string]string) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, value)
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func round3(value float64) float64 { return float64(int64(value*1000+0.5)) / 1000 }

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	digits := []byte{}
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	if negative {
		return "-" + string(digits)
	}
	return string(digits)
}
