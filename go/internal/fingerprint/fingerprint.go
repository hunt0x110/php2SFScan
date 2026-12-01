// Package fingerprint performs passive technology detection with explicit
// evidence and confidence. It never guesses a SAPI from a generic Server header.
package fingerprint

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/knowledge"
)

var (
	phpVersionRe    = regexp.MustCompile(`(?i)\bPHP[/ ]v?(\d+\.\d+(?:\.\d+)?)([-+._][A-Za-z0-9.+~_-]+)?`)
	bareVersionRe   = regexp.MustCompile(`^v?(\d+\.\d+(?:\.\d+)?)`)
	phpInfoVersion  = regexp.MustCompile(`(?i)<td[^>]*>\s*PHP Version\s*</td>\s*<td[^>]*>\s*(\d+\.\d+(?:\.\d+)?)`)
	wpGeneratorRe   = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([0-9][0-9A-Za-z.\-]*)["']`)
	wpGeneratorRev  = regexp.MustCompile(`(?i)<meta[^>]+content=["']WordPress\s+([0-9][0-9A-Za-z.\-]*)["'][^>]+name=["']generator["']`)
	wpAssetVersion  = regexp.MustCompile(`(?i)/wp-includes/[^"'?\s]+\?[^"'\s]*\bver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	distroRe        = regexp.MustCompile(`(?i)(ubuntu|debian|\+deb\d*|\.deb\d*|\.el\d+|~dfsg|\.fc\d+|suse|amzn|alpine|centos|rhel)`)
	phpInfoSAPIRe   = regexp.MustCompile(`(?i)<t[dh][^>]*>\s*Server API\s*</t[dh]>\s*<t[dh][^>]*>\s*([^<]+)`)
	phpInfoSAPIText = regexp.MustCompile(`(?i)(?:^|[\r\n])\s*Server API\s*(?:=>|:)\s*([^\r\n<]+)`)
	phpMarkerRe     = regexp.MustCompile(`(?i)\.php(?:[?#"'\s]|$)`)
)

// SourcePriority ranks version-disclosure sources.
var SourcePriority = []string{
	"header:x-powered-by", "header:server", "header:x-php-version", "body:phpinfo",
}

type sapiPattern struct {
	sapi       string
	persistent *bool
	pattern    *regexp.Regexp
}

var sapiHeaderPatterns = []sapiPattern{
	{"php-fpm", boolPtr(true), regexp.MustCompile(`(?i)\bphp[-_ ]?fpm\b|\bfpm(?:[-_/ ]?fcgi)?\b`)},
	{"apache2handler", boolPtr(true), regexp.MustCompile(`(?i)\bapache2handler\b|\bmod_php\b`)},
	{"litespeed", boolPtr(true), regexp.MustCompile(`(?i)\blsapi\b`)},
	{"cgi-fcgi", nil, regexp.MustCompile(`(?i)\bcgi[-_/ ]?fcgi\b|\bfastcgi\b`)},
	{"cgi", boolPtr(false), regexp.MustCompile(`(?i)\bphp[-_ ]?cgi\b|\bcgi(?:[/ ]|$)`)},
}

func boolPtr(value bool) *bool    { return &value }
func strPtr(value string) *string { return &value }

// PHPFingerprint is the PHP technology assessment.
type PHPFingerprint struct {
	Detected            bool                                `json:"detected"`
	Possible            bool                                `json:"possible"`
	Assessment          string                              `json:"assessment"`
	Version             *string                             `json:"version"`
	VersionFull         *string                             `json:"version_full"`
	Source              *string                             `json:"source"`
	Server              *string                             `json:"server"`
	SAPI                *string                             `json:"sapi"`
	SAPISource          *string                             `json:"sapi_source"`
	SAPIConfidence      string                              `json:"sapi_confidence"`
	PersistentWorker    *bool                               `json:"persistent_worker"`
	DistroMarker        *string                             `json:"distro_marker"`
	Signals             []string                            `json:"signals"`
	Conflicts           []string                            `json:"conflicts"`
	Confidence          string                              `json:"confidence"`
	VersionSources      []string                            `json:"version_sources"`
	VersionConfidence   string                              `json:"version_confidence"`
	Classification      knowledge.Classification            `json:"classification"`
	ClassificationByCVE map[string]knowledge.Classification `json:"classification_by_cve"`
	DeepSources         []string                            `json:"deep_sources,omitempty"`
	Synthetic           bool                                `json:"synthetic,omitempty"`
}

// WordPressFingerprint is the WordPress technology assessment.
type WordPressFingerprint struct {
	Detected       bool                     `json:"detected"`
	Possible       bool                     `json:"possible"`
	Assessment     string                   `json:"assessment"`
	Version        *string                  `json:"version"`
	Source         *string                  `json:"source"`
	Signals        []string                 `json:"signals"`
	Conflicts      []string                 `json:"conflicts"`
	Confidence     string                   `json:"confidence"`
	Classification knowledge.Classification `json:"classification"`
	DeepSources    []string                 `json:"deep_sources,omitempty"`
	Synthetic      bool                     `json:"synthetic,omitempty"`
}

// ToMap renders any value as a JSON-style map for the report.
func ToMap(value any) map[string]any {
	data, err := json.Marshal(value)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return map[string]any{}
	}
	return out
}

func lowerHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		out[strings.ToLower(key)] = value
	}
	return out
}

type versionObservation struct {
	version string
	source  string
	raw     string
}

func phpVersionObservations(lower map[string]string, body string) []versionObservation {
	observations := []versionObservation{}
	for _, header := range []string{"x-powered-by", "server", "x-php-version"} {
		value := lower[header]
		if value == "" {
			continue
		}
		match := phpVersionRe.FindStringSubmatch(value)
		if match == nil && header == "x-php-version" {
			match = bareVersionRe.FindStringSubmatch(strings.TrimSpace(value))
		}
		if match != nil {
			observations = append(observations, versionObservation{
				version: match[1],
				source:  "header:" + header,
				raw:     value,
			})
		}
	}
	if match := phpInfoVersion.FindStringSubmatch(body); match != nil {
		observations = append(observations, versionObservation{
			version: match[1],
			source:  "body:phpinfo",
			raw:     "Server API table",
		})
	}
	return observations
}

func sourceRank(source string) int {
	for index, item := range SourcePriority {
		if item == source {
			return index
		}
	}
	return len(SourcePriority)
}

// selectVersion picks the best-corroborated version and reports conflicts.
func selectVersion(observations []versionObservation) (*versionObservation, []string, string) {
	if len(observations) == 0 {
		return nil, nil, "UNKNOWN"
	}
	grouped := map[string][]versionObservation{}
	for _, item := range observations {
		grouped[item.version] = append(grouped[item.version], item)
	}
	versions := make([]string, 0, len(grouped))
	for version := range grouped {
		versions = append(versions, version)
	}
	sort.SliceStable(versions, func(i, j int) bool {
		left, right := grouped[versions[i]], grouped[versions[j]]
		if len(left) != len(right) {
			return len(left) > len(right)
		}
		return sourceRank(left[0].source) < sourceRank(right[0].source)
	})
	chosenVersion := versions[0]
	chosenItems := grouped[chosenVersion]
	chosen := chosenItems[0]
	for _, item := range chosenItems {
		if sourceRank(item.source) < sourceRank(chosen.source) {
			chosen = item
		}
	}
	var conflicts []string
	if len(grouped) > 1 {
		rendered := make([]string, 0, len(observations))
		for _, item := range observations {
			rendered = append(rendered, item.source+"="+item.version)
		}
		conflicts = append(conflicts, "Conflicting PHP version observations: "+strings.Join(rendered, ", "))
	}
	confidence := "MEDIUM"
	if len(chosenItems) >= 2 {
		confidence = "HIGH"
	}
	selected := chosen
	return &selected, conflicts, confidence
}

func normalizeSAPI(value string) (*string, *bool) {
	lowered := strings.ToLower(strings.TrimSpace(value))
	if lowered == "" {
		return nil, nil
	}
	if strings.Contains(lowered, "fpm") {
		return strPtr("php-fpm"), boolPtr(true)
	}
	if strings.Contains(lowered, "apache2handler") || strings.Contains(lowered, "mod_php") ||
		(strings.Contains(lowered, "apache") && strings.Contains(lowered, "handler")) {
		return strPtr("apache2handler"), boolPtr(true)
	}
	if strings.Contains(lowered, "litespeed") || regexp.MustCompile(`\blsapi\b`).MatchString(lowered) {
		return strPtr("litespeed"), boolPtr(true)
	}
	if strings.Contains(lowered, "cgi") && strings.Contains(lowered, "fastcgi") {
		return strPtr("cgi-fcgi"), nil
	}
	if regexp.MustCompile(`\bphp[-_ ]?cgi\b`).MatchString(lowered) || regexp.MustCompile(`\bcgi\b`).MatchString(lowered) {
		return strPtr("cgi"), boolPtr(false)
	}
	if regexp.MustCompile(`\bfastcgi\b`).MatchString(lowered) {
		return strPtr("cgi-fcgi"), nil
	}
	if regexp.MustCompile(`\bcli\b`).MatchString(lowered) {
		return strPtr("cli"), boolPtr(false)
	}
	return nil, nil
}

type sapiObservation struct {
	sapi       string
	persistent *bool
	source     string
	confidence string
	raw        string
}

func sapiFromBody(body string) *sapiObservation {
	match := phpInfoSAPIRe.FindStringSubmatch(body)
	if match == nil {
		match = phpInfoSAPIText.FindStringSubmatch(body)
	}
	if match == nil {
		return nil
	}
	raw := strings.TrimSpace(match[1])
	sapi, persistent := normalizeSAPI(raw)
	if sapi == nil {
		return nil
	}
	return &sapiObservation{sapi: *sapi, persistent: persistent, source: "body:phpinfo-server-api", confidence: "HIGH", raw: raw}
}

func sapiFromHeaders(lower map[string]string) []sapiObservation {
	observations := []sapiObservation{}
	for _, header := range []string{"x-powered-by", "server", "x-php-version"} {
		raw := lower[header]
		if raw == "" {
			continue
		}
		for _, pattern := range sapiHeaderPatterns {
			if pattern.pattern.MatchString(raw) {
				observations = append(observations, sapiObservation{
					sapi: pattern.sapi, persistent: pattern.persistent,
					source: "header:" + header, confidence: "MEDIUM", raw: raw,
				})
				break
			}
		}
	}
	return observations
}

func selectSAPI(observations []sapiObservation) (*sapiObservation, *string) {
	if len(observations) == 0 {
		return nil, nil
	}
	distinct := map[string]bool{}
	for _, item := range observations {
		distinct[item.sapi] = true
	}
	if len(distinct) == 1 {
		selected := observations[0]
		return &selected, nil
	}
	rendered := make([]string, 0, len(observations))
	for _, item := range observations {
		rendered = append(rendered, item.source+"="+item.raw)
	}
	conflict := "Contradictory PHP SAPI evidence: " + strings.Join(rendered, ", ")
	ranks := map[string]int{"HIGH": 3, "MEDIUM": 2, "LOW": 1}
	top := 0
	for _, item := range observations {
		if ranks[item.confidence] > top {
			top = ranks[item.confidence]
		}
	}
	topItems := []sapiObservation{}
	for _, item := range observations {
		if ranks[item.confidence] == top {
			topItems = append(topItems, item)
		}
	}
	topDistinct := map[string]bool{}
	for _, item := range topItems {
		topDistinct[item.sapi] = true
	}
	if len(topDistinct) != 1 {
		return nil, &conflict
	}
	selected := topItems[0]
	return &selected, &conflict
}

func insufficientEvidence(headers map[string]string, body string, statusCode *int) bool {
	if statusCode == nil || *statusCode >= 500 {
		return true
	}
	if body != "" {
		return false
	}
	for key := range headers {
		switch strings.ToLower(key) {
		case "x-powered-by", "x-php-version", "set-cookie", "x-pingback", "x-generator":
			return false
		}
	}
	return true
}

// PHP builds the PHP fingerprint for one response.
func PHP(headers map[string]string, body string, statusCode *int) *PHPFingerprint {
	lower := lowerHeaders(headers)
	out := &PHPFingerprint{
		Assessment:          "NOT_DETECTED",
		Signals:             []string{},
		Conflicts:           []string{},
		Confidence:          "UNKNOWN",
		SAPIConfidence:      "UNKNOWN",
		VersionSources:      []string{},
		VersionConfidence:   "UNKNOWN",
		ClassificationByCVE: map[string]knowledge.Classification{},
	}
	if server := lower["server"]; server != "" {
		out.Server = &server
	}

	observations := phpVersionObservations(lower, body)
	for _, item := range observations {
		out.VersionSources = append(out.VersionSources, item.source)
	}
	selected, conflicts, versionConfidence := selectVersion(observations)
	if selected != nil {
		out.Detected = true
		out.Version = strPtr(selected.version)
		out.VersionFull = strPtr(selected.version)
		out.Source = strPtr(selected.source)
		out.Confidence = "MEDIUM"
		out.VersionConfidence = versionConfidence
		out.Signals = append(out.Signals, selected.source+"="+selected.raw)
		for _, item := range observations {
			if item.source != selected.source {
				out.Signals = append(out.Signals, "version:"+item.source+"="+item.version)
			}
		}
		out.Conflicts = append(out.Conflicts, conflicts...)
	}

	if !out.Detected {
		xpb := strings.ToLower(lower["x-powered-by"])
		server := strings.ToLower(lower["server"])
		cookie := strings.ToLower(lower["set-cookie"])
		if strings.Contains(xpb, "php") || strings.Contains(server, "php") || lower["x-php-version"] != "" {
			out.Detected = true
			out.Source = strPtr("header:php-marker")
			out.Signals = append(out.Signals, "header:php-marker")
			out.Confidence = "LOW"
		} else if strings.Contains(cookie, "phpsessid") {
			out.Detected = true
			out.Source = strPtr("cookie:PHPSESSID")
			out.Signals = append(out.Signals, "cookie:PHPSESSID")
			out.Confidence = "MEDIUM"
		} else if phpMarkerRe.MatchString(body) {
			out.Possible = true
			out.Signals = append(out.Signals, "body:.php-reference")
			out.Confidence = "LOW"
		}
	}

	blob := strings.Join([]string{lower["server"], lower["x-powered-by"], deref(out.VersionFull)}, " ")
	if match := distroRe.FindStringSubmatch(blob); match != nil {
		out.DistroMarker = strPtr(strings.ToLower(match[1]))
	}

	observations2 := []sapiObservation{}
	if bodySAPI := sapiFromBody(body); bodySAPI != nil {
		observations2 = append(observations2, *bodySAPI)
	}
	observations2 = append(observations2, sapiFromHeaders(lower)...)
	selectedSAPI, sapiConflict := selectSAPI(observations2)
	for _, item := range observations2 {
		out.Signals = append(out.Signals, "sapi:"+item.source+"="+item.raw)
	}
	if selectedSAPI != nil {
		out.SAPI = strPtr(selectedSAPI.sapi)
		out.SAPISource = strPtr(selectedSAPI.source)
		out.SAPIConfidence = selectedSAPI.confidence
		out.PersistentWorker = selectedSAPI.persistent
		out.Signals = append(out.Signals, "persistent-worker:"+boolText(selectedSAPI.persistent))
	}
	if sapiConflict != nil {
		out.Conflicts = append(out.Conflicts, *sapiConflict)
	}

	if xpbValue := lower["x-powered-by"]; out.Detected && xpbValue != "" && !strings.Contains(strings.ToLower(xpbValue), "php") {
		markers := strings.ToLower(strings.Join([]string{lower["server"], lower["x-php-version"], deref(out.VersionFull)}, " "))
		if strings.Contains(markers, "php") {
			out.Conflicts = append(out.Conflicts,
				"X-Powered-By advertises a non-PHP stack while other headers carry PHP markers.")
		}
	}

	switch {
	case out.Detected:
		out.Assessment = "DETECTED"
	case out.Possible:
		out.Assessment = "POSSIBLE"
	case insufficientEvidence(headers, body, statusCode):
		out.Assessment = "INSUFFICIENT_EVIDENCE"
	default:
		out.Assessment = "NOT_DETECTED"
	}

	version := deref(out.Version)
	out.Classification = knowledge.ClassifyPHP(version, deref(out.DistroMarker), "")
	for _, cve := range []string{"CVE-2026-109618", "CVE-2026-109619"} {
		out.ClassificationByCVE[cve] = knowledge.ClassifyPHP(version, deref(out.DistroMarker), cve)
	}
	if out.Classification.BackportRisk {
		out.Signals = append(out.Signals, "distro:backport-risk")
	}
	return out
}

// WordPress builds the WordPress fingerprint for one response.
func WordPress(headers map[string]string, body string, statusCode *int) *WordPressFingerprint {
	lower := lowerHeaders(headers)
	out := &WordPressFingerprint{
		Assessment: "NOT_DETECTED",
		Signals:    []string{},
		Conflicts:  []string{},
		Confidence: "UNKNOWN",
	}
	strong := false
	if match := wpGeneratorRe.FindStringSubmatch(body); match != nil {
		out.Detected = true
		strong = true
		out.Version = strPtr(strings.TrimRight(match[1], "/"))
		out.Source = strPtr("meta:generator")
		out.Signals = append(out.Signals, "meta:generator")
		out.Confidence = "MEDIUM"
	} else if match := wpGeneratorRev.FindStringSubmatch(body); match != nil {
		out.Detected = true
		strong = true
		out.Version = strPtr(strings.TrimRight(match[1], "/"))
		out.Source = strPtr("meta:generator")
		out.Signals = append(out.Signals, "meta:generator")
		out.Confidence = "MEDIUM"
	}
	if out.Version == nil {
		if match := wpAssetVersion.FindStringSubmatch(body); match != nil {
			out.Detected = true
			strong = true
			out.Version = strPtr(match[1])
			out.Source = strPtr("asset:wp-includes-version")
			out.Signals = append(out.Signals, "asset:wp-includes-version")
			out.Confidence = "LOW"
		}
	}

	weakMarkers := []struct{ token, label string }{
		{"wp-content", "body:wp-content"},
		{"wp-includes", "body:wp-includes"},
		{"/wp-json", "body:wp-json"},
		{"wp-login.php", "body:wp-login"},
	}
	weakCount := 0
	for _, marker := range weakMarkers {
		if strings.Contains(body, marker.token) && !contains(out.Signals, marker.label) {
			out.Signals = append(out.Signals, marker.label)
			weakCount++
		}
	}
	if weakCount >= 2 {
		out.Detected = true
	} else if weakCount == 1 && !out.Detected {
		out.Possible = true
	}

	if lower["x-pingback"] != "" || strings.Contains(strings.ToLower(lower["set-cookie"]), "wordpress_test_cookie") {
		out.Detected = true
		strong = true
		out.Signals = append(out.Signals, "header:wordpress-marker")
	}
	if strings.Contains(lower["link"], "wp-json") {
		out.Detected = true
		strong = true
		out.Signals = append(out.Signals, "header:link-wp-json")
	}

	loweredBody := strings.ToLower(body)
	if strong && (strings.Contains(loweredBody, `content="drupal`) || strings.Contains(loweredBody, `content="joomla`)) {
		out.Conflicts = append(out.Conflicts,
			"WordPress-specific indicators coexist with a different CMS generator tag.")
	}
	if out.Detected && out.Version == nil {
		out.Confidence = "LOW"
	}
	switch {
	case out.Detected:
		out.Assessment = "DETECTED"
	case out.Possible:
		out.Assessment = "POSSIBLE"
	case insufficientEvidence(headers, body, statusCode):
		out.Assessment = "INSUFFICIENT_EVIDENCE"
	default:
		out.Assessment = "NOT_DETECTED"
	}
	out.Classification = knowledge.ClassifyWordPress(deref(out.Version))
	return out
}

// MergePHP folds deep same-origin observations into the primary fingerprint.
func MergePHP(primary *PHPFingerprint, extras []*PHPFingerprint) *PHPFingerprint {
	merged := *primary
	merged.Signals = append([]string{}, primary.Signals...)
	merged.Conflicts = append([]string{}, primary.Conflicts...)
	sources := []string{}
	if primary.Source != nil {
		sources = append(sources, *primary.Source)
	}
	if merged.Version == nil {
		var chosen *PHPFingerprint
		for _, extra := range extras {
			if extra != nil && extra.Detected && extra.Version != nil {
				chosen = extra
				break
			}
		}
		if chosen == nil {
			for _, extra := range extras {
				if extra != nil && extra.Detected {
					chosen = extra
					break
				}
			}
		}
		if chosen != nil {
			merged.Detected = chosen.Detected
			merged.Possible = chosen.Possible
			merged.Version = chosen.Version
			merged.VersionFull = chosen.VersionFull
			merged.Source = chosen.Source
			merged.Confidence = chosen.Confidence
			merged.VersionConfidence = chosen.VersionConfidence
			merged.VersionSources = chosen.VersionSources
			merged.SAPI = chosen.SAPI
			merged.SAPISource = chosen.SAPISource
			merged.SAPIConfidence = chosen.SAPIConfidence
			merged.PersistentWorker = chosen.PersistentWorker
			merged.DistroMarker = chosen.DistroMarker
			merged.Classification = chosen.Classification
			merged.ClassificationByCVE = chosen.ClassificationByCVE
		}
	}
	versions := map[string]bool{}
	if merged.Detected && merged.Version != nil {
		versions[*merged.Version] = true
	}
	for _, extra := range extras {
		if extra == nil || !extra.Detected {
			continue
		}
		if extra.Source != nil && !contains(sources, *extra.Source) {
			sources = append(sources, *extra.Source)
		}
		if extra.Version != nil {
			versions[*extra.Version] = true
		}
		for _, signal := range extra.Signals {
			tagged := "deep:" + signal
			if !contains(merged.Signals, tagged) {
				merged.Signals = append(merged.Signals, tagged)
			}
		}
	}
	if len(versions) > 1 {
		sorted := make([]string, 0, len(versions))
		for version := range versions {
			sorted = append(sorted, version)
		}
		sort.Strings(sorted)
		merged.Conflicts = append(merged.Conflicts,
			"php responses disclosed different versions: "+strings.Join(sorted, ", "))
	}
	if merged.Detected {
		merged.Assessment = "DETECTED"
	} else if merged.Possible {
		merged.Assessment = "POSSIBLE"
	}
	merged.DeepSources = sources
	return &merged
}

// MergeWP folds deep same-origin observations into the primary fingerprint.
func MergeWP(primary *WordPressFingerprint, extras []*WordPressFingerprint) *WordPressFingerprint {
	merged := *primary
	merged.Signals = append([]string{}, primary.Signals...)
	merged.Conflicts = append([]string{}, primary.Conflicts...)
	sources := []string{}
	if primary.Source != nil {
		sources = append(sources, *primary.Source)
	}
	if merged.Version == nil {
		for _, extra := range extras {
			if extra != nil && extra.Detected && extra.Version != nil {
				merged.Detected = true
				merged.Version = extra.Version
				merged.Source = extra.Source
				merged.Confidence = extra.Confidence
				merged.Classification = extra.Classification
				break
			}
		}
	}
	versions := map[string]bool{}
	if merged.Detected && merged.Version != nil {
		versions[*merged.Version] = true
	}
	for _, extra := range extras {
		if extra == nil || !extra.Detected {
			continue
		}
		if extra.Source != nil && !contains(sources, *extra.Source) {
			sources = append(sources, *extra.Source)
		}
		if extra.Version != nil {
			versions[*extra.Version] = true
		}
		for _, signal := range extra.Signals {
			tagged := "deep:" + signal
			if !contains(merged.Signals, tagged) {
				merged.Signals = append(merged.Signals, tagged)
			}
		}
	}
	if len(versions) > 1 {
		sorted := make([]string, 0, len(versions))
		for version := range versions {
			sorted = append(sorted, version)
		}
		sort.Strings(sorted)
		merged.Conflicts = append(merged.Conflicts,
			"wordpress responses disclosed different versions: "+strings.Join(sorted, ", "))
	}
	if merged.Detected {
		merged.Assessment = "DETECTED"
	} else if merged.Possible {
		merged.Assessment = "POSSIBLE"
	}
	merged.DeepSources = sources
	return &merged
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func boolText(value *bool) string {
	if value == nil {
		return "unknown"
	}
	if *value {
		return "True"
	}
	return "False"
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

// ParseStatus is a small helper for building synthetic responses in tests.
func ParseStatus(value int) *int { return &value }
