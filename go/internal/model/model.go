// Package model defines the report schema shared with the Python build.
package model

import (
	"sort"
	"time"
)

// Verdicts are the only terminal states a finding may carry.
var Verdicts = []string{
	"CONFIRMED_VULNERABLE",
	"LIKELY_VULNERABLE",
	"POTENTIALLY_VULNERABLE",
	"NOT_DETECTED",
	"INCONCLUSIVE",
	"MITIGATED_OR_BLOCKED",
	"NOT_APPLICABLE",
}

// VerdictDefinitions documents what each verdict means.
var VerdictDefinitions = map[string]string{
	"CONFIRMED_VULNERABLE":   "Behavioral evidence satisfied the vulnerability-specific policy. For XSS this means the reflected injection itself was reproduced; it does NOT mean the downstream RCE chain was verified.",
	"LIKELY_VULNERABLE":      "Strong but incomplete behavioral evidence, or a vulnerability-specific signal that cannot safely be turned into a full confirmation.",
	"POTENTIALLY_VULNERABLE": "Version/configuration suspicion or weak behavioral evidence only. No exploitability conclusion is justified.",
	"NOT_DETECTED":           "The implemented test did not observe its detection criteria. This is NOT proof that the target is safe or unaffected.",
	"INCONCLUSIVE":           "Evidence was insufficient, contradictory, or the test could not be completed reliably.",
	"MITIGATED_OR_BLOCKED":   "A security control demonstrably prevented the relevant test from proceeding. The origin's vulnerability status remains unknown.",
	"NOT_APPLICABLE":         "The prerequisite component or technology was not established, so the vulnerability-specific test could not be executed. This is neither a negative result nor proof of safety.",
}

const (
	ToolName        = "php2SFScan"
	SchemaVersion   = "2.0"
	ToolVersion     = "2.1.0"
	ToolAuthor      = "Rez Hunting"
	ToolGitHub      = "https://github.com/hunt0x110"
	RedactionPolicy = "Authorization, Cookie, Set-Cookie, Proxy-Authorization and X-Api-Key header values are redacted. Body excerpts are capped and common credential/query fields are masked."
)

// Now returns a UTC timestamp in the same shape the Python build emits.
func Now() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}

// Signal is one piece of infrastructure evidence.
type Signal struct {
	Source          string  `json:"source"`
	Indicator       string  `json:"indicator"`
	Value           string  `json:"value"`
	Weight          float64 `json:"weight"`
	Provider        *string `json:"provider"`
	CorrelatedGroup *string `json:"correlated_group"`
	Timestamp       string  `json:"timestamp"`
	Detail          string  `json:"detail"`
}

// CDNResult is the CDN-aware infrastructure assessment.
type CDNResult struct {
	State              string             `json:"state"`
	Provider           *string            `json:"provider"`
	Confidence         string             `json:"confidence"`
	ConfidenceScore    float64            `json:"confidence_score"`
	Signals            []Signal           `json:"signals"`
	Sources            []string           `json:"sources"`
	ProviderScores     map[string]float64 `json:"provider_scores"`
	AmbiguousProviders []string           `json:"ambiguous_providers"`
	Collection         map[string]any     `json:"collection"`
	DNSObservations    map[string]any     `json:"dns_observations"`
	HTTPObservations   map[string]any     `json:"http_observations"`
	TLSObservations    map[string]any     `json:"tls_observations"`
	WAFInterference    map[string]any     `json:"waf_interference"`
	OriginAttribution  map[string]any     `json:"origin_attribution"`
	Errors             []string           `json:"errors"`
	Limitations        []string           `json:"limitations"`
	CDNAware           bool               `json:"cdn_aware"`
	DetectedAt         string             `json:"detected_at"`
	AssessedAt         string             `json:"assessed_at"`
}

// WAFResult is the WAF assessment, kept separate from CDN detection.
type WAFResult struct {
	State         string   `json:"state"`
	Provider      *string  `json:"provider"`
	Confidence    string   `json:"confidence"`
	Signals       []Signal `json:"signals"`
	Blocked       bool     `json:"blocked"`
	BlockedReason string   `json:"blocked_reason"`
	StatusCode    *int     `json:"status_code"`
	Limitations   []string `json:"limitations"`
	AssessedAt    string   `json:"assessed_at"`
}

// OriginAttribution records how confident we are about origin vs edge.
type OriginAttribution struct {
	Confidence      string   `json:"confidence"`
	ConfidenceScore float64  `json:"confidence_score"`
	Rationale       string   `json:"rationale"`
	DirectOrigin    bool     `json:"direct_origin"`
	Method          string   `json:"method"`
	Limitations     []string `json:"limitations"`
}

// DNSInfo is the bounded resolution result.
type DNSInfo struct {
	Host        string   `json:"host"`
	Addresses   []string `json:"addresses"`
	CNAMEChain  []string `json:"cname_chain"`
	Nameservers []string `json:"nameservers"`
	Error       *string  `json:"error"`
	Source      string   `json:"source"`
	CheckedAt   string   `json:"checked_at"`
}

// TLSInfo is the certificate metadata observation.
type TLSInfo struct {
	Host             string            `json:"host"`
	Port             int               `json:"port"`
	Subject          map[string]string `json:"subject"`
	Issuer           map[string]string `json:"issuer"`
	SAN              []string          `json:"san"`
	NotBefore        *string           `json:"not_before"`
	NotAfter         *string           `json:"not_after"`
	Version          *string           `json:"version"`
	Cipher           *string           `json:"cipher"`
	Serial           *string           `json:"serial"`
	MetadataComplete bool              `json:"metadata_complete"`
	Error            *string           `json:"error"`
	CheckedAt        string            `json:"checked_at"`
}

// ReverseProxyResult records intermediary evidence.
type ReverseProxyResult struct {
	Detected    bool     `json:"detected"`
	Confidence  string   `json:"confidence"`
	Signals     []Signal `json:"signals"`
	Limitations []string `json:"limitations"`
}

// Evidence is what a detector submits. Detectors never set a verdict.
type Evidence struct {
	VulnID            string             `json:"vuln_id"`
	Target            string             `json:"target"`
	Endpoint          *string            `json:"endpoint"`
	DetectionMethod   string             `json:"detection_method"`
	Observed          []string           `json:"observed"`
	Expected          []string           `json:"expected"`
	ResponseStatus    *int               `json:"response_status"`
	ResponseHeaders   map[string]string  `json:"response_headers"`
	CDN               *CDNResult         `json:"cdn"`
	WAF               *WAFResult         `json:"waf"`
	OriginAttribution *OriginAttribution `json:"origin_attribution"`
	Reproducibility   string             `json:"reproducibility"`
	Behavioral        bool               `json:"behavioral"`
	VersionBased      bool               `json:"version_based"`
	VersionState      string             `json:"version_state"`
	VersionValue      *string            `json:"version_value"`
	VersionSource     *string            `json:"version_source"`
	Blocked           bool               `json:"blocked"`
	BlockReason       string             `json:"block_reason"`
	ControlOK         bool               `json:"control_ok"`
	Timeout           bool               `json:"timeout"`
	DNSFailure        bool               `json:"dns_failure"`
	ConnectionError   bool               `json:"connection_error"`
	TestCompleted     bool               `json:"test_completed"`
	Contradictions    []string           `json:"contradictions"`
	Limitations       []string           `json:"limitations"`
	AttackPathType    string             `json:"attack_path_type"`
	Extra             map[string]any     `json:"extra"`
	Synthetic         bool               `json:"synthetic"`
	Timestamp         string             `json:"timestamp"`
}

// Check is one validation step.
type Check struct {
	Check  string `json:"check"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// ValidationDecision is produced only by the validation engine.
type ValidationDecision struct {
	VulnID          string   `json:"vuln_id"`
	Verdict         string   `json:"verdict"`
	Confidence      string   `json:"confidence"`
	ConfidenceScore float64  `json:"confidence_score"`
	Rationale       string   `json:"rationale"`
	Limitations     []string `json:"limitations"`
	Contradictions  []string `json:"contradictions"`
	Checks          []Check  `json:"checks"`
	Policy          string   `json:"policy"`
	DecidedAt       string   `json:"decided_at"`
}

// ExploitRequirement is one prerequisite of the documented exploit chain.
type ExploitRequirement struct {
	Key         string `json:"key"`
	Description string `json:"description"`
	State       string `json:"state"`
	Detail      string `json:"detail"`
}

// Exploitability summarises which prerequisites were observed.
type Exploitability struct {
	StageReached      string               `json:"stage_reached"`
	RequirementsMet   int                  `json:"requirements_met"`
	RequirementsTotal int                  `json:"requirements_total"`
	Requirements      []ExploitRequirement `json:"requirements"`
	VerifiedSteps     []string             `json:"verified_steps"`
	UnverifiedSteps   []string             `json:"unverified_steps"`
	NextSteps         []string             `json:"next_steps"`
	Note              string               `json:"note"`
}

// Finding is the assembled, user-facing result.
type Finding struct {
	VulnID                     string             `json:"vuln_id"`
	Name                       string             `json:"name"`
	AffectedComponent          string             `json:"affected_component"`
	Target                     string             `json:"target"`
	Endpoint                   *string            `json:"endpoint"`
	Verdict                    string             `json:"verdict"`
	Confidence                 string             `json:"confidence"`
	ConfidenceScore            float64            `json:"confidence_score"`
	DetectionMethod            string             `json:"detection_method"`
	EvidenceType               string             `json:"evidence_type"`
	VersionBased               bool               `json:"version_based"`
	Behavioral                 bool               `json:"behavioral"`
	Evidence                   []string           `json:"evidence"`
	ExpectedEvidence           []string           `json:"expected_evidence"`
	ResponseStatus             *int               `json:"response_status"`
	ResponseHeaders            map[string]string  `json:"response_headers"`
	CDNContext                 *CDNResult         `json:"cdn_context"`
	WAFInterference            *WAFResult         `json:"waf_interference"`
	OriginAttributionConf      string             `json:"origin_attribution_confidence"`
	OriginAttributionRationale string             `json:"origin_attribution_rationale"`
	Reproducibility            string             `json:"reproducibility"`
	Validation                 ValidationDecision `json:"validation"`
	ValidationRationale        string             `json:"validation_rationale"`
	Contradictions             []string           `json:"contradictions"`
	Limitations                []string           `json:"limitations"`
	Remediation                []string           `json:"remediation"`
	References                 []string           `json:"references"`
	AttackPathType             string             `json:"attack_path_type"`
	AttackPathSummary          string             `json:"attack_path_summary"`
	ExploitChainVerified       bool               `json:"exploit_chain_verified"`
	Exploitability             Exploitability     `json:"exploitability"`
	Preconditions              []string           `json:"preconditions"`
	Impact                     string             `json:"impact"`
	SafeValidation             string             `json:"safe_validation"`
	SafeValidationAvailable    bool               `json:"safe_validation_available"`
	SafeValidationMethod       string             `json:"safe_validation_method"`
	SafeValidationResult       map[string]any     `json:"safe_validation_result"`
	PatchedVersion             *string            `json:"patched_version"`
	Synthetic                  bool               `json:"synthetic"`
	Timestamp                  string             `json:"timestamp"`
}

// TestOutcome is the per-stage record.
type TestOutcome struct {
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Detail      string   `json:"detail"`
	Requests    int      `json:"requests"`
	Verdicts    []string `json:"verdicts"`
	StartedAt   *string  `json:"started_at"`
	FinishedAt  *string  `json:"finished_at"`
	Limitations []string `json:"limitations"`
}

// RequestStats counts real network activity.
type RequestStats struct {
	Attempts         int  `json:"attempts"`
	Responses        int  `json:"responses"`
	Failures         int  `json:"failures"`
	RedirectsRefused int  `json:"redirects_refused"`
	BytesSent        int  `json:"bytes_sent"`
	BytesReceived    int  `json:"bytes_received"`
	TLSAttempts      int  `json:"tls_attempts"`
	TLSFailures      int  `json:"tls_failures"`
	BudgetExceeded   bool `json:"budget_exceeded"`
}

// ScanReport is one target's complete result.
type ScanReport struct {
	Tool               string            `json:"tool"`
	SchemaVersion      string            `json:"schema_version"`
	ToolVersion        string            `json:"tool_version"`
	Target             string            `json:"target"`
	TargetKind         string            `json:"target_kind"`
	Mode               string            `json:"mode"`
	CDNAware           bool              `json:"cdn_aware"`
	Author             string            `json:"author"`
	GitHub             string            `json:"github"`
	StartedAt          string            `json:"started_at"`
	FinishedAt         *string           `json:"finished_at"`
	Synthetic          bool              `json:"synthetic"`
	Scope              map[string]any    `json:"scope"`
	Infrastructure     map[string]any    `json:"infrastructure"`
	Fingerprint        map[string]any    `json:"fingerprint"`
	Findings           []Finding         `json:"findings"`
	Tests              []TestOutcome     `json:"tests"`
	Limitations        []string          `json:"limitations"`
	Errors             []string          `json:"errors"`
	RequestStats       RequestStats      `json:"request_stats"`
	Summary            map[string]any    `json:"summary"`
	SafeValidation     map[string]any    `json:"safe_validation"`
	VerdictDefinitions map[string]string `json:"verdict_definitions"`
	RedactionPolicy    string            `json:"redaction_policy"`
}

// NewReport builds a report with the shared defaults.
func NewReport(target string, synthetic bool) *ScanReport {
	return &ScanReport{
		Tool:               ToolName,
		SchemaVersion:      SchemaVersion,
		ToolVersion:        ToolVersion,
		Target:             target,
		TargetKind:         "unknown",
		Mode:               "single",
		Author:             ToolAuthor,
		GitHub:             ToolGitHub,
		StartedAt:          Now(),
		Synthetic:          synthetic,
		Scope:              map[string]any{},
		Infrastructure:     map[string]any{},
		Fingerprint:        map[string]any{},
		Findings:           []Finding{},
		Tests:              []TestOutcome{},
		Limitations:        []string{},
		Errors:             []string{},
		VerdictDefinitions: VerdictDefinitions,
		RedactionPolicy:    RedactionPolicy,
		SafeValidation:     nil,
	}
}

// Summarize counts verdicts and stage statuses.
func Summarize(findings []Finding, tests []TestOutcome) map[string]any {
	counts := map[string]int{}
	for _, verdict := range Verdicts {
		counts[verdict] = 0
	}
	for _, finding := range findings {
		counts[finding.Verdict]++
	}
	statuses := map[string]int{}
	for _, test := range tests {
		statuses[test.Status]++
	}
	statusKeys := make([]string, 0, len(statuses))
	for key := range statuses {
		statusKeys = append(statusKeys, key)
	}
	sort.Strings(statusKeys)
	has := counts["CONFIRMED_VULNERABLE"] > 0 ||
		counts["LIKELY_VULNERABLE"] > 0 ||
		counts["POTENTIALLY_VULNERABLE"] > 0
	return map[string]any{
		"findings_total":          len(findings),
		"finding_counts":          counts,
		"tests_total":             len(tests),
		"test_status_counts":      statuses,
		"has_vulnerable_findings": has,
	}
}

// Finalize fills the summary and finish time.
func (r *ScanReport) Finalize() {
	now := Now()
	r.FinishedAt = &now
	r.Summary = Summarize(r.Findings, r.Tests)
}
