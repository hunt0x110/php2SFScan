// Package knowledge holds the vulnerability metadata and version classifiers.
package knowledge

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version is a parsed release. Patch is -1 when it was not disclosed.
type Version struct {
	Major int
	Minor int
	Patch int
}

func (v Version) Branch() [2]int { return [2]int{v.Major, v.Minor} }

func (v Version) String() string {
	if v.Patch < 0 {
		return fmt.Sprintf("%d.%d", v.Major, v.Minor)
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// Less compares two releases, treating a missing patch level as unknown (0).
func (v Version) Less(other Version) bool {
	if v.Major != other.Major {
		return v.Major < other.Major
	}
	if v.Minor != other.Minor {
		return v.Minor < other.Minor
	}
	return patchOrZero(v.Patch) < patchOrZero(other.Patch)
}

func patchOrZero(value int) int {
	if value < 0 {
		return 0
	}
	return value
}

// PHPAffectedStart is the first affected release per CVE.
var PHPAffectedStart = map[string]Version{
	"CVE-2026-109618": {Major: 7, Minor: 3, Patch: 0},
	"CVE-2026-109619": {Major: 5, Minor: 4, Patch: 0},
}

// PHPFixed maps a PHP branch to its fixed release.
var PHPFixed = map[[2]int]Version{
	{8, 2}: {Major: 8, Minor: 2, Patch: 35},
	{8, 3}: {Major: 8, Minor: 3, Patch: 36},
	{8, 4}: {Major: 8, Minor: 4, Patch: 27},
	{8, 5}: {Major: 8, Minor: 5, Patch: 12},
}

// PHPEOLCeiling is the highest branch below which no upstream fix exists.
var PHPEOLCeiling = [2]int{8, 2}

// WordPressFixed is the global fixed release.
var WordPressFixed = Version{Major: 7, Minor: 0, Patch: 3}

// WordPressMinBackportBranch is the oldest branch that received a backport.
var WordPressMinBackportBranch = [2]int{4, 7}

// WordPressFixedBranches maps a WordPress branch to its backport release.
var WordPressFixedBranches = map[[2]int]Version{
	{4, 7}: {4, 7, 34}, {4, 8}: {4, 8, 29}, {4, 9}: {4, 9, 30},
	{5, 0}: {5, 0, 26}, {5, 1}: {5, 1, 23}, {5, 2}: {5, 2, 25},
	{5, 3}: {5, 3, 22}, {5, 4}: {5, 4, 20}, {5, 5}: {5, 5, 19},
	{5, 6}: {5, 6, 18}, {5, 7}: {5, 7, 16}, {5, 8}: {5, 8, 14},
	{5, 9}: {5, 9, 14}, {6, 0}: {6, 0, 13}, {6, 1}: {6, 1, 11},
	{6, 2}: {6, 2, 10}, {6, 3}: {6, 3, 9}, {6, 4}: {6, 4, 9},
	{6, 5}: {6, 5, 9}, {6, 6}: {6, 6, 6}, {6, 7}: {6, 7, 6},
	{6, 8}: {6, 8, 7}, {6, 9}: {6, 9, 6}, {7, 0}: {7, 0, 3},
}

// Requirement is one exploit-chain prerequisite.
type Requirement struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

// Info describes one vulnerability.
type Info struct {
	VulnID                string
	Name                  string
	AffectedComponent     string
	AffectedVersions      string
	PatchedVersion        string
	Severity              string
	References            []string
	Preconditions         []string
	Impact                string
	Remediation           []string
	SafeValidation        string
	AttackPathTheoretical string
	AttackPathInferred    string
	ChainNote             string
	Policy                string
	ExploitRequirements   []Requirement
}

var versionRe = regexp.MustCompile(`^\s*(\d+)\.(\d+)(?:\.(\d+))?`)

// ParseVersion extracts a major.minor[.patch] triple.
func ParseVersion(version string) (Version, bool) {
	match := versionRe.FindStringSubmatch(strings.TrimSpace(version))
	if match == nil {
		return Version{}, false
	}
	major, _ := strconv.Atoi(match[1])
	minor, _ := strconv.Atoi(match[2])
	patch := -1
	if match[3] != "" {
		patch, _ = strconv.Atoi(match[3])
	}
	return Version{Major: major, Minor: minor, Patch: patch}, true
}

// Classification is the result of a version-range check.
type Classification struct {
	Version       *string `json:"version"`
	Status        string  `json:"status"`
	Affected      *bool   `json:"affected"`
	Fixed         *string `json:"fixed"`
	AffectedStart *string `json:"affected_start,omitempty"`
	Basis         string  `json:"basis"`
	Detail        string  `json:"detail"`
	BackportRisk  bool    `json:"backport_risk"`
}

func strPtr(value string) *string { return &value }
func boolPtr(value bool) *bool    { return &value }

func versionPtr(value *string) *string { return value }

// ClassifyPHP classifies a disclosed PHP version against one CVE.
func ClassifyPHP(version string, distroMarker string, vulnID string) Classification {
	out := Classification{Basis: "version", Version: versionPtr(&version)}
	parsed, ok := ParseVersion(version)
	if !ok {
		out.Status = "UNKNOWN"
		out.Detail = "PHP version not disclosed or unparseable"
		if start, found := PHPAffectedStart[vulnID]; found {
			out.AffectedStart = strPtr(start.String())
		}
		return out
	}
	if start, found := PHPAffectedStart[vulnID]; found {
		out.AffectedStart = strPtr(start.String())
	}
	if parsed.Patch < 0 {
		out.Status = "UNKNOWN"
		out.Detail = "only the PHP branch was disclosed; patch level unknown"
		out.BackportRisk = distroMarker != ""
		return out
	}
	start, hasStart := PHPAffectedStart[vulnID]
	if hasStart && parsed.Less(start) {
		out.Status = "NOT_AFFECTED"
		out.Affected = boolPtr(false)
		out.Detail = fmt.Sprintf("PHP %s is below the first version affected by %s (%s)", version, vulnID, start)
		return out
	}
	if parsed.Branch()[0] < PHPEOLCeiling[0] ||
		(parsed.Branch()[0] == PHPEOLCeiling[0] && parsed.Branch()[1] < PHPEOLCeiling[1]) {
		out.Status = "EOL"
		out.Affected = boolPtr(true)
		out.Detail = fmt.Sprintf("PHP %s is an end-of-life branch; no upstream fix exists. A distro backport may still apply and must be verified.", version)
		out.BackportRisk = distroMarker != ""
		return out
	}
	if fixed, found := PHPFixed[parsed.Branch()]; found {
		out.Fixed = strPtr(fixed.String())
		if parsed.Less(fixed) {
			out.Status = "VULNERABLE"
			out.Affected = boolPtr(true)
			out.Detail = fmt.Sprintf("PHP %s is below the fixed release %s", version, fixed)
			out.BackportRisk = distroMarker != ""
			return out
		}
		out.Status = "PATCHED"
		out.Affected = boolPtr(false)
		out.Detail = fmt.Sprintf("PHP %s is at or above the fixed release %s; this is a version-based classification and the installed patch was not verified.", version, fixed)
		return out
	}
	out.Status = "UNKNOWN"
	out.Detail = fmt.Sprintf("PHP branch %d.%d is outside the advisory range; check the vendor changelog", parsed.Major, parsed.Minor)
	out.BackportRisk = distroMarker != ""
	return out
}

// ClassifyWordPress classifies a disclosed WordPress version.
func ClassifyWordPress(version string) Classification {
	out := Classification{Basis: "version", Version: versionPtr(&version)}
	parsed, ok := ParseVersion(version)
	if !ok {
		out.Status = "UNKNOWN"
		out.Detail = "WordPress version not disclosed or unparseable"
		return out
	}
	if parsed.Patch < 0 {
		out.Status = "UNKNOWN"
		out.Detail = "only the WordPress branch was disclosed; patch level unknown"
		return out
	}
	if !parsed.Less(WordPressFixed) {
		out.Status = "PATCHED"
		out.Affected = boolPtr(false)
		out.Fixed = strPtr(WordPressFixed.String())
		out.Detail = fmt.Sprintf("WordPress %s is at or above 7.0.3; this is a version-based classification and the installed patch was not verified.", version)
		return out
	}
	branch := parsed.Branch()
	if fixed, found := WordPressFixedBranches[branch]; found {
		out.Fixed = strPtr(fixed.String())
		if parsed.Less(fixed) {
			out.Status = "VULNERABLE"
			out.Affected = boolPtr(true)
			out.Detail = fmt.Sprintf("WordPress %s is below the vendor backport %s for its branch; the installed patch was not verified.", version, fixed)
			return out
		}
		out.Status = "PATCHED"
		out.Affected = boolPtr(false)
		out.Detail = fmt.Sprintf("WordPress %s is at or above the vendor backport %s for its branch; this is a version-based classification and the installed patch was not verified.", version, fixed)
		return out
	}
	if branch[0] < WordPressMinBackportBranch[0] ||
		(branch[0] == WordPressMinBackportBranch[0] && branch[1] < WordPressMinBackportBranch[1]) {
		out.Status = "VULNERABLE"
		out.Affected = boolPtr(true)
		out.Detail = fmt.Sprintf("WordPress %s predates the 4.7 branch and has no vendor backport; upgrade to 7.0.3 or later.", version)
		return out
	}
	out.Status = "UNKNOWN"
	out.Detail = fmt.Sprintf("WordPress branch %d.%d is outside the verified backport table; check the vendor release notes", parsed.Major, parsed.Minor)
	return out
}

var Vulnerabilities = map[string]*Info{
	"CVE-2026-109618": {
		VulnID:            "CVE-2026-109618",
		Name:              "PHP OOM corruption (php2shell)",
		AffectedComponent: "PHP core request shutdown / out-of-memory handling",
		AffectedVersions:  "PHP 7.3.0 through 8.2.34 on 8.2.x; 8.3.0 through 8.3.35; 8.4.0 through 8.4.26; 8.5.0 through 8.5.11. EOL branches 7.3-8.1 received no upstream patch.",
		PatchedVersion:    "8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (corresponding branch)",
		Severity:          "Critical (CVSS 4.0 9.2; NVD CVSS 3.1 9.8)",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2026-109618",
			"https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w",
			"https://www.openwall.com/lists/oss-security/2026/10/21/6",
			"https://www.wiz.io/blog/php2shell-php-rce",
		},
		Preconditions: []string{
			"A reachable PHP application that creates an out-of-memory condition in a context that does not account for longjmp()",
			"Request cleanup must run on the affected PHP build (pre-fix)",
			"Exploitation requires additional heap/request-shaping conditions and is not proven by a crash alone",
			"A CDN/WAF may prevent the request from reaching PHP",
		},
		Impact: "Potential remote code execution through use-after-free/uninitialized request memory during cleanup after an OOM. The full exploit path requires conditions beyond version disclosure.",
		Remediation: []string{
			"Upgrade PHP to the fixed release for the installed branch: 8.2.35, 8.3.36, 8.4.27, or 8.5.12 (or later).",
			"For EOL branches below 8.2, upgrade to a supported branch; no upstream patch exists.",
			"For distribution packages, verify the vendor advisory and changelog: the fix may be backported without changing the upstream version number.",
			"Reduce exposure until patched by enforcing request-size limits at the fronting server and reviewing PHP memory limits, without treating either as a fix.",
			"Do not rely on hiding X-Powered-By or the Server header as remediation.",
		},
		SafeValidation:        "Check the installed PHP package version and the distribution changelog/advisory. In an owned lab, use a bounded request under a memory limit and review PHP-FPM/Apache logs for worker crashes. A version banner or a single HTTP 500 is not sufficient.",
		AttackPathTheoretical: "Documented path: a crafted request drives PHP into an OOM path; longjmp() exits without fully initializing request memory; shutdown cleanup reads or branches on that memory. The public advisory describes multiple OOM strategies leading to RCE. This scanner does not execute or verify an RCE chain.",
		AttackPathInferred:    "When a bounded opt-in probe produces a vulnerability-specific differential (control succeeds, probe produces a PHP memory-exhaustion signature or worker failure), this is consistent with the documented precondition. It does not demonstrate code execution.",
		ChainNote:             "A crash/500 is at most a precondition observation, never proof of RCE.",
		Policy:                "php_oom",
		ExploitRequirements: []Requirement{
			{"php_affected_version", "An affected PHP build must be installed on the origin"},
			{"oom_reachable", "The tested surface must drive PHP into the affected out-of-memory path"},
			{"heap_shaping", "Heap/request shaping must control the freed request memory"},
			{"no_intermediary_block", "No CDN/WAF or proxy may absorb or rewrite the request"},
		},
	},
	"CVE-2026-109619": {
		VulnID:            "CVE-2026-109619",
		Name:              "PHP stale global state (php2shell)",
		AffectedComponent: "PHP core global state across persistent worker requests",
		AffectedVersions:  "PHP 5.4.0 through 8.2.34 on 8.2.x; 8.3.0 through 8.3.35; 8.4.0 through 8.4.26; 8.5.0 through 8.5.11. EOL branches 5.4-8.1 received no upstream patch.",
		PatchedVersion:    "8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (corresponding branch)",
		Severity:          "Critical (CVSS 4.0 9.2; NVD CVSS 3.1 8.1)",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2026-109619",
			"https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp",
			"https://www.openwall.com/lists/oss-security/2026/10/21/16",
			"https://www.wiz.io/blog/php2shell-php-rce",
		},
		Preconditions: []string{
			"A persistent PHP worker SAPI (PHP-FPM, mod_php, LiteSpeed, or similar) that reuses process state",
			"A request sequence that leaves global state pointing into freed request memory",
			"A subsequent request must read or branch on that stale state",
			"Exploitation requires additional shaping; the scanner cannot prove it from a version or crash",
			"Plain per-request CGI is materially less exposed",
		},
		Impact: "Potential remote code execution from stale global state reused by a persistent worker. Version and SAPI evidence are preconditions, not confirmation.",
		Remediation: []string{
			"Upgrade PHP to the fixed release for the installed branch: 8.2.35, 8.3.36, 8.4.27, or 8.5.12 (or later).",
			"For EOL branches below 8.2, upgrade to a supported branch; no upstream patch exists.",
			"Verify distribution backports in the package changelog rather than relying on the banner.",
			"If immediate upgrade is impossible, reduce worker reuse/exposure as a temporary mitigation and treat the host as still affected.",
		},
		SafeValidation:        "Confirm the installed PHP version/SAPI and the vendor changelog. In an owned lab, exercise request sequences under observation; do not use destructive probes on production. A version banner alone is not evidence of exploitability.",
		AttackPathTheoretical: "Documented path: global state temporarily points into request memory; cleanup/reset is incomplete and a persistent worker subsequently reads or branches on freed state. Multiple strategies can lead to RCE. This scanner does not execute or verify that chain.",
		AttackPathInferred:    "An affected version on a persistent-worker SAPI raises the relevance of this CVE. Observed worker instability after a bounded probe is consistent with the precondition but does not demonstrate stale-state exploitation.",
		ChainNote:             "Persistent-worker instability is not proof of stale-state RCE.",
		Policy:                "php_stale_state",
		ExploitRequirements: []Requirement{
			{"php_affected_version", "An affected PHP build must be installed on the origin"},
			{"persistent_worker", "A persistent worker SAPI must reuse process state between requests"},
			{"stale_state_sequence", "A request sequence must leave global state pointing into freed request memory"},
			{"heap_shaping", "Additional shaping must make the stale state reachable and controllable"},
		},
	},
	"CVE-2026-64638": {
		VulnID:            "CVE-2026-64638",
		Name:              "WordPress pre-auth reflected XSS on wp-login.php (XSS2Shell stage 1)",
		AffectedComponent: "WordPress core login screen (wp-login.php)",
		AffectedVersions:  "All WordPress versions before 7.0.3; the fix was backported through the 4.7 branch as backports became available.",
		PatchedVersion:    "WordPress 7.0.3 or later (or a branch with the vendor backport)",
		Severity:          "High (CVSS 4.0 8.9; RCE requires additional conditions and user interaction)",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2026-64638",
			"https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-52p2-r8wf-jcrf",
			"https://wordpress.org/news/2026/08/wordpress-7-0-3-release/",
			"https://pwn.ai/blog/xss2shell",
			"https://thehackernews.com/2026/08/new-wordpress-pre-auth-xss-could-lead.html",
		},
		Preconditions: []string{
			"Unauthenticated access to wp-login.php",
			"A browser that re-parses the parser-differential payload into a live element (the safe scanner does not execute JavaScript)",
			"For the documented RCE escalation: a logged-in administrator must be socially engineered into visiting/triggering the attack",
			"The RCE stages additionally depend on application-password/OAuth and plugin-upload behavior that this scanner does not test",
		},
		Impact: "Reflected cross-site scripting in the WordPress login origin. The documented XSS2Shell chain can escalate to RCE against an administrator, but that requires conditions this scanner does not verify. Detecting the reflection is not proof of RCE.",
		Remediation: []string{
			"Update WordPress core to 7.0.3 or later, or install the vendor backport for the maintained branch (through 4.7).",
			"Verify the update on the WordPress Updates screen and confirm the wp-includes/version.php $wp_version value.",
			"Do not rely on hiding the generator meta tag as a fix.",
			"Consider CSP and login-page hardening as defense in depth; they do not replace the update.",
			"Invalidate sessions/harden administrator accounts if exploitation is suspected.",
		},
		SafeValidation:        "After patching, submit the benign control and parser-differential payload used by this scanner and confirm the live-element marker is no longer reflected. Do not run the OAuth/plugin-upload chain on production.",
		AttackPathTheoretical: "Documented chain: reflected parser-differential payload on wp-login.php -> live DOM injection -> automatic same-origin request -> administrator application-password abuse -> REST page creation -> plugin upload -> web shell. The chain requires a logged-in administrator and social engineering.",
		AttackPathInferred:    "If the unescaped parser-differential marker is reproduced while a benign control is not, the XSS stage is inferred to be present. Later RCE stages remain untested and unverified.",
		ChainNote:             "The scanner reports the XSS stage at most. It never establishes a shell, runs remote commands, uploads a plugin, or claims a complete RCE chain.",
		Policy:                "wordpress_xss",
		ExploitRequirements: []Requirement{
			{"wordpress_affected_version", "WordPress core must be below its branch fixed release"},
			{"wp_login_reachable", "wp-login.php must be reachable without authentication"},
			{"browser_execution", "A browser must re-parse the reflected payload into a live element"},
			{"admin_interaction", "A logged-in administrator must be induced to trigger the chain"},
		},
	},
}

// Get returns vulnerability metadata or an error for an unknown ID.
func Get(vulnID string) (*Info, error) {
	info, found := Vulnerabilities[vulnID]
	if !found {
		return nil, fmt.Errorf("unknown vulnerability: %s", vulnID)
	}
	return info, nil
}
