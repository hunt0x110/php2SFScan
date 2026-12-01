// Package detect holds the vulnerability-specific detectors. Detectors only
// produce evidence; the validation engine is the sole verdict authority.
package detect

import (
	"bytes"
	"context"
	"strings"

	"github.com/hunt0x110/php2sfscan/go/internal/fingerprint"
	"github.com/hunt0x110/php2sfscan/go/internal/httpx"
	"github.com/hunt0x110/php2sfscan/go/internal/infra"
	"github.com/hunt0x110/php2sfscan/go/internal/knowledge"
	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

var probeRejectedStatuses = map[int]bool{
	400: true, 403: true, 411: true, 413: true, 414: true, 417: true, 422: true, 429: true, 431: true,
}

// NestedKeys bounds the multipart field nesting.
const NestedKeys = 62

// ControlBody is the minimal benign multipart control request.
var ControlBody = []byte("--x\nContent-Disposition: name=a; filename=\n\n")

// BuildBoundedProbeBody builds the bounded multipart body (1-8 MiB).
func BuildBoundedProbeBody(sizeMiB int, parts int) ([]byte, error) {
	if sizeMiB < 1 {
		sizeMiB = 1
	}
	if sizeMiB > 8 {
		sizeMiB = 8
	}
	if parts < 1 {
		parts = 120
	}
	size := sizeMiB << 20
	name := "a[]" + strings.Repeat("[a]", NestedKeys)
	part := "--\nContent-Disposition: name=" + name + "; filename=\n\n"
	base := strings.Repeat(part, parts)
	if size < len(base) {
		return nil, errTooSmall
	}
	filler := (size - len(base)) / 3
	body := "--\n" + strings.Repeat("x:\n", filler) + base[3:]
	return []byte(body[:len(body)-1]), nil
}

var errTooSmall = errorString("probe size too small for requested parts")

type errorString string

func (e errorString) Error() string { return string(e) }

// CrashSignal classifies a control/probe differential.
func CrashSignal(control, probe *httpx.Result, sapi string) string {
	if probe == nil {
		return ""
	}
	body := probe.Body
	if bytes.Contains(body, []byte("Allowed memory size of ")) &&
		bytes.Contains(body, []byte("bytes exhausted")) &&
		bytes.Contains(body, []byte("Unknown")) {
		return "php_memory_exhausted_unknown"
	}
	controlOK := control != nil && control.Err == "" && control.StatusCode != nil
	controlHadBody := controlOK && len(control.Body) > 0
	if probe.StatusCode != nil && *probe.StatusCode == 500 && controlHadBody && len(body) == 0 {
		return "differential_empty_500"
	}
	lowered := strings.ToLower(sapi)
	if lowered == "mod_php" || lowered == "apache2handler" {
		return ""
	}
	if probe.StatusCode != nil {
		switch *probe.StatusCode {
		case 502, 503, 504:
			return "fpm_worker_failure"
		case 200:
			if controlHadBody && len(body) == 0 {
				return "differential_empty_200"
			}
		}
	}
	return ""
}

// PHPDetector assesses the two PHP CVEs.
type PHPDetector struct {
	Client *httpx.Client
	WAF    infra.WAFDetector
}

// CVEs lists the identifiers this detector covers.
var PHPCVEs = []string{"CVE-2026-109618", "CVE-2026-109619"}

// Detect builds PHP evidence for both CVEs.
func (d *PHPDetector) Detect(ctx context.Context, targetURL string, home *httpx.Result,
	fp *fingerprint.PHPFingerprint, cdn *model.CDNResult, waf *model.WAFResult,
	origin *model.OriginAttribution, activeProbes, authorized bool, probeSizeMiB int,
	force bool) ([]*model.Evidence, error) {
	if activeProbes && !authorized {
		return nil, &scopeAuthError{"active probes require an explicit authorization attestation"}
	}
	if !fp.Detected && !force {
		return nil, nil
	}

	var probeControl *httpx.Result
	var probeResponse *httpx.Result
	probeError := ""
	signature := ""
	probeRejected := 0
	var probeBlocked *model.WAFResult
	activeDetail := "not requested"
	activeRequests := 0
	attemptsBefore := d.Client.Stats.Attempts

	if activeProbes {
		activeDetail = "control request failed"
		probeControl = d.Client.Request(ctx, targetURL, "POST",
			map[string]string{"Content-Type": "multipart/form-data; boundary=x"},
			ControlBody, false, 0)
		activeRequests++
		controlUsable := probeControl.Err == "" && probeControl.StatusCode != nil && *probeControl.StatusCode < 500
		if controlUsable {
			activeDetail = "probe request completed"
			body, err := BuildBoundedProbeBody(probeSizeMiB, 120)
			if err != nil {
				probeError = "probe construction/transport failed: " + err.Error()
			} else {
				probeResponse = d.Client.Request(ctx, targetURL, "POST",
					map[string]string{"Content-Type": "multipart/form-data; boundary="},
					body, false, 0)
				activeRequests++
			}
			if probeResponse != nil {
				if probeResponse.Err != "" {
					probeError = probeResponse.Err
					activeDetail = "probe request failed: " + probeResponse.Err
				} else if probeResponse.StatusCode != nil && probeRejectedStatuses[*probeResponse.StatusCode] {
					probeRejected = *probeResponse.StatusCode
					activeDetail = "probe rejected before PHP parsed it"
				} else {
					signature = CrashSignal(probeControl, probeResponse, deref(fp.SAPI))
				}
				sent := probeResponse != nil
				var status *int
				var headers map[string]string
				text := ""
				if sent {
					status = probeResponse.StatusCode
					headers = probeResponse.Headers
					text = probeResponse.Text()
				}
				probeBlocked = d.WAF.AssessInterference(controlUsable, status, headers, text, sent)
			}
		} else {
			probeError = probeControl.Err
			if probeError == "" {
				probeError = "control response was not usable"
			}
			activeDetail = "control request unusable: " + probeError
		}
	}
	activeAttempts := d.Client.Stats.Attempts - attemptsBefore

	evidences := []*model.Evidence{}
	for _, cve := range PHPCVEs {
		info, _ := knowledge.Get(cve)
		observed := []string{}
		expected := []string{}
		limitations := []string{}
		contradictions := []string{}
		blocked := false
		blockReason := ""

		classification := fp.ClassificationByCVE[cve]
		versionState := normalizeVersionState(classification.Status)
		versionBased := versionState == "VULNERABLE" || versionState == "EOL" ||
			versionState == "PATCHED" || versionState == "NOT_AFFECTED"
		backportRisk := classification.BackportRisk

		if fp.Detected {
			observed = append(observed, "php_detected=true source="+deref(fp.Source))
			if fp.Version != nil {
				observed = append(observed, "php_version="+*fp.Version+" source="+deref(fp.Source))
			}
			if fp.Server != nil {
				observed = append(observed, "server="+*fp.Server)
			}
			if fp.SAPI != nil {
				observed = append(observed, "sapi="+*fp.SAPI+
					" source="+deref(fp.SAPISource)+
					" confidence="+fp.SAPIConfidence+
					" persistent_worker="+boolText(fp.PersistentWorker))
			} else {
				observed = append(observed, "sapi=unknown persistent_worker=unknown (no explicit SAPI evidence)")
			}
			if fp.DistroMarker != nil {
				observed = append(observed, "distro_marker="+*fp.DistroMarker)
			}
			expected = append(expected, "PHP version in the affected branch")
		} else {
			observed = append(observed, "php_detected=false")
		}

		if activeProbes {
			observed = append(observed, "active_probe="+activeDetail)
			if signature != "" {
				observed = append(observed, "crash_signature="+signature)
				expected = append(expected, "vulnerability-specific differential from a successful control request")
			}
			if probeRejected != 0 {
				expected = append(expected, "probe parsed by PHP (not rejected by the fronting server)")
				limitations = append(limitations,
					"The probe was rejected with HTTP "+itoa(probeRejected)+"; the server did not parse it, so no conclusion is supported.")
			}
			if probeError != "" {
				limitations = append(limitations, "Active probe did not complete: "+probeError)
			}
			if signature != "" {
				limitations = append(limitations,
					"A crash/empty 5xx can be caused by memory limits, load, proxies or restarts and is not proof of RCE.")
			}
			if probeBlocked != nil && probeBlocked.Blocked {
				blocked = true
				blockReason = probeBlocked.BlockedReason
				limitations = append(limitations,
					"The active probe was blocked by a security control; version suspicion remains unverified.")
			}
		}

		if versionState == "NOT_AFFECTED" {
			limitations = append(limitations,
				"The disclosed PHP version is outside the affected range for "+cve+".")
		}
		if versionBased && versionState != "NOT_AFFECTED" {
			limitations = append(limitations,
				"Version evidence is suspicion only; no version banner proves exploitability.")
			if backportRisk {
				limitations = append(limitations,
					"Distribution package marker present: a vendor may have backported the fix without a version bump.")
			}
			if cve == "CVE-2026-109619" && truthOfBool(fp.PersistentWorker) != "true" {
				limitations = append(limitations,
					"CVE-2026-109619 is primarily relevant to persistent worker SAPIs; persistence was not established.")
			}
		}
		if signature != "" && versionState == "PATCHED" {
			contradictions = append(contradictions,
				"A patched PHP version is advertised, but the probe produced a worker/memory differential.")
		}

		detectionMethod := "passive_version_fingerprint"
		if activeProbes {
			detectionMethod += "+bounded_active_probe"
		}
		status := home.StatusCode
		headers := home.Headers
		if probeResponse != nil {
			status = probeResponse.StatusCode
			headers = probeResponse.Headers
		}
		genericErrors := 0
		if probeResponse != nil && probeResponse.StatusCode != nil {
			switch *probeResponse.StatusCode {
			case 500, 502, 503, 504:
				genericErrors = 1
			}
		}
		chosenWAF := waf
		if probeBlocked != nil {
			chosenWAF = probeBlocked
		}
		controlOK := probeControl != nil && probeControl.Err == "" &&
			probeControl.StatusCode != nil && *probeControl.StatusCode < 500

		ev := &model.Evidence{
			VulnID:            cve,
			Target:            targetURL,
			Endpoint:          strPtr(targetURL),
			DetectionMethod:   detectionMethod,
			Observed:          observed,
			Expected:          expected,
			ResponseStatus:    status,
			ResponseHeaders:   headers,
			CDN:               cdn,
			WAF:               chosenWAF,
			OriginAttribution: origin,
			Reproducibility:   "unknown",
			Behavioral:        signature != "",
			VersionBased:      versionBased,
			VersionState:      versionState,
			VersionValue:      fp.Version,
			VersionSource:     fp.Source,
			Blocked:           blocked,
			BlockReason:       blockReason,
			ControlOK:         controlOK,
			Timeout: (probeResponse != nil && probeResponse.ErrKind == "timeout") ||
				home.ErrKind == "timeout",
			DNSFailure: home.ErrKind == "dns",
			ConnectionError: (probeResponse != nil && probeResponse.ErrKind == "connection") ||
				home.ErrKind == "connection",
			TestCompleted:  true,
			Contradictions: contradictions,
			Limitations:    limitations,
			AttackPathType: attackPathType(versionBased || signature != ""),
			Extra: map[string]any{
				"php_detected":          fp.Detected,
				"backport_risk":         backportRisk,
				"persistent_worker":     boolPointerValue(fp.PersistentWorker),
				"sapi":                  stringPointerValue(fp.SAPI),
				"sapi_source":           stringPointerValue(fp.SAPISource),
				"sapi_confidence":       fp.SAPIConfidence,
				"active_probe":          activeProbes,
				"active_detail":         activeDetail,
				"active_requests":       activeRequests,
				"active_attempts":       activeAttempts,
				"crash_signature":       signature,
				"probe_rejected_status": probeRejected,
				"probe_error":           probeError,
				"probe_status":          intPointerValue(statusOf(probeResponse)),
				"probe_size_mib":        probeSizeMiBIf(activeProbes, probeSizeMiB),
				"control_status":        intPointerValue(statusOf(probeControl)),
				"generic_error_count":   genericErrors,
				"knowledge":             knowledgeMap(info),
			},
			Synthetic: false,
			Timestamp: model.Now(),
		}
		evidences = append(evidences, ev)
	}
	return evidences, nil
}

type scopeAuthError struct{ message string }

func (e *scopeAuthError) Error() string { return e.message }

func normalizeVersionState(status string) string {
	switch status {
	case "VULNERABLE", "EOL", "PATCHED", "NOT_AFFECTED", "UNKNOWN":
		return status
	default:
		return "UNKNOWN"
	}
}

func attackPathType(inferred bool) string {
	if inferred {
		return "inferred"
	}
	return "theoretical"
}

func statusOf(result *httpx.Result) *int {
	if result == nil {
		return nil
	}
	return result.StatusCode
}

func probeSizeMiBIf(active bool, value int) int {
	if !active {
		return 0
	}
	return value
}

func knowledgeMap(info *knowledge.Info) map[string]any {
	if info == nil {
		return map[string]any{}
	}
	requirements := make([]map[string]string, 0, len(info.ExploitRequirements))
	for _, item := range info.ExploitRequirements {
		requirements = append(requirements, map[string]string{"key": item.Key, "description": item.Description})
	}
	return map[string]any{
		"vuln_id":                 info.VulnID,
		"name":                    info.Name,
		"affected_component":      info.AffectedComponent,
		"affected_versions":       info.AffectedVersions,
		"patched_version":         info.PatchedVersion,
		"severity":                info.Severity,
		"references":              info.References,
		"preconditions":           info.Preconditions,
		"impact":                  info.Impact,
		"remediation":             info.Remediation,
		"safe_validation":         info.SafeValidation,
		"attack_path_theoretical": info.AttackPathTheoretical,
		"attack_path_inferred":    info.AttackPathInferred,
		"chain_note":              info.ChainNote,
		"policy":                  info.Policy,
		"exploit_requirements":    requirements,
	}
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

func boolPointerValue(value *bool) any {
	if value == nil {
		return nil
	}
	return *value
}

func stringPointerValue(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func intPointerValue(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

func truthOfBool(value *bool) string {
	if value == nil {
		return "unknown"
	}
	if *value {
		return "true"
	}
	return "false"
}

func strPtr(value string) *string { return &value }

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := []byte{}
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
