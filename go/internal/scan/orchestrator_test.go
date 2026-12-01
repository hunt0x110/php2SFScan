package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func wordpressHome(version string) string {
	return `<!doctype html><html><head><meta name="generator" content="WordPress ` + version +
		`"></head><body><a href="/wp-content/">wp-content</a>` +
		`<script src="/wp-includes/js/jquery.js?ver=3.7.1"></script></body></html>`
}

func fixture(scenario string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				fmt.Fprint(w, "bad request")
				return
			}
			username := r.FormValue("log")
			switch {
			case scenario == "wordpress_patched":
				escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(username)
				fmt.Fprintf(w, `<html><body><div id="login_error">Error: %s</div></body></html>`, escaped)
			case scenario == "wordpress_vulnerable" && strings.Contains(username, "area") && strings.Contains(username, "ajaxurl"):
				fmt.Fprint(w, `<html><body><div id="login_error">Error: <area id="ajaxurl" href="/?rest_route=/" /></div></body></html>`)
			default:
				escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(username)
				fmt.Fprintf(w, `<html><body><div id="login_error">Error: unknown username %s</div></body></html>`, escaped)
			}
			return
		}
		fmt.Fprint(w, `<!doctype html><html><body><form id="loginform"><input name="log"></form></body></html>`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch scenario {
		case "php_vulnerable":
			w.Header().Set("X-Powered-By", "PHP/8.3.14")
			w.Header().Set("Server", "Apache/2.4.58 (Debian) mod_php")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>index.php</body></html>")
		case "wordpress_vulnerable":
			w.Header().Set("X-Powered-By", "PHP/8.4.27")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, wordpressHome("6.9.4"))
		case "wordpress_patched":
			w.Header().Set("X-Powered-By", "PHP/8.4.27")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, wordpressHome("7.0.3"))
		default:
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ok")
		}
	})
	return httptest.NewServer(mux)
}

func testOptions() Options {
	options := DefaultOptions()
	options.Timeout = 5 * time.Second
	options.ConnectTimeout = 5 * time.Second
	options.Rate = 100
	options.AllowPrivate = true
	options.Authorized = true
	return options
}

func TestCleanScanIsNotApplicable(t *testing.T) {
	server := fixture("clean")
	defer server.Close()
	report, err := Scan(context.Background(), server.URL, testOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(report.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(report.Findings))
	}
	for _, finding := range report.Findings {
		if finding.Verdict != "NOT_APPLICABLE" {
			t.Fatalf("expected NOT_APPLICABLE for a clean target, got %s for %s",
				finding.Verdict, finding.VulnID)
		}
	}
	if report.RequestStats.Attempts < 1 {
		t.Fatal("expected at least one request")
	}
}

func TestPHPScanIsVersionBasedOnly(t *testing.T) {
	server := fixture("php_vulnerable")
	defer server.Close()
	report, err := Scan(context.Background(), server.URL, testOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.VulnID, "CVE-2026-1096") {
			if finding.Verdict != "POTENTIALLY_VULNERABLE" {
				t.Fatalf("expected POTENTIALLY_VULNERABLE for version-only evidence, got %s", finding.Verdict)
			}
			if finding.ExploitChainVerified {
				t.Fatal("exploit_chain_verified must stay false")
			}
			if finding.Exploitability.StageReached != "version_only" {
				t.Fatalf("expected stage version_only, got %s", finding.Exploitability.StageReached)
			}
		}
	}
}

func TestWordPressScanConfirmsReflectedXSSStageOnly(t *testing.T) {
	server := fixture("wordpress_vulnerable")
	defer server.Close()
	report, err := Scan(context.Background(), server.URL, testOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	var finding *struct{ verdict, stage string }
	for _, item := range report.Findings {
		if item.VulnID == "CVE-2026-64638" {
			finding = &struct{ verdict, stage string }{item.Verdict, item.Exploitability.StageReached}
		}
	}
	if finding == nil {
		t.Fatal("expected a WordPress finding")
	}
	if finding.verdict != "CONFIRMED_VULNERABLE" {
		t.Fatalf("expected CONFIRMED_VULNERABLE, got %s", finding.verdict)
	}
	if finding.stage != "reflected_xss" {
		t.Fatalf("expected reflected_xss stage, got %s", finding.stage)
	}
	for _, item := range report.Findings {
		if item.VulnID == "CVE-2026-64638" && item.ExploitChainVerified {
			t.Fatal("the RCE chain must never be reported as verified")
		}
	}
	// discovery + control + two probes
	if report.RequestStats.Attempts != 4 {
		t.Fatalf("expected 4 requests, got %d", report.RequestStats.Attempts)
	}
}

func TestWordPressPatchedIsNotDetected(t *testing.T) {
	server := fixture("wordpress_patched")
	defer server.Close()
	report, err := Scan(context.Background(), server.URL, testOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, finding := range report.Findings {
		if finding.VulnID == "CVE-2026-64638" {
			if finding.Verdict != "NOT_DETECTED" {
				t.Fatalf("expected NOT_DETECTED, got %s", finding.Verdict)
			}
		}
	}
}

func TestActiveProbeRequiresAuthorization(t *testing.T) {
	server := fixture("php_vulnerable")
	defer server.Close()
	options := testOptions()
	options.Authorized = false
	options.ActiveProbes = true
	if _, err := Scan(context.Background(), server.URL, options); err == nil {
		t.Fatal("expected an authorization error for the active probe")
	}
}

func TestActiveProbeIsCappedAtLikely(t *testing.T) {
	server := fixture("php_vulnerable")
	defer server.Close()
	options := testOptions()
	options.ActiveProbes = true
	options.ProbeSizeMiB = 1
	report, err := Scan(context.Background(), server.URL, options)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.VulnID, "CVE-2026-1096") {
			if finding.Verdict == "CONFIRMED_VULNERABLE" {
				t.Fatal("the bounded probe must never produce CONFIRMED_VULNERABLE")
			}
		}
	}
}

func TestDeepFingerprintAddsObservations(t *testing.T) {
	server := fixture("php_vulnerable")
	defer server.Close()
	options := testOptions()
	options.DeepFingerprint = true
	report, err := Scan(context.Background(), server.URL, options)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if report.RequestStats.Attempts < 3 {
		t.Fatalf("expected deep observations to be requested, got %d requests", report.RequestStats.Attempts)
	}
	found := false
	for _, test := range report.Tests {
		if test.Name == "deep_fingerprint" && test.Status == "completed" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a completed deep_fingerprint stage")
	}
}

func TestUnreachableTargetIsInconclusive(t *testing.T) {
	options := testOptions()
	report, err := Scan(context.Background(), "http://127.0.0.1:1/", options)
	if err != nil {
		t.Fatalf("scan should not fail on an unreachable target: %v", err)
	}
	for _, finding := range report.Findings {
		if finding.Verdict == "CONFIRMED_VULNERABLE" {
			t.Fatal("an unreachable target cannot be confirmed vulnerable")
		}
	}
	if len(report.Errors) == 0 {
		t.Fatal("expected the discovery failure to be recorded")
	}
}
