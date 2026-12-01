package knowledge

import "testing"

func TestClassifyPHPVulnerableAndPatched(t *testing.T) {
	vulnerable := ClassifyPHP("8.3.14", "", "CVE-2026-109618")
	if vulnerable.Status != "VULNERABLE" {
		t.Fatalf("expected VULNERABLE, got %s", vulnerable.Status)
	}
	if vulnerable.Fixed == nil || *vulnerable.Fixed != "8.3.36" {
		t.Fatalf("unexpected fixed release: %v", vulnerable.Fixed)
	}
	patched := ClassifyPHP("8.4.27", "", "CVE-2026-109618")
	if patched.Status != "PATCHED" {
		t.Fatalf("expected PATCHED, got %s", patched.Status)
	}
}

func TestClassifyPHPEOLAndNotAffected(t *testing.T) {
	eol := ClassifyPHP("8.1.2", "", "CVE-2026-109618")
	if eol.Status != "EOL" {
		t.Fatalf("expected EOL, got %s", eol.Status)
	}
	notAffected := ClassifyPHP("7.2.34", "", "CVE-2026-109618")
	if notAffected.Status != "NOT_AFFECTED" {
		t.Fatalf("expected NOT_AFFECTED, got %s", notAffected.Status)
	}
	older := ClassifyPHP("5.3.29", "", "CVE-2026-109619")
	if older.Status != "NOT_AFFECTED" {
		t.Fatalf("expected NOT_AFFECTED for 5.3, got %s", older.Status)
	}
}

func TestClassifyPHPUnknownAndBackportRisk(t *testing.T) {
	unknown := ClassifyPHP("", "", "CVE-2026-109618")
	if unknown.Status != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN, got %s", unknown.Status)
	}
	branchOnly := ClassifyPHP("8.3", "", "CVE-2026-109618")
	if branchOnly.Status != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN for branch-only version, got %s", branchOnly.Status)
	}
	backport := ClassifyPHP("8.3.14", "debian", "CVE-2026-109618")
	if !backport.BackportRisk {
		t.Fatal("expected backport risk for a distribution marker")
	}
}

func TestClassifyWordPressBranches(t *testing.T) {
	cases := map[string]string{
		"6.9.4":  "VULNERABLE",
		"6.9.6":  "PATCHED",
		"4.7.33": "VULNERABLE",
		"4.7.34": "PATCHED",
		"4.6.1":  "VULNERABLE",
		"7.0.3":  "PATCHED",
		"7.1":    "UNKNOWN",
	}
	for version, expected := range cases {
		if got := ClassifyWordPress(version).Status; got != expected {
			t.Fatalf("WordPress %s: expected %s, got %s", version, expected, got)
		}
	}
}

func TestGetUnknownVulnerability(t *testing.T) {
	if _, err := Get("CVE-0000-0000"); err == nil {
		t.Fatal("expected an error for an unknown vulnerability ID")
	}
	if info, err := Get("CVE-2026-64638"); err != nil || len(info.ExploitRequirements) == 0 {
		t.Fatalf("expected exploit requirements, got %v %v", info, err)
	}
}
