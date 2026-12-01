package fingerprint

import "testing"

func TestPHPHeaderDetection(t *testing.T) {
	fp := PHP(map[string]string{"X-Powered-By": "PHP/8.3.14"}, "<html>index.php</html>", nil)
	if !fp.Detected || fp.Version == nil || *fp.Version != "8.3.14" {
		t.Fatalf("unexpected fingerprint: %+v", fp)
	}
	if fp.Source == nil || *fp.Source != "header:x-powered-by" {
		t.Fatalf("unexpected source: %v", fp.Source)
	}
	if fp.Classification.Status != "VULNERABLE" {
		t.Fatalf("expected VULNERABLE, got %s", fp.Classification.Status)
	}
}

func TestPHPCookieDetection(t *testing.T) {
	fp := PHP(map[string]string{"Set-Cookie": "PHPSESSID=abc; path=/"}, "", nil)
	if !fp.Detected || fp.Source == nil || *fp.Source != "cookie:PHPSESSID" {
		t.Fatalf("expected PHPSESSID detection, got %+v", fp)
	}
}

func TestPHPBodyOnlyIsPossible(t *testing.T) {
	fp := PHP(map[string]string{}, `<a href="/index.php">home</a>`, nil)
	if fp.Detected {
		t.Fatal("a .php reference alone must not be reported as detected")
	}
	if !fp.Possible {
		t.Fatal("expected possible=true for a .php reference")
	}
}

func TestSAPIFromModPHPHeader(t *testing.T) {
	fp := PHP(map[string]string{
		"X-Powered-By": "PHP/8.3.14",
		"Server":       "Apache/2.4.58 (Debian) mod_php",
	}, "", nil)
	if fp.SAPI == nil || *fp.SAPI != "apache2handler" {
		t.Fatalf("expected apache2handler, got %v", fp.SAPI)
	}
	if fp.PersistentWorker == nil || !*fp.PersistentWorker {
		t.Fatal("expected persistent_worker=true for mod_php")
	}
	if fp.DistroMarker == nil || *fp.DistroMarker != "debian" {
		t.Fatalf("expected the debian distro marker, got %v", fp.DistroMarker)
	}
}

func TestNginxDoesNotImplyFPM(t *testing.T) {
	fp := PHP(map[string]string{"X-Powered-By": "PHP/8.4.27", "Server": "nginx/1.24.0"}, "", nil)
	if fp.SAPI != nil {
		t.Fatalf("nginx must not establish a PHP SAPI, got %v", *fp.SAPI)
	}
	if len(fp.Conflicts) != 0 {
		t.Fatalf("expected no conflicts, got %v", fp.Conflicts)
	}
}

func TestVersionConsensusMarksAgreementHigh(t *testing.T) {
	fp := PHP(map[string]string{
		"X-Powered-By": "PHP/8.3.14",
		"Server":       "Apache/2.4.58 PHP/8.3.14",
	}, "", nil)
	if fp.VersionConfidence != "HIGH" {
		t.Fatalf("expected HIGH version confidence, got %s", fp.VersionConfidence)
	}
	if len(fp.Conflicts) != 0 {
		t.Fatalf("expected no conflicts, got %v", fp.Conflicts)
	}
}

func TestVersionConflictIsSurfaced(t *testing.T) {
	fp := PHP(map[string]string{"X-Powered-By": "PHP/8.3.14", "X-PHP-Version": "8.4.27"}, "", nil)
	if fp.Version == nil || *fp.Version != "8.3.14" {
		t.Fatalf("expected the x-powered-by version to win, got %v", fp.Version)
	}
	if len(fp.Conflicts) == 0 {
		t.Fatal("expected a version conflict to be reported")
	}
}

func TestBareXPHPVersionHeaderIsUsed(t *testing.T) {
	fp := PHP(map[string]string{"X-PHP-Version": "8.4.26"}, "<html>ok</html>", nil)
	if !fp.Detected || fp.Version == nil || *fp.Version != "8.4.26" {
		t.Fatalf("expected the bare X-PHP-Version value, got %+v", fp)
	}
}

func TestWordPressGeneratorDetection(t *testing.T) {
	body := `<html><head><meta name="generator" content="WordPress 6.9.4"></head><body>`
	fp := WordPress(map[string]string{}, body, nil)
	if !fp.Detected || fp.Version == nil || *fp.Version != "6.9.4" {
		t.Fatalf("unexpected WordPress fingerprint: %+v", fp)
	}
	if fp.Classification.Status != "VULNERABLE" {
		t.Fatalf("expected VULNERABLE, got %s", fp.Classification.Status)
	}
}

func TestWordPressWeakMarkersNeedTwo(t *testing.T) {
	single := WordPress(map[string]string{}, `<link href="/wp-content/a.css">`, nil)
	if single.Detected || !single.Possible {
		t.Fatalf("one weak marker should be possible, not detected: %+v", single)
	}
	double := WordPress(map[string]string{}, `<link href="/wp-content/a.css"><script src="/wp-includes/b.js">`, nil)
	if !double.Detected {
		t.Fatal("two weak markers should be detected")
	}
}

func TestMergeAdoptsDeepVersion(t *testing.T) {
	primary := PHP(map[string]string{"Server": "nginx/1.24.0"}, "", nil)
	deep := PHP(map[string]string{"X-Powered-By": "PHP/8.3.14"}, "<html>ok</html>", nil)
	merged := MergePHP(primary, []*PHPFingerprint{deep})
	if !merged.Detected || merged.Version == nil || *merged.Version != "8.3.14" {
		t.Fatalf("expected the deep version to be adopted, got %+v", merged)
	}
	found := false
	for _, source := range merged.DeepSources {
		if source == "header:x-powered-by" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the deep source to be recorded, got %v", merged.DeepSources)
	}
}

func TestMergeFlagsDisagreeingVersions(t *testing.T) {
	primary := PHP(map[string]string{"X-Powered-By": "PHP/8.3.14"}, "<html>ok</html>", nil)
	deep := PHP(map[string]string{"X-Powered-By": "PHP/8.4.27"}, "<html>ok</html>", nil)
	merged := MergePHP(primary, []*PHPFingerprint{deep})
	if len(merged.Conflicts) == 0 {
		t.Fatal("expected a conflict when deep responses disagree")
	}
}
