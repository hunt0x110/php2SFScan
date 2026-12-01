package scope

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":                 "https://example.com/",
		"http://example.com/path?a=1": "http://example.com/path?a=1",
		"example.com:8443":            "https://example.com:8443/",
		"https://EXAMPLE.com/":        "https://example.com/",
		"http://127.0.0.1:8080/":      "http://127.0.0.1:8080/",
	}
	for input, expected := range cases {
		got, err := NormalizeTarget(input, "https")
		if err != nil {
			t.Fatalf("%s: unexpected error %v", input, err)
		}
		if got != expected {
			t.Fatalf("%s: expected %s, got %s", input, expected, got)
		}
	}
}

func TestNormalizeTargetRejectsUnsafeInput(t *testing.T) {
	bad := []string{"", "ftp://example.com/", "https://user:pass@example.com/", "exa mple.com", "example.com\\x"}
	for _, input := range bad {
		if _, err := NormalizeTarget(input, "https"); err == nil {
			t.Fatalf("expected %q to be rejected", input)
		}
	}
}

func TestPrivateAddressRequiresAllowPrivate(t *testing.T) {
	plain, err := BuildScope("http://127.0.0.1:8080/", "", true, false, "")
	if err != nil {
		t.Fatalf("unexpected scope error: %v", err)
	}
	if _, err := plain.ValidateResolution([]string{"127.0.0.1"}); err == nil {
		t.Fatal("loopback must be refused without --allow-private")
	}
	lab, err := BuildScope("http://127.0.0.1:8080/", "", true, true, "")
	if err != nil {
		t.Fatalf("unexpected scope error: %v", err)
	}
	if _, err := lab.ValidateResolution([]string{"127.0.0.1"}); err != nil {
		t.Fatalf("loopback should be allowed with --allow-private: %v", err)
	}
}

func TestForbiddenAddressesAreAlwaysRefused(t *testing.T) {
	lab, err := BuildScope("http://127.0.0.1:8080/", "", true, true, "")
	if err != nil {
		t.Fatalf("unexpected scope error: %v", err)
	}
	for _, address := range []string{"169.254.169.254", "224.0.0.1", "0.0.0.0"} {
		if _, err := lab.ValidateResolution([]string{address}); err == nil {
			t.Fatalf("expected %s to be refused", address)
		}
	}
}

func TestScopeFileWildcardAndCIDR(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "scope.txt")
	content := "# owned assets\n*.example.com\n203.0.113.0/24\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	scanned, err := BuildScope("api.example.com", path, true, false, "")
	if err != nil {
		t.Fatalf("unexpected scope error: %v", err)
	}
	if !scanned.HostAllowed("api.example.com") {
		t.Fatal("wildcard scope should allow the target")
	}
	outside, err := BuildScope("other.test", path, true, false, "")
	if err == nil && outside.HostAllowed("other.test") {
		t.Fatal("a host outside the scope file must not be allowed")
	}
}

func TestOriginIPRequiresAuthorization(t *testing.T) {
	scanned, err := BuildScope("example.com", "", false, false, "")
	if err != nil {
		t.Fatalf("unexpected scope error: %v", err)
	}
	if _, err := scanned.ValidateOriginIP("203.0.113.10"); err == nil {
		t.Fatal("an explicit origin must require --authorized")
	}
}

func TestLimiterAllowsBoundedBurst(t *testing.T) {
	limiter := NewLimiter(2)
	if limiter.Burst() != 2 {
		t.Fatalf("expected burst 2, got %v", limiter.Burst())
	}
	started := time.Now()
	ctx := context.Background()
	if err := limiter.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if err := limiter.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
		t.Fatalf("burst should not sleep, took %s", elapsed)
	}
}

func TestLimiterHonoursCancellation(t *testing.T) {
	limiter := NewLimiter(0.2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := limiter.Acquire(ctx); err == nil {
		t.Fatal("expected cancellation")
	}
}
