package security

import (
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOriginAndPolicyMatching(t *testing.T) {
	// Default port normalization (L-3 fix)
	if !OriginMatchesList("https://api.example.com:443/v1", []string{"https://*.example.com:443"}) {
		t.Fatal("expected wildcard origin with explicit default port :443 to match")
	}
	if OriginMatchesList("https://evil.com/v1", []string{"https://*.example.com"}) {
		t.Fatal("expected evil.com to be blocked")
	}
	// Exact browser origin rejects wildcards
	if ExactOriginMatchesList("https://app.example.com", []string{"https://*.example.com"}) {
		t.Fatal("expected ExactOriginMatchesList to reject wildcard patterns")
	}
	if !ExactOriginMatchesList("https://192.168.1.1:8080/login", []string{"https://192.168.1.1:8080"}) {
		t.Fatal("expected exact LAN origin match")
	}

	// Percent-encoded traversal blocked (M-1 fix)
	res := EvaluateHTTPPolicy(PolicyEvaluationInput{
		TargetURL:     "https://api.example.com/v1/public/%2e%2e/admin",
		Method:        "GET",
		SecretOrigins: []string{"https://api.example.com"},
		SecretPaths:   []string{"/v1/public/*"},
		SecretMethods: []string{"GET"},
	})
	if res.Allowed {
		t.Fatal("expected percent-encoded path traversal to be blocked")
	}

	// Linear-time glob matcher immune to ReDoS (M-1 fix)
	start := time.Now()
	evilPattern := strings.Repeat("/*", 25) + "/x"
	longPath := strings.Repeat("/a", 50) + "/y"
	if MatchGlobPath(longPath, []string{evilPattern}) {
		t.Fatal("expected mismatch")
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatalf("glob matcher took too long (%v); possible ReDoS", time.Since(start))
	}
}

func TestValidateJSONFieldPathBlocksPrototypePollution(t *testing.T) {
	bad := []string{
		"",
		"__proto__.isAdmin",
		"a.__proto__.b",
		"constructor.prototype.polluted",
		"auth..token",
		strings.Repeat("a.", 17) + "b",
	}
	for _, p := range bad {
		if err := ValidateJSONFieldPath(p); err == nil {
			t.Fatalf("expected ValidateJSONFieldPath(%q) to fail", p)
		}
	}
	if err := ValidateJSONFieldPath("auth.credentials.token"); err != nil {
		t.Fatalf("expected valid nested path to pass, got: %v", err)
	}
}

func TestScrubberAndCompressionBypassDefense(t *testing.T) {
	secret := "sk_live_SuperSecret<Key>&123"
	raw := "echo=" + secret + " html=sk_live_SuperSecret&lt;Key&gt;&amp;123"

	// Compress response with gzip (H-1 test)
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(raw))
	_ = zw.Close()

	decompressed, ok, err := DecompressIfNeeded(gzBuf.Bytes(), "gzip", 1024*1024)
	if err != nil || !ok {
		t.Fatalf("DecompressIfNeeded failed: ok=%v err=%v", ok, err)
	}
	scrubbed := string(ScrubBytes(decompressed, []string{secret}))
	if strings.Contains(scrubbed, "SuperSecret") {
		t.Fatalf("scrubber failed to redact secret from gzipped/HTML body: %q", scrubbed)
	}
}

func TestSSRFProtection(t *testing.T) {
	if !IsRestrictedIP(net.ParseIP("127.0.0.1")) {
		t.Fatal("expected 127.0.0.1 to be restricted")
	}
	if !IsRestrictedIP(net.ParseIP("169.254.169.254")) {
		t.Fatal("expected cloud metadata IP to be restricted")
	}
	if IsRestrictedIP(net.ParseIP("192.168.1.1")) {
		t.Fatal("expected RFC1918 LAN IP to be allowed for homelab targets")
	}

	dial := SafeDialContext(2*time.Second, false)
	if _, err := dial(context.Background(), "tcp", "127.0.0.1:80"); err == nil {
		t.Fatal("expected SafeDialContext to block 127.0.0.1")
	}
	if _, err := dial(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatal("expected SafeDialContext to block metadata IP")
	}
}

func TestUnlockRateLimiter(t *testing.T) {
	rl := NewUnlockRateLimiter(2)
	if ok, _ := rl.Allow("10.0.0.1"); !ok {
		t.Fatal("attempt 1 should be allowed")
	}
	if ok, _ := rl.Allow("10.0.0.1"); !ok {
		t.Fatal("attempt 2 should be allowed")
	}
	if ok, retry := rl.Allow("10.0.0.1"); ok || retry <= 0 {
		t.Fatalf("attempt 3 should be rate-limited, got ok=%v retry=%v", ok, retry)
	}
	// Different IP still allowed until global lockout triggers
	if ok, _ := rl.Allow("10.0.0.2"); !ok {
		t.Fatal("other IP should be allowed")
	}
	for range 5 {
		rl.RecordResult(false)
	}
	if ok, _ := rl.Allow("10.0.0.3"); ok {
		t.Fatal("expected global backoff after 5 consecutive failures")
	}
	rl.RecordResult(true)
	if ok, _ := rl.Allow("10.0.0.3"); !ok {
		t.Fatal("expected success to reset global lockout")
	}
}
