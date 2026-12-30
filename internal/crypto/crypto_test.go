package crypto

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnvelopeEncryptionAndCanary(t *testing.T) {
	params, err := NewKDFParams(8*1024, 1, 1) // fast params for unit tests
	if err != nil {
		t.Fatalf("NewKDFParams: %v", err)
	}
	key, err := DeriveMasterKey("correct-horse-battery", params)
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	defer ZeroBytes(key)

	canary, err := CreateCanary(key)
	if err != nil {
		t.Fatalf("CreateCanary: %v", err)
	}
	if !VerifyCanary(canary, key) {
		t.Fatal("expected canary verification to succeed")
	}

	wrongKey, _ := DeriveMasterKey("wrong-passphrase", params)
	defer ZeroBytes(wrongKey)
	if VerifyCanary(canary, wrongKey) {
		t.Fatal("expected wrong key canary verification to fail")
	}

	type secretData struct {
		Password string `json:"password"`
	}
	env, err := SealJSON(secretData{Password: "super-secret-value"}, key)
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	var out secretData
	if err := UnsealJSON(env, key, &out); err != nil {
		t.Fatalf("UnsealJSON: %v", err)
	}
	if out.Password != "super-secret-value" {
		t.Fatalf("got %q, want super-secret-value", out.Password)
	}
	if err := UnsealJSON(env, wrongKey, &out); err == nil {
		t.Fatal("expected UnsealJSON with wrong key to fail")
	}
}

func TestNodeV01CryptoCompatibilityVector(t *testing.T) {
	// Vector generated directly by Node 24 crypto.argon2Sync + aes-256-gcm (v0.1 format)
	params := KDFParams{
		Algorithm:   "argon2id",
		Salt:        "MDEyMzQ1Njc4OWFiY2RlZg==", // base64("0123456789abcdef")
		Memory:      65536,
		Passes:      3,
		Parallelism: 1,
		TagLength:   32,
	}
	key, err := DeriveMasterKey("test-passphrase", params)
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	defer ZeroBytes(key)

	v1CanaryJSON := `{"ciphertext":"wPF8+sZz2SZAhtQ+LNec11qJxt79xZ0=","iv":"BwcHBwcHBwcHBwcH","tag":"A+Q9pt50rvVoTAd0YCrEqw=="}`
	v2Blob, err := ConvertV1BlobToV2(v1CanaryJSON)
	if err != nil {
		t.Fatalf("ConvertV1BlobToV2: %v", err)
	}
	if !VerifyCanary(v2Blob, key) {
		t.Fatal("Go VerifyCanary failed to verify Node.js v0.1 Argon2id + AES-256-GCM canary!")
	}
}

func TestTokensAndSlugify(t *testing.T) {
	tok, prefix, hash, err := GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken: %v", err)
	}
	if len(tok) != 52 || tok[:4] != "lbx_" || prefix != tok[:12] || hash != HashToken(tok) {
		t.Fatalf("unexpected agent token format: tok=%q prefix=%q", tok, prefix)
	}
	adm, err := GenerateAdminSessionToken()
	if err != nil {
		t.Fatalf("GenerateAdminSessionToken: %v", err)
	}
	if len(adm) != 68 || adm[:4] != "lba_" {
		t.Fatalf("unexpected admin token: %q", adm)
	}
	if Slugify("  pfSense Router #1!  ") != "pfsense-router-1" {
		t.Fatalf("unexpected slug: %q", Slugify("  pfSense Router #1!  "))
	}
	if Slugify("!!!") != "secret" {
		t.Fatalf("expected fallback slug 'secret', got %q", Slugify("!!!"))
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 test secret ("12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
	res, err := GenerateTOTP("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1", time.Unix(59, 0))
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	if res.Code != "94287082" {
		t.Fatalf("RFC 6238 SHA1 vector mismatch: got %q want 94287082", res.Code)
	}

	res6, err := GenerateTOTP("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil || len(res6.Code) != 6 {
		t.Fatalf("unexpected 6-digit TOTP: %+v err=%v", res6, err)
	}
}

func TestLocalCAAndLeafSigning(t *testing.T) {
	material, err := GenerateRootCA()
	if err != nil {
		t.Fatalf("GenerateRootCA: %v", err)
	}
	ca := NewLocalCA()
	if err := ca.LoadPublicCert(material.CertPEM); err != nil {
		t.Fatalf("LoadPublicCert: %v", err)
	}
	if !ca.HasPublicCert() || ca.IsUnlocked() || ca.FingerprintSHA256() == "" {
		t.Fatalf("unexpected locked CA state")
	}
	if _, err := ca.GetOrCreateLeafCert("api.example.com"); err == nil {
		t.Fatal("expected leaf signing to fail while CA is locked")
	}

	if err := ca.LoadUnlocked(material); err != nil {
		t.Fatalf("LoadUnlocked: %v", err)
	}
	if !ca.IsUnlocked() {
		t.Fatal("expected CA to be unlocked")
	}

	dnsCert, err := ca.GetOrCreateLeafCert("api.example.com")
	if err != nil {
		t.Fatalf("GetOrCreateLeafCert DNS: %v", err)
	}
	ipCert, err := ca.GetOrCreateLeafCert("192.168.1.1")
	if err != nil {
		t.Fatalf("GetOrCreateLeafCert IP: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca.CertPEM()))
	if _, err := dnsCert.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "api.example.com"}); err != nil {
		t.Fatalf("DNS leaf cert failed verification: %v", err)
	}
	if _, err := ipCert.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "192.168.1.1"}); err != nil {
		t.Fatalf("IP leaf cert failed verification: %v", err)
	}

	tmpDir := t.TempDir()
	certPath, keyPath, err := ca.IssueServerCertToDisk(tmpDir, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("IssueServerCertToDisk: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 server key perm, got %o", info.Mode().Perm())
	}
	if filepath.Base(certPath) != "server.crt.pem" {
		t.Fatalf("unexpected cert path: %s", certPath)
	}

	ca.Lock()
	if ca.IsUnlocked() {
		t.Fatal("expected CA to be locked after Lock()")
	}
	if _, err := ca.GetOrCreateLeafCert("api.example.com"); err == nil {
		t.Fatal("expected leaf signing to fail after Lock()")
	}
}
