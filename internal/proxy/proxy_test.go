package proxy

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

func TestApplyAPIInjectionAllModesAndPrototypeDefense(t *testing.T) {
	baseURL, _ := url.Parse("https://api.example.com/v1/items")

	// Bearer
	res, err := ApplyAPIInjection(InjectionRequest{
		URL:     baseURL,
		Headers: http.Header{},
		Payload: store.APIKeyPayload{Value: "tok_1234", InjectionMode: store.InjectBearer},
	})
	if err != nil || res.Headers.Get("Authorization") != "Bearer tok_1234" {
		t.Fatalf("bearer failed: %v %+v", err, res.Headers)
	}

	// JSON Body nested field
	res, err = ApplyAPIInjection(InjectionRequest{
		URL:     baseURL,
		Headers: http.Header{},
		Body:    []byte(`{"user":"bob"}`),
		Payload: store.APIKeyPayload{Value: "secret_pw", InjectionMode: store.InjectJSONBody, JSONField: "auth.token"},
	})
	if err != nil || !strings.Contains(string(res.Body), `"token":"secret_pw"`) {
		t.Fatalf("json_body failed: %v %s", err, res.Body)
	}

	// Prototype pollution attempt blocked (C-1)
	if _, err := ApplyAPIInjection(InjectionRequest{
		URL:     baseURL,
		Headers: http.Header{},
		Body:    []byte(`{}`),
		Payload: store.APIKeyPayload{Value: "pwn", InjectionMode: store.InjectJSONBody, JSONField: "__proto__.polluted"},
	}); err == nil {
		t.Fatal("expected prototype pollution path to be rejected")
	}
}

func TestProxyHTTPAndHTTPSMITMWithGzipScrubbing(t *testing.T) {
	// Upstream HTTPS server that echoes Authorization header compressed with gzip!
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/octet-stream") // non-text MIME to test H-1 byte scrub!
		if r.URL.Path == "/force-gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte("echoed-secret=" + auth))
			_ = gz.Close()
			return
		}
		_, _ = io.WriteString(w, "echoed="+auth+" accept-enc="+r.Header.Get("Accept-Encoding"))
	}))
	defer upstream.Close()

	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "attacker received: "+r.Header.Get("Authorization"))
	}))
	defer attacker.Close()

	db, _ := store.Open(":memory:")
	defer db.Close()
	ca := lcrypto.NewLocalCA()
	v := vault.NewService(db, ca, 0)
	if err := v.InitializeWithKDF("proxy-test-passphrase", 8*1024, 1, 1); err != nil {
		t.Fatalf("init: %v", err)
	}

	secretVal := "ghp_TopSecretProxyToken98765"
	sec, err := v.CreateSecret(vault.CreateSecretInput{
		Name:             "Upstream API",
		Type:             store.SecretTypeAPIKey,
		AllowedOrigins:   []string{upstream.URL},
		AllowInsecureTLS: true, // httptest.NewTLSServer uses a self-signed cert
		Payload:          json.RawMessage(`{"value":"` + secretVal + `","injectionMode":"bearer"}`),
	})
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	ag, agToken, err := v.CreateAgent(vault.CreateAgentInput{Name: "proxy-agent"})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if _, err := v.UpsertGrant(vault.UpsertGrantInput{AgentID: ag.ID, SecretID: sec.ID}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}

	srv := NewServer(Options{Host: "127.0.0.1", Port: 0, Vault: v, CA: ca})
	proxyAddr, _, err := srv.Start()
	if err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer srv.Stop(context.Background())

	proxyURL, _ := url.Parse(proxyAddr)
	proxyURL.User = url.UserPassword("lockbox", agToken)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM([]byte(ca.CertPEM()))
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}

	// 1. HTTPS MITM injection + forced identity + binary-type scrubbing
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/test", nil)
	req.Header.Set("Authorization", "Bearer "+sec.Placeholder)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS proxy call failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Lockbox-Decision") != "brokered" {
		t.Fatalf("unexpected status=%d decision=%s body=%s", resp.StatusCode, resp.Header.Get("X-Lockbox-Decision"), body)
	}
	if strings.Contains(string(body), secretVal) {
		t.Fatalf("secret leaked in response body: %s", body)
	}
	if !strings.Contains(string(body), "[REDACTED_BY_LOCKBOX]") || !strings.Contains(string(body), "accept-enc=identity") {
		t.Fatalf("expected scrubbed body + identity encoding, got: %s", body)
	}

	// 2. Upstream forces gzip even despite identity -> still decompressed & scrubbed (H-1)
	req2, _ := http.NewRequest(http.MethodGet, upstream.URL+"/force-gzip", nil)
	req2.Header.Set("Authorization", "Bearer "+sec.Placeholder)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("force-gzip call failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if strings.Contains(string(body2), secretVal) || !strings.Contains(string(body2), "[REDACTED_BY_LOCKBOX]") {
		t.Fatalf("gzipped secret was not scrubbed! body=%q", string(body2))
	}

	// 3. Attacker origin with placeholder MUST be blocked (403)
	req3, _ := http.NewRequest(http.MethodGet, attacker.URL+"/steal", nil)
	req3.Header.Set("Authorization", "Bearer "+sec.Placeholder)
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("attacker call error: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for attacker origin, got %d", resp3.StatusCode)
	}
}
