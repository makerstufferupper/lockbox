package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/makerstufferupper/lockbox/internal/browser"
	"github.com/makerstufferupper/lockbox/internal/config"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

func setupTestServer(t *testing.T, tlsMode string) (*Server, string, string) {
	t.Helper()
	tmpDir := t.TempDir()
	cliDir := filepath.Join(tmpDir, "cli")
	_ = os.MkdirAll(cliDir, 0o755)
	_ = os.WriteFile(filepath.Join(cliDir, "lockbox-linux-amd64"), []byte("fake-elf-binary"), 0o755)
	_ = os.WriteFile(filepath.Join(cliDir, "lockbox-darwin-arm64"), []byte("fake-macho-binary"), 0o755)

	db, err := store.Open(filepath.Join(tmpDir, "lockbox.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ca := lcrypto.NewLocalCA()
	v := vault.NewService(db, ca, 0)
	b := browser.NewBroker(browser.Options{Vault: v})
	t.Cleanup(b.Shutdown)

	cfg := config.Config{
		Host:                     "127.0.0.1",
		Port:                     0,
		DataDir:                  tmpDir,
		CertsDir:                 filepath.Join(tmpDir, "certs"),
		CLIDistDir:               cliDir,
		TLSMode:                  tlsMode,
		PublicURL:                "http://127.0.0.1:8080",
		ProxyPublicURL:           "http://127.0.0.1:8443",
		MaxUpstreamResponseBytes: 1024 * 1024,
	}
	srv, err := NewServer(cfg, v, ca, b, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	baseURL, _, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })
	return srv, baseURL, tmpDir
}

func TestAdminAPICSRFDownloadsAndMCP(t *testing.T) {
	_, baseURL, _ := setupTestServer(t, "off")

	// 1. CLI Downloads endpoints & path traversal protection
	resp, err := http.Get(baseURL + "/downloads/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /downloads/ failed: status=%v err=%v", resp, err)
	}
	manifestBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(manifestBody), "lockbox-darwin-arm64") {
		t.Fatalf("manifest missing darwin binary: %s", manifestBody)
	}

	respSums, _ := http.Get(baseURL + "/downloads/SHA256SUMS")
	sumsBody, _ := io.ReadAll(respSums.Body)
	respSums.Body.Close()
	if respSums.StatusCode != 200 || !strings.Contains(string(sumsBody), "lockbox-linux-amd64") {
		t.Fatalf("SHA256SUMS unexpected: %d %s", respSums.StatusCode, sumsBody)
	}

	respScript, _ := http.Get(baseURL + "/downloads/install.sh")
	scriptBody, _ := io.ReadAll(respScript.Body)
	respScript.Body.Close()
	if respScript.StatusCode != 200 || !strings.Contains(string(scriptBody), "SHA256SUMS") {
		t.Fatalf("install.sh unexpected: %d", respScript.StatusCode)
	}

	respPS1, _ := http.Get(baseURL + "/downloads/install.ps1")
	ps1Body, _ := io.ReadAll(respPS1.Body)
	respPS1.Body.Close()
	if respPS1.StatusCode != 200 || !strings.Contains(string(ps1Body), "lockbox-windows-amd64.exe") {
		t.Fatalf("install.ps1 unexpected: %d", respPS1.StatusCode)
	}

	respBin, _ := http.Get(baseURL + "/downloads/lockbox-linux-amd64")
	binBody, _ := io.ReadAll(respBin.Body)
	respBin.Body.Close()
	if respBin.StatusCode != 200 || string(binBody) != "fake-elf-binary" {
		t.Fatalf("binary download unexpected: %d %q", respBin.StatusCode, binBody)
	}

	// Path traversal blocked
	respTrav, _ := http.Get(baseURL + "/downloads/..%2Flockbox.db")
	respTrav.Body.Close()
	if respTrav.StatusCode != 404 {
		t.Fatalf("expected 404 on traversal download, got %d", respTrav.StatusCode)
	}

	// 2. Initialize vault & verify security headers + cookie + adminToken
	initResp, err := http.Post(baseURL+"/api/vault/init", "application/json", strings.NewReader(`{"passphrase":"e2e-master-passphrase"}`))
	if err != nil || initResp.StatusCode != 200 {
		t.Fatalf("init failed: %v", err)
	}
	if initResp.Header.Get("Cache-Control") != "no-store" || initResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", initResp.Header)
	}
	var initOut struct {
		AdminToken string `json:"adminToken"`
	}
	_ = json.NewDecoder(initResp.Body).Decode(&initOut)
	cookies := initResp.Cookies()
	initResp.Body.Close()
	if !strings.HasPrefix(initOut.AdminToken, "lba_") || len(cookies) == 0 {
		t.Fatalf("expected lba_ token and session cookie")
	}

	// 3. Cookie-authenticated state change WITHOUT X-Lockbox-CSRF: 1 must fail with 403 (H-5)
	csrfReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/agents", strings.NewReader(`{"name":"csrf-agent"}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.AddCookie(cookies[0])
	csrfResp, _ := http.DefaultClient.Do(csrfReq)
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Lockbox-CSRF header, got %d", csrfResp.StatusCode)
	}

	// 3b. Cookie-authenticated state-changing request from a reverse-proxied non-standard port:
	// mismatched Origin port must be blocked (403), matching Host:port + Origin must succeed (201).
	crossPortReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/agents", strings.NewReader(`{"name":"cross-port"}`))
	crossPortReq.Host = "192.0.2.10:18480"
	crossPortReq.Header.Set("Content-Type", "application/json")
	crossPortReq.Header.Set("X-Lockbox-CSRF", "1")
	crossPortReq.Header.Set("Origin", "http://192.0.2.10:3000")
	crossPortReq.AddCookie(cookies[0])
	crossPortResp, _ := http.DefaultClient.Do(crossPortReq)
	crossPortResp.Body.Close()
	if crossPortResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-port Origin, got %d", crossPortResp.StatusCode)
	}

	samePortReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/agents", strings.NewReader(`{"name":"webui-proxy-agent"}`))
	samePortReq.Host = "192.0.2.10:18480"
	samePortReq.Header.Set("Content-Type", "application/json")
	samePortReq.Header.Set("X-Lockbox-CSRF", "1")
	samePortReq.Header.Set("Origin", "http://192.0.2.10:18480")
	samePortReq.AddCookie(cookies[0])
	samePortResp, err := http.DefaultClient.Do(samePortReq)
	if err != nil {
		t.Fatalf("same-port proxied cookie request failed: %v", err)
	}
	samePortResp.Body.Close()
	if samePortResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for matching Host:port and Origin, got %d", samePortResp.StatusCode)
	}

	// 4. Create agent with Bearer lba_ admin token (CLI path)
	createAgReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/agents", strings.NewReader(`{"name":"mcp-agent","canCreateSecrets":true}`))
	createAgReq.Header.Set("Content-Type", "application/json")
	createAgReq.Header.Set("Authorization", "Bearer "+initOut.AdminToken)
	createAgResp, err := http.DefaultClient.Do(createAgReq)
	if err != nil || createAgResp.StatusCode != 201 {
		t.Fatalf("create agent failed: %v %v", createAgResp, err)
	}
	var agOut struct {
		Agent struct{ ID string } `json:"agent"`
		Token string              `json:"token"`
	}
	_ = json.NewDecoder(createAgResp.Body).Decode(&agOut)
	createAgResp.Body.Close()

	// 5. Agent lbx_ token MUST be rejected on admin routes with 403
	badAdmReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/secrets", nil)
	badAdmReq.Header.Set("Authorization", "Bearer "+agOut.Token)
	badAdmResp, _ := http.DefaultClient.Do(badAdmReq)
	badAdmResp.Body.Close()
	if badAdmResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent token on admin route, got %d", badAdmResp.StatusCode)
	}

	// 6. MCP Streamable HTTP: create secret + execute HTTP request with gzipped secret reflection scrubbed
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("reflected=" + r.Header.Get("Authorization")))
		_ = gz.Close()
	}))
	defer upstream.Close()

	callMCP := func(body map[string]any) map[string]any {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+agOut.Token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("MCP call failed: %v", err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return out
	}

	createRes := callMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "vault_create_secret",
			"arguments": map[string]any{
				"type":            "api_key",
				"name":            "Local Echo",
				"allowed_origins": []string{upstream.URL},
				"value":           "sk_mcp_secret_99999",
				"injection_mode":  "bearer",
			},
		},
	})
	if strings.Contains(mustJSON(createRes), "sk_mcp_secret_99999") {
		t.Fatal("vault_create_secret leaked secret value in response")
	}

	httpRes := callMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "vault_http_request",
			"arguments": map[string]any{
				"secret_ref": "local-echo",
				"method":     "GET",
				"url":        upstream.URL + "/ping",
			},
		},
	})
	httpJSON := mustJSON(httpRes)
	if strings.Contains(httpJSON, "sk_mcp_secret_99999") {
		t.Fatalf("MCP leaked gzipped secret: %s", httpJSON)
	}
	if !strings.Contains(httpJSON, "[REDACTED_BY_LOCKBOX]") {
		t.Fatalf("expected scrubbed reflection in MCP response: %s", httpJSON)
	}

	// 7. Full Admin CRUD endpoints (GET/PUT/DELETE secrets, TOTP, rotate/revoke/permissions/DELETE agents, grants)
	doAdm := func(method, p, body string) *http.Response {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, baseURL+p, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+initOut.AdminToken)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, p, err)
		}
		return res
	}

	// Create web_login secret with TOTP, read it, preview TOTP, update it, grant it, revoke grant, delete secret
	secRes := doAdm(http.MethodPost, "/api/secrets", `{"type":"web_login","name":"Router","allowedOrigins":["https://router.local:8443"],"payload":{"username":"admin","password":"pw1","totpSecret":"JBSWY3DPEHPK3PXP"}}`)
	var createdSec struct {
		Secret struct{ ID string } `json:"secret"`
	}
	_ = json.NewDecoder(secRes.Body).Decode(&createdSec)
	secRes.Body.Close()
	if secRes.StatusCode != 201 || createdSec.Secret.ID == "" {
		t.Fatalf("create web_login failed: %d", secRes.StatusCode)
	}

	getRes := doAdm(http.MethodGet, "/api/secrets/"+createdSec.Secret.ID, "")
	getRes.Body.Close()
	if getRes.StatusCode != 200 {
		t.Fatalf("GET secret failed: %d", getRes.StatusCode)
	}
	totpRes := doAdm(http.MethodGet, "/api/secrets/"+createdSec.Secret.ID+"/totp", "")
	totpRes.Body.Close()
	if totpRes.StatusCode != 200 {
		t.Fatalf("GET totp failed: %d", totpRes.StatusCode)
	}
	putRes := doAdm(http.MethodPut, "/api/secrets/"+createdSec.Secret.ID, `{"name":"Router Updated","allowInsecureTls":true}`)
	putRes.Body.Close()
	if putRes.StatusCode != 200 {
		t.Fatalf("PUT secret failed: %d", putRes.StatusCode)
	}

	// Grant + Delete grant
	grRes := doAdm(http.MethodPost, "/api/grants", `{"agentId":"`+agOut.Agent.ID+`","secretId":"`+createdSec.Secret.ID+`"}`)
	var createdGr struct {
		Grant struct{ ID string } `json:"grant"`
	}
	_ = json.NewDecoder(grRes.Body).Decode(&createdGr)
	grRes.Body.Close()
	if grRes.StatusCode != 201 || createdGr.Grant.ID == "" {
		t.Fatalf("POST grant failed: %d", grRes.StatusCode)
	}
	delGr := doAdm(http.MethodDelete, "/api/grants/"+createdGr.Grant.ID, "")
	delGr.Body.Close()
	if delGr.StatusCode != 200 {
		t.Fatalf("DELETE grant failed: %d", delGr.StatusCode)
	}

	// Agent rotate, revoke, permissions, delete
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/agents/" + agOut.Agent.ID + "/rotate", `{}`},
		{http.MethodPost, "/api/agents/" + agOut.Agent.ID + "/revoke", `{"revoked":true}`},
		{http.MethodPost, "/api/agents/" + agOut.Agent.ID + "/permissions", `{"canCreateSecrets":false}`},
		{http.MethodDelete, "/api/secrets/" + createdSec.Secret.ID, ""},
		{http.MethodDelete, "/api/agents/" + agOut.Agent.ID, ""},
	} {
		r := doAdm(tc.method, tc.path, tc.body)
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("%s %s returned %d", tc.method, tc.path, r.StatusCode)
		}
	}
}

func TestNativeAutoTLSAndHotCertReload(t *testing.T) {
	_, baseURL, _ := setupTestServer(t, "auto")
	if !strings.HasPrefix(baseURL, "https://") {
		t.Fatalf("expected https URL in auto TLS mode, got %s", baseURL)
	}

	// Verify plain HTTP request to the same HTTPS port gets 308 Permanent Redirect -> https://
	httpURL := "http://" + strings.TrimPrefix(baseURL, "https://") + "/api/health"
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	redirResp, err := noRedirectClient.Get(httpURL)
	if err != nil {
		t.Fatalf("plain HTTP redirect request failed: %v", err)
	}
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("expected 308 Permanent Redirect on HTTP->HTTPS port, got %d", redirResp.StatusCode)
	}
	if loc := redirResp.Header.Get("Location"); loc != baseURL+"/api/health" {
		t.Fatalf("expected Location=%s/api/health, got %q", baseURL, loc)
	}

	// Bootstrap self-signed cert works for /api/vault/init
	insecureClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	res, err := insecureClient.Post(baseURL+"/api/vault/init", "application/json", strings.NewReader(`{"passphrase":"tls-master-passphrase"}`))
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("HTTPS init failed: %v %v", res, err)
	}
	// Verify Secure cookie flag set over HTTPS (A-1 / H-5)
	if len(res.Cookies()) == 0 || !res.Cookies()[0].Secure {
		t.Fatal("expected Secure flag on admin cookie over HTTPS")
	}
	res.Body.Close()

	// Download Lockbox Root CA and connect with STRICT TLS verification (no InsecureSkipVerify!)
	caResp, err := insecureClient.Get(baseURL + "/api/ca.pem")
	if err != nil || caResp.StatusCode != 200 {
		t.Fatalf("download CA failed: %v", err)
	}
	caPEM, _ := io.ReadAll(caResp.Body)
	caResp.Body.Close()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse downloaded Root CA")
	}
	strictClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	healthResp, err := strictClient.Get(baseURL + "/api/health")
	if err != nil || healthResp.StatusCode != 200 {
		t.Fatalf("strict CA-verified HTTPS request failed after auto-cert hot reload: %v", err)
	}
	healthResp.Body.Close()
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
