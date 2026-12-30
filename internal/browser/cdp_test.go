package browser

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

func startMockCDPServer(t *testing.T, liveURL *string, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			wsURL := "ws://" + r.Host + "/devtools/browser/mock"
			_ = json.NewEncoder(w).Encode(map[string]string{
				"webSocketDebuggerUrl": wsURL,
			})
			return
		}
		if r.URL.Path == "/devtools/browser/mock" {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close(websocket.StatusNormalClosure, "")
			for {
				_, data, err := c.Read(r.Context())
				if err != nil {
					return
				}
				var req cdpMsg
				if err := json.Unmarshal(data, &req); err != nil {
					continue
				}
				var res any = map[string]any{}
				switch req.Method {
				case "Target.createBrowserContext":
					res = map[string]any{"browserContextId": "bc-1"}
				case "Target.createTarget":
					res = map[string]any{"targetId": "tgt-1"}
				case "Target.attachToTarget":
					res = map[string]any{"sessionId": "cdp-sess-1"}
				case "Page.navigate":
					if p, ok := req.Params.(map[string]any); ok {
						if u, ok := p["url"].(string); ok {
							mu.Lock()
							*liveURL = u
							mu.Unlock()
						}
					}
					res = map[string]any{"frameId": "f-1"}
				case "Page.captureScreenshot":
					res = map[string]any{"data": "iVBORw0KGgo="}
				case "Runtime.evaluate":
					expr := ""
					if p, ok := req.Params.(map[string]any); ok {
						expr, _ = p["expression"].(string)
					}
					mu.Lock()
					cur := *liveURL
					mu.Unlock()
					switch {
					case expr == "document.readyState":
						res = map[string]any{"result": map[string]any{"value": "complete"}}
					case strings.Contains(expr, "location.href") && strings.Contains(expr, "document.title") && !strings.Contains(expr, "elements"):
						res = map[string]any{"result": map[string]any{"value": map[string]any{"url": cur, "title": "Router Dashboard"}}}
					case strings.Contains(expr, "location.href") && !strings.Contains(expr, "elements"):
						res = map[string]any{"result": map[string]any{"value": map[string]any{"url": cur}}}
					case strings.Contains(expr, "filledUsername"):
						res = map[string]any{"result": map[string]any{"value": map[string]any{
							"ok": true, "filledUsername": true, "filledPassword": true, "filledTotp": true, "submitted": true,
						}}}
					case strings.Contains(expr, "el.click()"):
						res = map[string]any{"result": map[string]any{"value": map[string]any{"ok": true}}}
					case strings.Contains(expr, "requestSubmit"):
						res = map[string]any{"result": map[string]any{"value": map[string]any{"ok": true}}}
					default:
						res = map[string]any{"result": map[string]any{"value": map[string]any{
							"url":      cur,
							"title":    "Router Login",
							"bodyText": "Welcome admin password=router-secret-pw",
							"elements": []map[string]any{
								{"tag": "input", "type": "password", "selector": "input[type=\"password\"]", "text": "", "value": "[MASKED_PASSWORD]"},
							},
						}}}
					}
				}
				rawRes, _ := json.Marshal(res)
				out, _ := json.Marshal(cdpMsg{ID: req.ID, Result: rawRes})
				_ = c.Write(r.Context(), websocket.MessageText, out)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestBrowserBrokerSecurityAndCDPFlow(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	v := vault.NewService(db, lcrypto.NewLocalCA(), 0)
	if err := v.InitializeWithKDF("browser-test-pass", 8*1024, 1, 1); err != nil {
		t.Fatalf("init: %v", err)
	}

	sec, err := v.CreateSecret(vault.CreateSecretInput{
		Name:             "Router UI",
		Type:             store.SecretTypeWebLogin,
		AllowedOrigins:   []string{"https://router.local:8443"},
		AllowInsecureTLS: true,
		Payload:          json.RawMessage(`{"username":"admin","password":"router-secret-pw","totpSecret":"JBSWY3DPEHPK3PXP"}`),
	})
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	ag1, _, _ := v.CreateAgent(vault.CreateAgentInput{Name: "agent-1"})
	ag2, _, _ := v.CreateAgent(vault.CreateAgentInput{Name: "agent-2"})
	_, _ = v.UpsertGrant(vault.UpsertGrantInput{AgentID: ag1.ID, SecretID: sec.ID})

	// 1. Disabled broker returns ErrBrowserDisabled
	disabled := NewBroker(Options{Vault: v, CDPURL: ""})
	defer disabled.Shutdown()
	if disabled.Enabled() {
		t.Fatal("expected broker to be disabled")
	}

	// 2. Enabled broker against mock CDP server
	var mu sync.Mutex
	liveURL := "https://router.local:8443/login"
	mockCDP := startMockCDPServer(t, &liveURL, &mu)

	allowShots := false
	b := NewBroker(Options{
		Vault:               v,
		CDPURL:              mockCDP.URL,
		RestrictToGrants:    true,
		AllowScreenshots:    &allowShots,
		MaxSessionsPerAgent: 1,
	})
	defer b.Shutdown()
	ctx := context.Background()

	// Ungranted origin blocked by RestrictToGrants (A-5 / H-6)
	if _, err := b.Open(ctx, ag1, "https://ungranted.example.com", ""); err == nil {
		t.Fatal("expected ungranted origin to be blocked")
	}

	// Granted origin succeeds
	snap, err := b.Open(ctx, ag1, "https://router.local:8443/login", "")
	if err != nil {
		t.Fatalf("Open granted origin failed: %v", err)
	}
	if snap.SessionID == "" {
		t.Fatal("expected session ID")
	}

	// MaxSessionsPerAgent=1 enforced (H-6)
	if _, err := b.Open(ctx, ag1, "https://router.local:8443/login", ""); err == nil {
		t.Fatal("expected second concurrent session to hit session cap")
	}

	// Cross-agent session isolation
	if _, err := b.Snapshot(ctx, ag2, snap.SessionID); err == nil {
		t.Fatal("expected agent-2 to be denied access to agent-1's session")
	}

	// Screenshot blocked when AllowScreenshots=false (A-6)
	if _, err := b.Screenshot(ctx, ag1, snap.SessionID); err == nil {
		t.Fatal("expected screenshot to be blocked when AllowScreenshots=false")
	}

	// Live-origin FillLogin succeeds and scrubs password from subsequent snapshots
	fillRes, err := b.FillLogin(ctx, ag1, snap.SessionID, sec.Slug, true)
	if err != nil || !fillRes.FilledPassword || !fillRes.FilledTOTP {
		t.Fatalf("FillLogin failed: %+v err=%v", fillRes, err)
	}
	afterSnap, err := b.Snapshot(ctx, ag1, snap.SessionID)
	if err != nil {
		t.Fatalf("Snapshot after fill: %v", err)
	}
	if strings.Contains(afterSnap.TextPreview, "router-secret-pw") {
		t.Fatalf("password leaked in snapshot textPreview: %s", afterSnap.TextPreview)
	}

	// Click & Type work on active session
	if _, err := b.Click(ctx, ag1, snap.SessionID, "#btn"); err != nil {
		t.Fatalf("Click failed: %v", err)
	}
	if _, err := b.Type(ctx, ag1, snap.SessionID, "#search", "status", true); err != nil {
		t.Fatalf("Type failed: %v", err)
	}

	// Phishing origin redirect blocks FillLogin (live origin read from Chromium!)
	mu.Lock()
	liveURL = "https://evil.example.com/phish"
	mu.Unlock()
	if _, err := b.FillLogin(ctx, ag1, snap.SessionID, sec.Slug, true); err == nil {
		t.Fatal("expected FillLogin on phishing origin to be blocked")
	}

	// CloseSession works for owning agent only
	if b.CloseSession(ctx, ag2, snap.SessionID) {
		t.Fatal("agent-2 should not close agent-1's session")
	}
	if !b.CloseSession(ctx, ag1, snap.SessionID) {
		t.Fatal("expected CloseSession to return true")
	}
}
