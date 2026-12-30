package vault

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/store"
	_ "modernc.org/sqlite"
)

func newTestVault(t *testing.T) (*Service, *store.DB) {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ca := lcrypto.NewLocalCA()
	svc := NewService(db, ca, 0)
	if err := svc.InitializeWithKDF("test-master-passphrase", 8*1024, 1, 1); err != nil {
		t.Fatalf("InitializeWithKDF: %v", err)
	}
	return svc, db
}

func TestVaultSecurityInvariants(t *testing.T) {
	svc, _ := newTestVault(t)

	// 1. Sealed Root CA is unlocked with vault and locked when vault locks (A-4)
	if !svc.CA().IsUnlocked() || svc.CA().CertPEM() == "" {
		t.Fatal("expected sealed CA to be unlocked after init")
	}
	svc.Lock()
	if svc.IsUnlocked() || svc.CA().IsUnlocked() || !svc.CA().HasPublicCert() {
		t.Fatal("expected master key & CA private key wiped on Lock, while public cert stays readable")
	}
	ok, err := svc.Unlock("wrong-pass", "127.0.0.1")
	if err != nil || ok {
		t.Fatalf("expected failed unlock, got ok=%v err=%v", ok, err)
	}
	ok, err = svc.Unlock("test-master-passphrase", "127.0.0.1")
	if err != nil || !ok || !svc.CA().IsUnlocked() {
		t.Fatalf("expected unlock to restore sealed CA: ok=%v err=%v", ok, err)
	}

	// 2. New agents default to CanCreateSecrets = false (A-7)
	agent, tok, err := svc.CreateAgent(CreateAgentInput{Name: "agent-a"})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if agent.CanCreateSecrets {
		t.Fatal("expected CanCreateSecrets to default to false")
	}
	if svc.AuthenticateAgent(tok) == nil {
		t.Fatal("expected agent token to authenticate")
	}

	// Denied create when CanCreateSecrets=false
	_, err = svc.CreateSecretAsAgent(agent, CreateSecretInput{
		Name:           "Blocked",
		Type:           store.SecretTypeAPIKey,
		AllowedOrigins: []string{"https://api.example.com"},
		Payload:        json.RawMessage(`{"value":"abc","injectionMode":"bearer"}`),
	}, "self")
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for CanCreateSecrets=false, got: %v", err)
	}

	// 3. web_login secrets blocked from HTTP/proxy resolution unless opted in (H-2)
	webSec, err := svc.CreateSecret(CreateSecretInput{
		Name:           "pfSense",
		Type:           store.SecretTypeWebLogin,
		AllowedOrigins: []string{"https://192.168.1.1:8080"},
		Payload:        json.RawMessage(`{"username":"admin","password":"router-password"}`),
	})
	if err != nil {
		t.Fatalf("CreateSecret web_login: %v", err)
	}
	if _, err := svc.UpsertGrant(UpsertGrantInput{AgentID: agent.ID, SecretID: webSec.ID}); err != nil {
		t.Fatalf("UpsertGrant: %v", err)
	}
	if _, err := svc.ResolveAPISecretForRequest(agent, webSec.Slug, "https://192.168.1.1:8080/", "GET", "mcp_http_request"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected web_login HTTP resolution to be blocked by default, got: %v", err)
	}
	// Browser exact-origin resolution succeeds
	webAuth, err := svc.ResolveWebLoginForOrigin(agent, webSec.Slug, "https://192.168.1.1:8080")
	if err != nil || webAuth.Payload.Password != "router-password" {
		t.Fatalf("expected exact origin browser resolution to succeed: %v", err)
	}
	// Phishing origin fails
	if _, err := svc.ResolveWebLoginForOrigin(agent, webSec.Slug, "https://evil.example.com"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected phishing origin to be blocked: %v", err)
	}

	// 4. UpdateSecret rejects mismatched payload type (M-4)
	if _, err := svc.UpdateSecret(webSec.ID, UpdateSecretInput{
		Payload: json.RawMessage(`{"value":"wrong-type","injectionMode":"bearer"}`),
	}); err == nil {
		t.Fatal("expected UpdateSecret to reject api_key payload on web_login secret")
	}

	// 5. Grant cascade deletion when secret is deleted
	if _, err := svc.DeleteSecret(webSec.ID); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	grants, _ := svc.ListAllGrants()
	if len(grants) != 0 {
		t.Fatalf("expected cascading grant deletion, found %d grants", len(grants))
	}

	// 6. Agent secret creation with self vs everyone scope
	agent, err = svc.SetAgentCanCreateSecrets(agent.ID, true)
	if err != nil {
		t.Fatalf("SetAgentCanCreateSecrets: %v", err)
	}
	agentB, _, _ := svc.CreateAgent(CreateAgentInput{Name: "agent-b"})

	selfSec, err := svc.CreateSecretAsAgent(agent, CreateSecretInput{
		Name:           "Self Key",
		Type:           store.SecretTypeAPIKey,
		AllowedOrigins: []string{"https://api.self.local"},
		Payload:        json.RawMessage(`{"value":"self-val","injectionMode":"bearer"}`),
	}, "self")
	if err != nil {
		t.Fatalf("CreateSecretAsAgent self: %v", err)
	}
	sharedSec, err := svc.CreateSecretAsAgent(agent, CreateSecretInput{
		Name:           "Shared Key",
		Type:           store.SecretTypeAPIKey,
		AllowedOrigins: []string{"https://api.shared.local"},
		Payload:        json.RawMessage(`{"value":"shared-val","injectionMode":"bearer"}`),
	}, "everyone")
	if err != nil {
		t.Fatalf("CreateSecretAsAgent everyone: %v", err)
	}

	capsA, _ := svc.ListCapabilitiesForAgent(agent)
	capsB, _ := svc.ListCapabilitiesForAgent(agentB)
	if len(capsA) != 2 || len(capsB) != 1 || capsB[0].Slug != sharedSec.Slug {
		t.Fatalf("unexpected scope isolation: A=%d B=%d (self=%s shared=%s)", len(capsA), len(capsB), selfSec.Slug, sharedSec.Slug)
	}

	// 7. Audit logs captured init, lock, failed unlock, unlock, and denied attempts
	audits, err := svc.ListAudit(50, "")
	if err != nil || len(audits) < 5 {
		t.Fatalf("expected comprehensive audit trail, got %d entries (err=%v)", len(audits), err)
	}
}

func TestZeroKnowledgeMigrateV1Database(t *testing.T) {
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "v1.db")
	dstPath := filepath.Join(tmp, "v2.db")

	// Build a Node.js v0.1-format SQLite DB using exact Node v0.1 Argon2id + AES-GCM framing
	v1DB, err := sql.Open("sqlite", srcPath)
	if err != nil {
		t.Fatalf("open v1 db: %v", err)
	}
	_, err = v1DB.Exec(`
		CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		CREATE TABLE secrets (
			id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, type TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '', allowed_origins TEXT NOT NULL, allowed_paths TEXT NOT NULL,
			allowed_methods TEXT NOT NULL, injection_mode TEXT, header_name TEXT, query_param TEXT, json_field TEXT,
			placeholder TEXT NOT NULL UNIQUE, has_totp INTEGER NOT NULL DEFAULT 0, shared_with_all INTEGER NOT NULL DEFAULT 0,
			encrypted_payload TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);
		CREATE TABLE agents (
			id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '',
			token_prefix TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, revoked INTEGER NOT NULL DEFAULT 0,
			can_create_secrets INTEGER NOT NULL DEFAULT 1, expires_at TEXT, created_at TEXT NOT NULL, last_used_at TEXT
		);
		CREATE TABLE grants (
			id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, secret_id TEXT NOT NULL,
			allowed_methods TEXT NOT NULL DEFAULT '[]', allowed_paths TEXT NOT NULL DEFAULT '[]',
			expires_at TEXT, created_at TEXT NOT NULL
		);
		CREATE TABLE audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, agent_id TEXT, agent_name TEXT,
			secret_id TEXT, secret_slug TEXT, action TEXT NOT NULL, target TEXT NOT NULL,
			decision TEXT NOT NULL, status_code INTEGER, detail TEXT
		);
	`)
	if err != nil {
		t.Fatalf("create v1 schema: %v", err)
	}

	// KDF + Node v0.1 canary vector for "test-passphrase"
	kdfJSON := `{"algorithm":"argon2id","salt":"MDEyMzQ1Njc4OWFiY2RlZg==","memory":65536,"passes":3,"parallelism":1,"tagLength":32}`
	canaryV1 := `{"ciphertext":"wPF8+sZz2SZAhtQ+LNec11qJxt79xZ0=","iv":"BwcHBwcHBwcHBwcH","tag":"A+Q9pt50rvVoTAd0YCrEqw=="}`
	_, _ = v1DB.Exec("INSERT INTO vault_meta (key, value) VALUES ('kdf_params', ?), ('canary', ?)", kdfJSON, canaryV1)

	// Encrypt a secret in v0.1 split-tag envelope format using the same derived key
	var kp lcrypto.KDFParams
	_ = json.Unmarshal([]byte(kdfJSON), &kp)
	masterKey, _ := lcrypto.DeriveMasterKey("test-passphrase", kp)
	defer lcrypto.ZeroBytes(masterKey)
	envV2, _ := lcrypto.SealJSON(store.WebLoginPayload{Username: "admin", Password: "pfsense-migrated-pw"}, masterKey)
	splitTag := func(b64 string) (string, string) {
		raw, _ := base64.StdEncoding.DecodeString(b64)
		return base64.StdEncoding.EncodeToString(raw[:len(raw)-16]), base64.StdEncoding.EncodeToString(raw[len(raw)-16:])
	}
	wCt, wTag := splitTag(envV2.WrappedDEK)
	dCt, dTag := splitTag(envV2.Ciphertext)
	envV1JSON, _ := json.Marshal(map[string]any{
		"v": 1, "wrappedDek": wCt, "dekIv": envV2.DEKNonce, "dekTag": wTag,
		"ciphertext": dCt, "iv": envV2.Nonce, "tag": dTag,
	})

	_, err = v1DB.Exec(`
		INSERT INTO secrets (id, slug, name, type, description, allowed_origins, allowed_paths, allowed_methods, placeholder, has_totp, shared_with_all, encrypted_payload, created_at, updated_at)
		VALUES ('sec-1', 'pfsense', 'pfSense', 'web_login', 'Router', '["https://192.168.1.1:8080"]', '["*"]', '["GET","POST"]', 'vault://pfsense', 0, 0, ?, '2026-12-29T00:00:00Z', '2026-12-29T00:00:00Z')`,
		string(envV1JSON),
	)
	if err != nil {
		t.Fatalf("insert v1 secret: %v", err)
	}
	tok, prefix, hash, _ := lcrypto.GenerateAgentToken()
	_, _ = v1DB.Exec(`INSERT INTO agents (id, name, description, token_prefix, token_hash, revoked, can_create_secrets, created_at) VALUES ('ag-1', 'antigravity', 'Mac', ?, ?, 0, 1, '2026-12-29T00:00:00Z')`, prefix, hash)
	_, _ = v1DB.Exec(`INSERT INTO grants (id, agent_id, secret_id, allowed_methods, allowed_paths, created_at) VALUES ('gr-1', 'ag-1', 'sec-1', '[]', '[]', '2026-12-29T00:00:00Z')`)
	_ = v1DB.Close()

	// Run zero-knowledge migration (no passphrase needed!)
	summary, err := MigrateV1Database(srcPath, dstPath)
	if err != nil {
		t.Fatalf("MigrateV1Database: %v", err)
	}
	if summary.Secrets != 1 || summary.Agents != 1 || summary.Grants != 1 {
		t.Fatalf("unexpected migration summary: %+v", summary)
	}

	// Open migrated v2 DB, unlock with original passphrase, verify decrypted secret & existing agent token!
	dstDB, err := store.Open(dstPath)
	if err != nil {
		t.Fatalf("open dst db: %v", err)
	}
	defer dstDB.Close()
	svc := NewService(dstDB, lcrypto.NewLocalCA(), 0)
	ok, err := svc.Unlock("test-passphrase", "127.0.0.1")
	if err != nil || !ok {
		t.Fatalf("Unlock migrated v2 DB failed: ok=%v err=%v", ok, err)
	}
	ag := svc.AuthenticateAgent(tok)
	if ag == nil || ag.Name != "antigravity" {
		t.Fatalf("migrated agent token failed to authenticate")
	}
	auth, err := svc.ResolveWebLoginForOrigin(*ag, "pfsense", "https://192.168.1.1:8080")
	if err != nil || auth.Payload.Password != "pfsense-migrated-pw" || !auth.Metadata.AllowInsecureTLS {
		t.Fatalf("migrated secret resolution failed: auth=%+v err=%v", auth, err)
	}
}
