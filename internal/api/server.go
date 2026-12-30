package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/makerstufferupper/lockbox/internal/browser"
	"github.com/makerstufferupper/lockbox/internal/config"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/mcp"
	"github.com/makerstufferupper/lockbox/internal/security"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

const Version = "2.0.0"

type Server struct {
	cfg       config.Config
	vault     *vault.Service
	ca        *lcrypto.LocalCA
	browser   *browser.Broker
	sessions  *AdminSessionManager
	limiter   *security.UnlockRateLimiter
	mcp       *mcp.Handler
	logger    *slog.Logger
	httpSrv   *http.Server
	mux       *http.ServeMux

	tlsMu       sync.RWMutex
	serverCert  *tls.Certificate
	tlsEnabled  bool
	corsAllowed map[string]struct{}
}

func NewServer(
	cfg config.Config,
	v *vault.Service,
	ca *lcrypto.LocalCA,
	b *browser.Broker,
	logger *slog.Logger,
) (*Server, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	corsSet := make(map[string]struct{})
	for _, o := range cfg.CORSOrigins {
		if norm, err := security.NormalizeOrigin(o); err == nil {
			corsSet[norm] = struct{}{}
		}
	}

	s := &Server{
		cfg:         cfg,
		vault:       v,
		ca:          ca,
		browser:     b,
		sessions:    NewAdminSessionManager(12*time.Hour, 32),
		limiter:     security.NewUnlockRateLimiter(5),
		mcp:         &mcp.Handler{Vault: v, Browser: b, MaxResponseBytes: cfg.MaxUpstreamResponseBytes},
		logger:      logger,
		mux:         http.NewServeMux(),
		corsAllowed: corsSet,
	}

	if err := s.setupTLS(); err != nil {
		return nil, err
	}

	s.registerRoutes()
	s.httpSrv = &http.Server{
		Handler:           s.withMiddleware(s.mux),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if s.tlsEnabled {
		s.httpSrv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: s.getServerCertificate,
		}
	}
	return s, nil
}

func (s *Server) setupTLS() error {
	switch s.cfg.TLSMode {
	case "", "off":
		s.tlsEnabled = false
		return nil
	case "custom":
		if s.cfg.TLSCertFile == "" || s.cfg.TLSKeyFile == "" {
			return errors.New("LOCKBOX_TLS_MODE=custom requires LOCKBOX_TLS_CERT and LOCKBOX_TLS_KEY")
		}
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("load custom TLS keypair: %w", err)
		}
		s.serverCert = &cert
		s.tlsEnabled = true
		return nil
	case "auto":
		hosts := s.tlsHostnames()
		var certPath, keyPath string
		var err error
		if s.ca.IsUnlocked() {
			certPath, keyPath, err = s.ca.IssueServerCertToDisk(s.cfg.CertsDir, hosts)
		} else {
			certPath, keyPath, err = lcrypto.EnsureBootstrapServerCert(s.cfg.CertsDir, hosts)
		}
		if err != nil {
			return fmt.Errorf("prepare auto TLS cert: %w", err)
		}
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("load auto TLS cert: %w", err)
		}
		s.serverCert = &cert
		s.tlsEnabled = true
		return nil
	default:
		return fmt.Errorf("unsupported LOCKBOX_TLS_MODE %q (use off, auto, or custom)", s.cfg.TLSMode)
	}
}

func (s *Server) refreshAutoTLSCert() {
	if s.cfg.TLSMode != "auto" || !s.ca.IsUnlocked() {
		return
	}
	certPath, keyPath, err := s.ca.IssueServerCertToDisk(s.cfg.CertsDir, s.tlsHostnames())
	if err != nil {
		s.logger.Warn("failed to refresh CA-signed TLS server cert", "err", err)
		return
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return
	}
	s.tlsMu.Lock()
	s.serverCert = &cert
	s.tlsMu.Unlock()
}

func (s *Server) getServerCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	if s.serverCert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return s.serverCert, nil
}

func (s *Server) tlsHostnames() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	for _, h := range s.cfg.TLSHosts {
		add(h)
	}
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Hostname() != "" {
		add(u.Hostname())
	}
	add("lockbox")
	add("localhost")
	add("127.0.0.1")
	add("::1")
	return out
}

func (s *Server) Start() (string, int, error) {
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		if s.tlsEnabled {
			tlsLn := newHTTPToHTTPSListener(ln, s.httpSrv.TLSConfig)
			_ = s.httpSrv.Serve(tlsLn)
		} else {
			_ = s.httpSrv.Serve(ln)
		}
	}()
	scheme := "http"
	if s.tlsEnabled {
		scheme = "https"
	}
	host := s.cfg.Host
	if host == "0.0.0.0" || host == "" {
		host = "localhost"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port), port, nil
}

func (s *Server) Stop(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) Handler() http.Handler {
	return s.withMiddleware(s.mux)
}

func (s *Server) registerRoutes() {
	// Root discovery info (pure backend — no bundled Web UI)
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Not found"})
			return
		}
		init, unlocked := s.vault.Status()
		writeJSON(w, http.StatusOK, map[string]any{
			"name":           "lockbox",
			"version":        Version,
			"initialized":    init,
			"unlocked":       unlocked,
			"browserEnabled": s.browser != nil && s.browser.Enabled(),
			"endpoints": map[string]string{
				"health":    "/api/health",
				"mcp":       "/mcp",
				"caPem":     "/api/ca.pem",
				"downloads": "/downloads/",
				"installSh": "/downloads/install.sh",
			},
		})
	})

	// Public health, CA, and downloadable CLI binaries
	s.mux.HandleFunc("/api/health", s.handleHealth)
	s.mux.HandleFunc("/api/ca.pem", s.handleCAPem)
	s.mux.HandleFunc("/api/ca/info", s.handleCAInfo)
	s.mux.HandleFunc("/downloads", s.handleDownloads)
	s.mux.HandleFunc("/downloads/", s.handleDownloads)

	// Vault lifecycle
	s.mux.HandleFunc("/api/vault/status", s.handleVaultStatus)
	s.mux.HandleFunc("/api/vault/init", s.handleVaultInit)
	s.mux.HandleFunc("/api/vault/unlock", s.handleVaultUnlock)
	s.mux.HandleFunc("/api/vault/lock", s.requireAdmin(s.handleVaultLock))
	s.mux.HandleFunc("/api/vault/logout", s.handleVaultLogout)

	// Secrets CRUD (Admin-only)
	s.mux.HandleFunc("/api/secrets", s.requireAdmin(s.handleSecretsCollection))
	s.mux.HandleFunc("/api/secrets/", s.requireAdmin(s.handleSecretItem))

	// Agents CRUD (Admin-only)
	s.mux.HandleFunc("/api/agents", s.requireAdmin(s.handleAgentsCollection))
	s.mux.HandleFunc("/api/agents/", s.requireAdmin(s.handleAgentItem))

	// Grants CRUD (Admin-only)
	s.mux.HandleFunc("/api/grants", s.requireAdmin(s.handleGrantsCollection))
	s.mux.HandleFunc("/api/grants/", s.requireAdmin(s.handleGrantItem))

	// Audit (Admin-only)
	s.mux.HandleFunc("/api/audit", s.requireAdmin(s.handleAudit))

	// Model-Blind Streamable HTTP MCP Endpoint (Agent Bearer lbx_*)
	s.mux.Handle("/mcp", s.mcp)
}

// ---- Security Headers, CORS, and Safe Logging Middleware ----

func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers on every response (H-5)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}

		// Explicit CORS for optional decoupled Web UI
		if origin := r.Header.Get("Origin"); origin != "" && s.isAllowedCORSOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Lockbox-CSRF")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		start := time.Now()
		next.ServeHTTP(w, r)
		// Safe structured logging (L-4): never log Authorization, Cookie, or query params.
		s.logger.Info("http",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", clientIP(r, s.cfg.TrustProxy),
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) isAllowedCORSOrigin(origin string) bool {
	norm, err := security.NormalizeOrigin(origin)
	if err != nil {
		return false
	}
	_, ok := s.corsAllowed[norm]
	return ok
}

func (s *Server) isRequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.cfg.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return false
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, usedCookie, isAgent := ExtractAdminToken(r)
		if isAgent {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "Agent tokens are never permitted on admin endpoints",
			})
			return
		}
		if !s.vault.IsUnlocked() {
			writeJSON(w, http.StatusLocked, map[string]string{"error": "Vault is locked"})
			return
		}
		if !s.sessions.Validate(token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Admin authentication required"})
			return
		}

		// H-5 defense: require X-Lockbox-CSRF: 1 on state-changing cookie-authenticated requests
		// to block same-IP cross-port CSRF.
		if usedCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if r.Header.Get(CSRFHeaderName) != "1" {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "Missing CSRF protection header (X-Lockbox-CSRF: 1)",
				})
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				reqOrigin := requestOrigin(r, s.isRequestHTTPS(r))
				normOrigin, _ := security.NormalizeOrigin(origin)
				if normOrigin != reqOrigin && !s.isAllowedCORSOrigin(origin) {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error": "Cross-origin state-changing admin request blocked",
					})
					return
				}
			}
		}

		next(w, r)
	}
}

// ---- Handlers ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	init, unlocked := s.vault.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"version":        Version,
		"initialized":    init,
		"unlocked":       unlocked,
		"browserEnabled": s.browser != nil && s.browser.Enabled(),
	})
}

func (s *Server) handleCAPem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	pem := s.ca.CertPEM()
	if pem == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Vault CA not initialized yet"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="lockbox-ca.crt.pem"`)
	_, _ = io.WriteString(w, pem)
}

func (s *Server) handleCAInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fingerprintSha256": s.ca.FingerprintSHA256(),
		"publicUrl":         s.cfg.PublicURL,
		"proxyPublicUrl":    s.cfg.ProxyPublicURL,
	})
}

func (s *Server) handleVaultStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	init, unlocked := s.vault.Status()
	tok, _, isAgent := ExtractAdminToken(r)
	adminAuth := !isAgent && unlocked && s.sessions.Validate(tok)
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":        init,
		"unlocked":           unlocked,
		"adminAuthenticated": adminAuth,
		"browserEnabled":     s.browser != nil && s.browser.Enabled(),
		"publicUrl":          s.cfg.PublicURL,
		"proxyPublicUrl":     s.cfg.ProxyPublicURL,
		"version":            Version,
	})
}

func (s *Server) handleVaultInit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var body struct {
		Passphrase string `json:"passphrase"`
		InitToken  string `json:"initToken"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.cfg.InitToken != "" && !lcrypto.ConstantTimeStringEqual(body.InitToken, s.cfg.InitToken) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Invalid initToken"})
		return
	}
	if err := s.vault.Initialize(body.Passphrase); err != nil {
		writeVaultErr(w, err)
		return
	}
	s.refreshAutoTLSCert()
	sessID, err := s.sessions.Create()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create admin session"})
		return
	}
	SetAdminCookie(w, sessID, s.isRequestHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"initialized":        true,
		"unlocked":           true,
		"adminAuthenticated": true,
		"adminToken":         sessID,
	})
}

func (s *Server) handleVaultUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	ip := clientIP(r, s.cfg.TrustProxy)
	if allowed, retryAfter := s.limiter.Allow(ip); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "Too many unlock attempts; please wait before retrying",
		})
		return
	}

	var body struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &body); err != nil || body.Passphrase == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Passphrase is required"})
		return
	}

	ok, err := s.vault.Unlock(body.Passphrase, ip)
	if err != nil {
		writeVaultErr(w, err)
		return
	}
	s.limiter.RecordResult(ok)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid master passphrase"})
		return
	}

	s.refreshAutoTLSCert()
	sessID, err := s.sessions.Create()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create admin session"})
		return
	}
	SetAdminCookie(w, sessID, s.isRequestHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"initialized":        true,
		"unlocked":           true,
		"adminAuthenticated": true,
		"adminToken":         sessID,
	})
}

func (s *Server) handleVaultLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	s.vault.Lock()
	s.sessions.ClearAll()
	ClearAdminCookie(w, s.isRequestHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unlocked": false})
}

func (s *Server) handleVaultLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	tok, _, _ := ExtractAdminToken(r)
	s.sessions.Delete(tok)
	ClearAdminCookie(w, s.isRequestHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- Secrets ----

func (s *Server) handleSecretsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		secrets, err := s.vault.ListSecrets()
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"secrets": secrets})
	case http.MethodPost:
		var in vault.CreateSecretInput
		if err := decodeJSON(r, &in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		sec, err := s.vault.CreateSecret(in)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"secret": sec})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

func (s *Server) handleSecretItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/secrets/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Secret ID required"})
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "totp" {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}
		res, err := s.vault.GetTOTPPreviewForAdmin(id)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	if len(parts) > 1 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Not found"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		meta, payload, err := s.vault.GetSecretForAdmin(id)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"metadata": meta, "payload": payload})
	case http.MethodPut:
		var in vault.UpdateSecretInput
		if err := decodeJSON(r, &in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		sec, err := s.vault.UpdateSecret(id, in)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"secret": sec})
	case http.MethodDelete:
		deleted, err := s.vault.DeleteSecret(id)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Secret not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

// ---- Agents ----

func (s *Server) handleAgentsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		agents, err := s.vault.ListAgents()
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
	case http.MethodPost:
		var in vault.CreateAgentInput
		if err := decodeJSON(r, &in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ag, tok, err := s.vault.CreateAgent(in)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"agent": ag, "token": tok})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

func (s *Server) handleAgentItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/agents/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Agent ID required"})
		return
	}
	id := parts[0]

	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "rotate":
			ag, tok, err := s.vault.RotateAgentToken(id)
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"agent": ag, "token": tok})
			return
		case "revoke":
			var body struct {
				Revoked *bool `json:"revoked"`
			}
			_ = decodeOptionalJSON(r, &body)
			revoked := true
			if body.Revoked != nil {
				revoked = *body.Revoked
			}
			ag, err := s.vault.SetAgentRevoked(id, revoked)
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"agent": ag})
			return
		case "permissions":
			var body struct {
				CanCreateSecrets *bool `json:"canCreateSecrets"`
			}
			if err := decodeJSON(r, &body); err != nil || body.CanCreateSecrets == nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "canCreateSecrets boolean is required"})
				return
			}
			ag, err := s.vault.SetAgentCanCreateSecrets(id, *body.CanCreateSecrets)
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"agent": ag})
			return
		}
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		deleted, err := s.vault.DeleteAgent(id)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Agent not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	writeJSON(w, http.StatusNotFound, map[string]string{"error": "Not found"})
}

// ---- Grants ----

func (s *Server) handleGrantsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		grants, err := s.vault.ListAllGrants()
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
	case http.MethodPost:
		var in vault.UpsertGrantInput
		if err := decodeJSON(r, &in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		g, err := s.vault.UpsertGrant(in)
		if err != nil {
			writeVaultErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"grant": g})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

func (s *Server) handleGrantItem(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/grants/"), "/")
	if id == "" || strings.Contains(id, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Grant ID required"})
		return
	}
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	deleted, err := s.vault.DeleteGrant(id)
	if err != nil {
		writeVaultErr(w, err)
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Grant not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- Audit ----

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	agentID := r.URL.Query().Get("agentId")
	entries, err := s.vault.ListAudit(limit, agentID)
	if err != nil {
		writeVaultErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// ---- Helpers ----

func decodeJSON(r *http.Request, target any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		return errors.New("failed to read body")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return errors.New("empty JSON body")
	}
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

func decodeOptionalJSON(r *http.Request, target any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, 1*1024*1024))
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	return json.Unmarshal(data, target)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeVaultErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vault.ErrVaultLocked):
		writeJSON(w, http.StatusLocked, map[string]string{"error": err.Error()})
	case errors.Is(err, vault.ErrAlreadyInit):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, vault.ErrNotInitialized), errors.Is(err, vault.ErrBadRequest):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, vault.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, vault.ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	case errors.Is(err, vault.ErrKDFBusy):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
	default:
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "A record with that name or slug already exists"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
}

func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func requestOrigin(r *http.Request, isHTTPS bool) string {
	scheme := "http"
	if isHTTPS {
		scheme = "https"
	}
	norm, err := security.NormalizeOrigin(fmt.Sprintf("%s://%s", scheme, r.Host))
	if err != nil {
		return ""
	}
	return norm
}
