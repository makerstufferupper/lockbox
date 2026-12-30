package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds runtime configuration for lockboxd.
type Config struct {
	Host             string
	Port             int
	ProxyHost        string
	ProxyPort        int
	DataDir          string
	DBPath           string
	CertsDir         string
	CLIDistDir       string
	MasterPassphrase string
	InitToken        string

	// TLS configuration for the Admin API / MCP listener:
	// "off"    - plain HTTP (use behind Caddy / Traefik / Tailscale Serve)
	// "auto"   - native HTTPS using an ECDSA cert signed by Lockbox's Local Root CA
	// "custom" - native HTTPS using TLSCertFile and TLSKeyFile
	TLSMode     string
	TLSCertFile string
	TLSKeyFile  string
	TLSHosts    []string
	TrustProxy  bool

	// Optional allowed web UI origins for CORS + CSRF origin validation (e.g. https://lockbox.local:18480)
	CORSOrigins []string

	// Auto-lock timeout in minutes (0 disables auto-lock)
	AutoLockMinutes int

	// Optional remote Chromium DevTools Protocol (CDP) endpoint (e.g. http://browser:9222)
	CDPURL                      string
	BrowserRestrictToGrants     bool
	BrowserAllowScreenshots     bool
	BrowserMaxSessionsPerAgent  int
	BrowserIdleSeconds          int

	// Public URLs displayed in setup/CLI snippets
	PublicURL      string
	ProxyPublicURL string

	// Max upstream response body size in bytes (default 10 MiB)
	MaxUpstreamResponseBytes int64
}

func Load() Config {
	host := envStr("LOCKBOX_HOST", "0.0.0.0")
	port := envInt("LOCKBOX_PORT", 8080)
	proxyHost := envStr("LOCKBOX_PROXY_HOST", "0.0.0.0")
	proxyPort := envInt("LOCKBOX_PROXY_PORT", 8443)
	dataDir, _ := filepath.Abs(envStr("LOCKBOX_DATA_DIR", "./data"))
	tlsMode := strings.ToLower(envStr("LOCKBOX_TLS_MODE", "auto"))

	scheme := "http"
	if tlsMode == "auto" || tlsMode == "custom" {
		scheme = "https"
	}

	publicURL := envStr("LOCKBOX_PUBLIC_URL", fmt.Sprintf("%s://localhost:%d", scheme, port))
	proxyPublicURL := envStr("LOCKBOX_PROXY_PUBLIC_URL", fmt.Sprintf("http://localhost:%d", proxyPort))

	return Config{
		Host:                       host,
		Port:                       port,
		ProxyHost:                  proxyHost,
		ProxyPort:                  proxyPort,
		DataDir:                    dataDir,
		DBPath:                     envStr("LOCKBOX_DB_PATH", filepath.Join(dataDir, "lockbox.db")),
		CertsDir:                   envStr("LOCKBOX_CERTS_DIR", filepath.Join(dataDir, "certs")),
		CLIDistDir:                 envStr("LOCKBOX_CLI_DIST_DIR", "/usr/local/share/lockbox/cli"),
		MasterPassphrase:           os.Getenv("LOCKBOX_MASTER_PASSPHRASE"),
		InitToken:                  os.Getenv("LOCKBOX_INIT_TOKEN"),
		TLSMode:                    tlsMode,
		TLSCertFile:                os.Getenv("LOCKBOX_TLS_CERT"),
		TLSKeyFile:                 os.Getenv("LOCKBOX_TLS_KEY"),
		TLSHosts:                   envCSV("LOCKBOX_TLS_HOSTS"),
		TrustProxy:                 envBool("LOCKBOX_TRUST_PROXY", false),
		CORSOrigins:                envCSV("LOCKBOX_CORS_ORIGINS"),
		AutoLockMinutes:            envInt("LOCKBOX_AUTO_LOCK_MINUTES", 0),
		CDPURL:                     strings.TrimSpace(os.Getenv("LOCKBOX_CDP_URL")),
		BrowserRestrictToGrants:    envBool("LOCKBOX_BROWSER_RESTRICT_TO_GRANTS", true),
		BrowserAllowScreenshots:    envBool("LOCKBOX_BROWSER_ALLOW_SCREENSHOTS", true),
		BrowserMaxSessionsPerAgent: envInt("LOCKBOX_BROWSER_MAX_SESSIONS_PER_AGENT", 4),
		BrowserIdleSeconds:         envInt("LOCKBOX_BROWSER_IDLE_SECONDS", 600),
		PublicURL:                  strings.TrimRight(publicURL, "/"),
		ProxyPublicURL:             strings.TrimRight(proxyPublicURL, "/"),
		MaxUpstreamResponseBytes:   int64(envInt("LOCKBOX_MAX_RESPONSE_BYTES", 10*1024*1024)),
	}
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envCSV(key string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
