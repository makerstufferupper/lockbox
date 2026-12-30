package config

import "testing"

func TestLoadDefaultsAndOverrides(t *testing.T) {
	// Default TLS mode must be "auto" (HTTPS by default)
	t.Setenv("LOCKBOX_TLS_MODE", "")
	t.Setenv("LOCKBOX_PORT", "")
	t.Setenv("LOCKBOX_BROWSER_ALLOW_SCREENSHOTS", "")
	t.Setenv("LOCKBOX_CORS_ORIGINS", "")
	cfg := Load()
	if cfg.TLSMode != "auto" {
		t.Fatalf("expected default TLSMode=auto, got %q", cfg.TLSMode)
	}
	if cfg.Port != 8080 || cfg.ProxyPort != 8443 {
		t.Fatalf("unexpected default ports: %d / %d", cfg.Port, cfg.ProxyPort)
	}
	if !cfg.BrowserRestrictToGrants || !cfg.BrowserAllowScreenshots {
		t.Fatal("unexpected default browser flags")
	}

	t.Setenv("LOCKBOX_TLS_MODE", "off")
	t.Setenv("LOCKBOX_PORT", "18470")
	t.Setenv("LOCKBOX_BROWSER_ALLOW_SCREENSHOTS", "false")
	t.Setenv("LOCKBOX_CORS_ORIGINS", "https://a.local, https://b.local")
	cfg2 := Load()
	if cfg2.TLSMode != "off" || cfg2.Port != 18470 || cfg2.BrowserAllowScreenshots || len(cfg2.CORSOrigins) != 2 {
		t.Fatalf("env overrides not applied properly: %+v", cfg2)
	}
}
