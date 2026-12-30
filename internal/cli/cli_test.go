package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/makerstufferupper/lockbox/internal/api"
	"github.com/makerstufferupper/lockbox/internal/browser"
	"github.com/makerstufferupper/lockbox/internal/config"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

func TestCLIEndToEndWorkflow(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := store.Open(filepath.Join(tmpDir, "lockbox.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ca := lcrypto.NewLocalCA()
	v := vault.NewService(db, ca, 0)
	b := browser.NewBroker(browser.Options{Vault: v})
	t.Cleanup(b.Shutdown)

	srv, err := api.NewServer(config.Config{
		Host:           "127.0.0.1",
		Port:           0,
		DataDir:        tmpDir,
		CertsDir:       filepath.Join(tmpDir, "certs"),
		TLSMode:        "off",
		PublicURL:      "http://127.0.0.1:8080",
		ProxyPublicURL: "http://127.0.0.1:8443",
	}, v, ca, b, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	baseURL, _, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })

	cfgPath := filepath.Join(tmpDir, "cli-config.json")
	t.Setenv("LOCKBOX_CONFIG", cfgPath)

	cmds := [][]string{
		{"config", "set", "--url", baseURL},
		{"status"},
		{"init", "--passphrase", "cli-test-passphrase"},
		{"secrets", "create", "--type", "api_key", "--name", "GitHub CLI", "--origins", "https://api.github.com", "--value", "ghp_cli_123456"},
		{"secrets", "list"},
		{"agents", "create", "--name", "cli-agent"},
		{"agents", "list"},
		{"grants", "list"},
		{"audit", "--limit", "10"},
		{"ca", "info"},
		{"proxy-env"},
		{"lock"},
		{"unlock", "--passphrase", "cli-test-passphrase"},
		{"logout"},
	}
	for _, args := range cmds {
		if err := Run(args); err != nil {
			t.Fatalf("cli.Run(%v) failed: %v", args, err)
		}
	}

	// Verify CLI config file permissions are 0600
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat cli config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 CLI config perms, got %o", info.Mode().Perm())
	}

	// Verify agent CallMCP and DownloadRaw
	_, agTok, err := v.CreateAgent(vault.CreateAgentInput{Name: "mcp-cli-agent"})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	client, err := NewClient(Config{URL: baseURL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	caBytes, err := client.DownloadRaw("/api/ca.pem")
	if err != nil || len(caBytes) == 0 {
		t.Fatalf("DownloadRaw CA failed: %v", err)
	}
	if err := Run([]string{"--url", baseURL, "cap", "--token", agTok}); err != nil {
		t.Fatalf("cli cap failed: %v", err)
	}
}
