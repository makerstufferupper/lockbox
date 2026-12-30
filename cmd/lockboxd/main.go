package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/makerstufferupper/lockbox/internal/api"
	"github.com/makerstufferupper/lockbox/internal/browser"
	"github.com/makerstufferupper/lockbox/internal/config"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/proxy"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

func main() {
	showVersion := flag.Bool("version", false, "Print Lockbox version and exit")
	migrateV1 := flag.String("migrate-v1", "", "Zero-knowledge migrate a Node.js v0.1 lockbox.db into LOCKBOX_DB_PATH and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("lockboxd %s\n", api.Version)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.Load()

	if *migrateV1 != "" {
		summary, err := vault.MigrateV1Database(*migrateV1, cfg.DBPath)
		if err != nil {
			logger.Error("v1 migration failed", "src", *migrateV1, "dst", cfg.DBPath, "err", err)
			os.Exit(1)
		}
		out, _ := json.Marshal(summary)
		fmt.Printf("Migrated v0.1 vault (%s -> %s): %s\n", *migrateV1, cfg.DBPath, string(out))
		return
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("failed to create data directory", "dir", cfg.DataDir, "err", err)
		os.Exit(1)
	}

	db, err := store.Open(cfg.DBPath)
	if err != nil {
		logger.Error("failed to open database", "path", cfg.DBPath, "err", err)
		os.Exit(1)
	}
	defer db.Close()

	ca := lcrypto.NewLocalCA()
	v := vault.NewService(db, ca, cfg.AutoLockMinutes)

	// Optional unattended auto-unlock for homelab restarts
	if cfg.MasterPassphrase != "" {
		if !v.IsInitialized() {
			if err := v.Initialize(cfg.MasterPassphrase); err != nil {
				logger.Error("auto-init failed", "err", err)
				os.Exit(1)
			}
		} else {
			ok, err := v.Unlock(cfg.MasterPassphrase, "env:auto-unlock")
			if err != nil || !ok {
				logger.Error("LOCKBOX_MASTER_PASSPHRASE failed to unlock vault", "err", err)
				os.Exit(1)
			}
		}
	}

	allowShots := cfg.BrowserAllowScreenshots
	b := browser.NewBroker(browser.Options{
		Vault:               v,
		CDPURL:              cfg.CDPURL,
		RestrictToGrants:    cfg.BrowserRestrictToGrants,
		AllowScreenshots:    &allowShots,
		MaxSessionsPerAgent: cfg.BrowserMaxSessionsPerAgent,
		IdleSeconds:         cfg.BrowserIdleSeconds,
	})
	defer b.Shutdown()

	apiSrv, err := api.NewServer(cfg, v, ca, b, logger)
	if err != nil {
		logger.Error("failed to create API server", "err", err)
		os.Exit(1)
	}

	proxySrv := proxy.NewServer(proxy.Options{
		Host:             cfg.ProxyHost,
		Port:             cfg.ProxyPort,
		Vault:            v,
		CA:               ca,
		MaxResponseBytes: cfg.MaxUpstreamResponseBytes,
	})

	apiURL, _, err := apiSrv.Start()
	if err != nil {
		logger.Error("failed to start API server", "err", err)
		os.Exit(1)
	}
	proxyURL, _, err := proxySrv.Start()
	if err != nil {
		logger.Error("failed to start proxy server", "err", err)
		os.Exit(1)
	}

	initStatus, unlocked := v.Status()
	vaultState := "UNINITIALIZED (run `lockbox init` or use optional Web UI)"
	if initStatus && !unlocked {
		vaultState = "LOCKED (run `lockbox unlock` or use optional Web UI)"
	} else if unlocked {
		vaultState = "UNLOCKED"
	}

	fmt.Printf("\nLockbox v%s (Go backend) running:\n", api.Version)
	fmt.Printf("  API & MCP Endpoint: %s (MCP at %s/mcp)\n", apiURL, apiURL)
	fmt.Printf("  CLI Downloads:      %s/downloads/ (install: curl -fsSL %s/downloads/install.sh | sh)\n", cfg.PublicURL, cfg.PublicURL)
	fmt.Printf("  Credential Proxy:   %s\n", proxyURL)
	fmt.Printf("  TLS Mode:           %s\n", cfg.TLSMode)
	fmt.Printf("  Browser CDP:        %s\n", func() string {
		if b.Enabled() {
			return cfg.CDPURL
		}
		return "disabled (optional; set LOCKBOX_CDP_URL)"
	}())
	fmt.Printf("  Data Directory:     %s\n", cfg.DataDir)
	fmt.Printf("  Vault Status:       %s\n\n", vaultState)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logger.Info("shutting down lockboxd")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Stop(ctx)
	_ = apiSrv.Stop(ctx)
	b.Shutdown()
	v.Lock()
}
