package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/makerstufferupper/lockbox/internal/api"
	"github.com/makerstufferupper/lockbox/internal/store"
	"golang.org/x/term"
)

func Run(args []string) error {
	if len(args) == 0 {
		printRootHelp()
		return nil
	}

	// Global flags before subcommand (--url, --insecure, --json)
	cfg := LoadConfig()
	asJSON := false

	i := 0
	for i < len(args) {
		switch args[i] {
		case "-h", "--help", "help":
			printRootHelp()
			return nil
		case "--url":
			if i+1 >= len(args) {
				return errors.New("--url requires a value")
			}
			cfg.URL = strings.TrimRight(args[i+1], "/")
			i += 2
		case "--ca-cert":
			if i+1 >= len(args) {
				return errors.New("--ca-cert requires a value")
			}
			cfg.CACertPath = args[i+1]
			i += 2
		case "--insecure":
			cfg.InsecureTLS = true
			i++
		case "--json":
			asJSON = true
			i++
		default:
			goto dispatch
		}
	}

dispatch:
	if i >= len(args) {
		printRootHelp()
		return nil
	}
	cmd := args[i]
	rest := args[i+1:]

	switch cmd {
	case "version", "-v", "--version":
		fmt.Printf("lockbox %s\n", api.Version)
		return nil
	case "config":
		return cmdConfig(cfg, rest)
	case "status":
		return cmdStatus(cfg, asJSON)
	case "init":
		return cmdInit(cfg, rest)
	case "unlock":
		return cmdUnlock(cfg, rest)
	case "lock":
		return cmdLock(cfg)
	case "logout":
		return cmdLogout(cfg)
	case "secrets":
		return cmdSecrets(cfg, asJSON, rest)
	case "agents":
		return cmdAgents(cfg, asJSON, rest)
	case "grants":
		return cmdGrants(cfg, asJSON, rest)
	case "audit":
		return cmdAudit(cfg, asJSON, rest)
	case "ca":
		return cmdCA(cfg, asJSON, rest)
	case "cap", "capabilities":
		return cmdCapabilities(cfg, asJSON, rest)
	case "http":
		return cmdHTTP(cfg, rest)
	case "mcp-stdio":
		fs := flag.NewFlagSet("mcp-stdio", flag.ContinueOnError)
		tok := fs.String("token", "", "Agent Bearer token (defaults to LOCKBOX_TOKEN)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return RunMCPStdio(cfg, *tok)
	case "proxy-env":
		return cmdProxyEnv(cfg, rest)
	default:
		return fmt.Errorf("unknown command %q (run `lockbox --help`)", cmd)
	}
}

func printRootHelp() {
	fmt.Print(`Lockbox CLI — Model-Blind Secret Manager for AI Agents

Usage:
  lockbox [--url URL] [--ca-cert PATH] [--insecure] [--json] <command> [args]

Admin Commands:
  config set|show           Configure backend URL and CA trust (~/.config/lockbox/config.json)
  status                    Show vault initialization, unlock, and session status
  init                      Initialize a new encrypted vault with a master passphrase
  unlock                    Unlock vault and save an admin session token
  lock                      Lock vault in RAM and revoke all admin sessions
  logout                    Revoke current CLI admin session
  secrets <subcommand>      list | get | create | update | delete | totp
  agents <subcommand>       list | create | rotate | revoke | restore | permissions | delete
  grants <subcommand>       list | grant | revoke
  audit [--limit N]         View audit log
  ca info|download          Inspect or download Lockbox's Local Root CA certificate

Agent / Runtime Commands (uses LOCKBOX_TOKEN or --token):
  cap                       List granted capabilities (model-blind metadata only)
  http                      Execute an authenticated HTTP request via /mcp
  mcp-stdio                 Stdio-to-HTTP MCP bridge for Claude Code / Cursor
  proxy-env                 Print HTTP_PROXY / HTTPS_PROXY / CA env exports

  version                   Print CLI version
`)
}

// ---- config ----

func cmdConfig(cfg Config, args []string) error {
	if len(args) == 0 || args[0] == "show" {
		masked := cfg
		if masked.AdminToken != "" {
			masked.AdminToken = masked.AdminToken[:min(12, len(masked.AdminToken))] + "..."
		}
		printJSON(masked)
		return nil
	}
	if args[0] == "set" {
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		u := fs.String("url", "", "Lockbox backend URL")
		ca := fs.String("ca-cert", "", "Path to Lockbox Root CA PEM file")
		insecure := fs.Bool("insecure", false, "Skip TLS verification (dev only)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *u != "" {
			cfg.URL = strings.TrimRight(*u, "/")
		}
		if *ca != "" {
			cfg.CACertPath = *ca
		}
		cfg.InsecureTLS = *insecure
		if err := SaveConfig(cfg); err != nil {
			return err
		}
		fmt.Printf("Saved config to %s (url=%s)\n", ConfigPath(), cfg.URL)
		return nil
	}
	return fmt.Errorf("unknown config subcommand %q (use show or set)", args[0])
}

// ---- status / init / unlock / lock / logout ----

func cmdStatus(cfg Config, asJSON bool) error {
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	var st map[string]any
	if err := client.DoAdminJSON("GET", "/api/vault/status", nil, &st); err != nil {
		return err
	}
	if asJSON {
		printJSON(st)
		return nil
	}
	fmt.Printf("URL:                 %s\n", cfg.URL)
	fmt.Printf("Version:             %v\n", st["version"])
	fmt.Printf("Initialized:         %v\n", st["initialized"])
	fmt.Printf("Unlocked:            %v\n", st["unlocked"])
	fmt.Printf("Admin Authenticated: %v\n", st["adminAuthenticated"])
	fmt.Printf("Browser CDP Enabled: %v\n", st["browserEnabled"])
	return nil
}

func cmdInit(cfg Config, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	pass := fs.String("passphrase", "", "Master passphrase (if omitted, prompts securely)")
	initTok := fs.String("init-token", os.Getenv("LOCKBOX_INIT_TOKEN"), "Optional init token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := *pass
	if p == "" {
		var err error
		p, err = promptSecret("Master passphrase (min 8 chars): ")
		if err != nil {
			return err
		}
		confirm, err := promptSecret("Confirm master passphrase: ")
		if err != nil {
			return err
		}
		if p != confirm {
			return errors.New("passphrases do not match")
		}
	}

	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	var res struct {
		AdminToken string `json:"adminToken"`
	}
	if err := client.DoAdminJSON("POST", "/api/vault/init", map[string]string{
		"passphrase": p,
		"initToken":  *initTok,
	}, &res); err != nil {
		return err
	}
	cfg.AdminToken = res.AdminToken
	if err := SaveConfig(cfg); err != nil {
		return err
	}
	fmt.Println("Vault initialized and unlocked. Admin session saved.")
	return nil
}

func cmdUnlock(cfg Config, args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	pass := fs.String("passphrase", "", "Master passphrase (if omitted, prompts securely)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := *pass
	if p == "" {
		var err error
		p, err = promptSecret("Master passphrase: ")
		if err != nil {
			return err
		}
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	var res struct {
		AdminToken string `json:"adminToken"`
	}
	if err := client.DoAdminJSON("POST", "/api/vault/unlock", map[string]string{
		"passphrase": p,
	}, &res); err != nil {
		return err
	}
	cfg.AdminToken = res.AdminToken
	if err := SaveConfig(cfg); err != nil {
		return err
	}
	fmt.Println("Vault unlocked. Admin session saved.")
	return nil
}

func cmdLock(cfg Config) error {
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	if err := client.DoAdminJSON("POST", "/api/vault/lock", map[string]any{}, nil); err != nil {
		return err
	}
	cfg.AdminToken = ""
	_ = SaveConfig(cfg)
	fmt.Println("Vault locked and all admin sessions revoked.")
	return nil
}

func cmdLogout(cfg Config) error {
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	_ = client.DoAdminJSON("POST", "/api/vault/logout", map[string]any{}, nil)
	cfg.AdminToken = ""
	_ = SaveConfig(cfg)
	fmt.Println("Logged out.")
	return nil
}

// ---- secrets ----

func cmdSecrets(cfg Config, asJSON bool, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockbox secrets <list|get|create|update|delete|totp>")
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}

	switch args[0] {
	case "list", "ls":
		var res struct {
			Secrets []store.SecretMetadata `json:"secrets"`
		}
		if err := client.DoAdminJSON("GET", "/api/secrets", nil, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res.Secrets)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSLUG\tTYPE\tTARGETS\tSHARED\tTLS\tNAME")
		for _, s := range res.Secrets {
			tlsMode := "strict"
			if s.AllowInsecureTLS {
				tlsMode = "insecure"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%s\t%s\n",
				s.ID, s.Slug, s.Type, strings.Join(s.AllowedOrigins, ","), s.SharedWithAll, tlsMode, s.Name)
		}
		return tw.Flush()

	case "get":
		if len(args) < 2 {
			return errors.New("usage: lockbox secrets get <id>")
		}
		var res map[string]any
		if err := client.DoAdminJSON("GET", "/api/secrets/"+url.PathEscape(args[1]), nil, &res); err != nil {
			return err
		}
		printJSON(res)
		return nil

	case "totp":
		if len(args) < 2 {
			return errors.New("usage: lockbox secrets totp <id>")
		}
		var res struct {
			Code             string `json:"code"`
			RemainingSeconds int    `json:"remainingSeconds"`
		}
		if err := client.DoAdminJSON("GET", "/api/secrets/"+url.PathEscape(args[1])+"/totp", nil, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res)
			return nil
		}
		fmt.Printf("%s (%ds remaining)\n", res.Code, res.RemainingSeconds)
		return nil

	case "create":
		fs := flag.NewFlagSet("secrets create", flag.ContinueOnError)
		typ := fs.String("type", "api_key", "Secret type: api_key or web_login")
		name := fs.String("name", "", "Human-readable secret name")
		slug := fs.String("slug", "", "Optional slug")
		desc := fs.String("desc", "", "Description")
		origins := fs.String("origins", "", "Comma-separated allowed target base URLs (required)")
		paths := fs.String("paths", "*", "Comma-separated allowed URL path globs")
		methods := fs.String("methods", "GET,POST,PUT,PATCH,DELETE", "Comma-separated allowed HTTP methods")
		shared := fs.Bool("shared", false, "Share with all active agents")
		insecureTLS := fs.Bool("insecure-tls", false, "Allow self-signed TLS certs on target LAN origin")
		allowHTTPPlaceholder := fs.Bool("allow-http-placeholder", false, "Allow web_login password placeholder in HTTP/proxy")
		mode := fs.String("mode", "bearer", "API injection mode (bearer|basic|header|query|json_body|placeholder)")
		headerName := fs.String("header", "", "Custom header name (mode=header)")
		queryParam := fs.String("query-param", "", "Query param name (mode=query)")
		jsonField := fs.String("json-field", "", "JSON dot-path field (mode=json_body)")
		value := fs.String("value", "", "API key value (prompts if omitted for api_key)")
		user := fs.String("username", "", "Username (for web_login or basic auth)")
		pass := fs.String("password", "", "Password (prompts if omitted for web_login)")
		totp := fs.String("totp", "", "Optional TOTP Base32 seed or otpauth:// URI")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *name == "" || *origins == "" {
			return errors.New("--name and --origins are required")
		}
		var payload any
		if *typ == "api_key" {
			v := *value
			if v == "" {
				var err error
				v, err = promptSecret("API key / secret value: ")
				if err != nil {
					return err
				}
			}
			payload = map[string]any{
				"value":         v,
				"username":      *user,
				"injectionMode": *mode,
				"headerName":    *headerName,
				"queryParam":    *queryParam,
				"jsonField":     *jsonField,
			}
		} else {
			pw := *pass
			if pw == "" {
				var err error
				pw, err = promptSecret("Login password: ")
				if err != nil {
					return err
				}
			}
			payload = map[string]any{
				"username":   *user,
				"password":   pw,
				"totpSecret": *totp,
			}
		}
		body := map[string]any{
			"type":                 *typ,
			"name":                 *name,
			"slug":                 *slug,
			"description":          *desc,
			"allowedOrigins":       splitCSV(*origins),
			"allowedPaths":         splitCSV(*paths),
			"allowedMethods":       splitCSV(*methods),
			"sharedWithAll":        *shared,
			"allowInsecureTls":     *insecureTLS,
			"allowHttpPlaceholder": *allowHTTPPlaceholder,
			"payload":              payload,
		}
		var res struct {
			Secret store.SecretMetadata `json:"secret"`
		}
		if err := client.DoAdminJSON("POST", "/api/secrets", body, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res.Secret)
			return nil
		}
		fmt.Printf("Created secret %q (id=%s, placeholder=%s)\n", res.Secret.Name, res.Secret.ID, res.Secret.Placeholder)
		return nil

	case "delete", "rm":
		if len(args) < 2 {
			return errors.New("usage: lockbox secrets delete <id>")
		}
		if err := client.DoAdminJSON("DELETE", "/api/secrets/"+url.PathEscape(args[1]), nil, nil); err != nil {
			return err
		}
		fmt.Printf("Deleted secret %s\n", args[1])
		return nil

	default:
		return fmt.Errorf("unknown secrets subcommand %q", args[0])
	}
}

// ---- agents ----

func cmdAgents(cfg Config, asJSON bool, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockbox agents <list|create|rotate|revoke|restore|permissions|delete>")
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list", "ls":
		var res struct {
			Agents []store.AgentRecord `json:"agents"`
		}
		if err := client.DoAdminJSON("GET", "/api/agents", nil, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res.Agents)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tSTATUS\tCAN_ADD\tLAST_USED")
		for _, a := range res.Agents {
			st := "active"
			if a.Revoked {
				st = "revoked"
			}
			lu := "never"
			if a.LastUsedAt != nil {
				lu = *a.LastUsedAt
			}
			fmt.Fprintf(tw, "%s\t%s\t%s...\t%s\t%t\t%s\n", a.ID, a.Name, a.TokenPrefix, st, a.CanCreateSecrets, lu)
		}
		return tw.Flush()

	case "create":
		fs := flag.NewFlagSet("agents create", flag.ContinueOnError)
		name := fs.String("name", "", "Unique agent name")
		desc := fs.String("desc", "", "Description")
		canAdd := fs.Bool("can-create-secrets", false, "Allow agent to add new secrets via vault_create_secret")
		expires := fs.String("expires-at", "", "Optional RFC3339 expiration timestamp")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("--name is required")
		}
		body := map[string]any{
			"name":             *name,
			"description":      *desc,
			"canCreateSecrets": *canAdd,
		}
		if *expires != "" {
			body["expiresAt"] = *expires
		}
		var res struct {
			Agent store.AgentRecord `json:"agent"`
			Token string            `json:"token"`
		}
		if err := client.DoAdminJSON("POST", "/api/agents", body, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res)
			return nil
		}
		fmt.Printf("Created agent %q (id=%s)\n", res.Agent.Name, res.Agent.ID)
		fmt.Printf("Token (shown once): %s\n", res.Token)
		return nil

	case "rotate":
		if len(args) < 2 {
			return errors.New("usage: lockbox agents rotate <id>")
		}
		var res struct {
			Agent store.AgentRecord `json:"agent"`
			Token string            `json:"token"`
		}
		if err := client.DoAdminJSON("POST", "/api/agents/"+url.PathEscape(args[1])+"/rotate", map[string]any{}, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res)
			return nil
		}
		fmt.Printf("Rotated token for %q (shown once): %s\n", res.Agent.Name, res.Token)
		return nil

	case "revoke", "restore":
		if len(args) < 2 {
			return fmt.Errorf("usage: lockbox agents %s <id>", args[0])
		}
		revoked := args[0] == "revoke"
		if err := client.DoAdminJSON("POST", "/api/agents/"+url.PathEscape(args[1])+"/revoke", map[string]bool{"revoked": revoked}, nil); err != nil {
			return err
		}
		fmt.Printf("Updated agent %s (revoked=%t)\n", args[1], revoked)
		return nil

	case "permissions":
		fs := flag.NewFlagSet("agents permissions", flag.ContinueOnError)
		canAdd := fs.Bool("can-create-secrets", false, "Allow agent to create secrets")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockbox agents permissions [--can-create-secrets=true|false] <id>")
		}
		id := fs.Arg(0)
		if err := client.DoAdminJSON("POST", "/api/agents/"+url.PathEscape(id)+"/permissions", map[string]bool{"canCreateSecrets": *canAdd}, nil); err != nil {
			return err
		}
		fmt.Printf("Updated agent %s (canCreateSecrets=%t)\n", id, *canAdd)
		return nil

	case "delete", "rm":
		if len(args) < 2 {
			return errors.New("usage: lockbox agents delete <id>")
		}
		if err := client.DoAdminJSON("DELETE", "/api/agents/"+url.PathEscape(args[1]), nil, nil); err != nil {
			return err
		}
		fmt.Printf("Deleted agent %s\n", args[1])
		return nil

	default:
		return fmt.Errorf("unknown agents subcommand %q", args[0])
	}
}

// ---- grants ----

func cmdGrants(cfg Config, asJSON bool, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockbox grants <list|grant|revoke>")
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list", "ls":
		var res struct {
			Grants []store.GrantRecord `json:"grants"`
		}
		if err := client.DoAdminJSON("GET", "/api/grants", nil, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res.Grants)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "GRANT_ID\tAGENT_ID\tSECRET_SLUG\tSECRET_ID")
		for _, g := range res.Grants {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", g.ID, g.AgentID, g.SecretSlug, g.SecretID)
		}
		return tw.Flush()

	case "grant", "add":
		fs := flag.NewFlagSet("grants grant", flag.ContinueOnError)
		agentID := fs.String("agent", "", "Agent ID")
		secretID := fs.String("secret", "", "Secret ID")
		methods := fs.String("methods", "", "Optional narrowed HTTP methods (CSV)")
		paths := fs.String("paths", "", "Optional narrowed URL path globs (CSV)")
		expires := fs.String("expires-at", "", "Optional RFC3339 expiration")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *agentID == "" || *secretID == "" {
			return errors.New("--agent and --secret are required")
		}
		body := map[string]any{
			"agentId":        *agentID,
			"secretId":       *secretID,
			"allowedMethods": splitCSV(*methods),
			"allowedPaths":   splitCSV(*paths),
		}
		if *expires != "" {
			body["expiresAt"] = *expires
		}
		var res struct {
			Grant store.GrantRecord `json:"grant"`
		}
		if err := client.DoAdminJSON("POST", "/api/grants", body, &res); err != nil {
			return err
		}
		if asJSON {
			printJSON(res.Grant)
			return nil
		}
		fmt.Printf("Granted access (grantId=%s)\n", res.Grant.ID)
		return nil

	case "revoke", "rm", "delete":
		if len(args) < 2 {
			return errors.New("usage: lockbox grants revoke <grant-id>")
		}
		if err := client.DoAdminJSON("DELETE", "/api/grants/"+url.PathEscape(args[1]), nil, nil); err != nil {
			return err
		}
		fmt.Printf("Revoked grant %s\n", args[1])
		return nil

	default:
		return fmt.Errorf("unknown grants subcommand %q", args[0])
	}
}

// ---- audit & ca ----

func cmdAudit(cfg Config, asJSON bool, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	limit := fs.Int("limit", 50, "Number of entries")
	agentID := fs.String("agent", "", "Filter by agent ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	q := fmt.Sprintf("/api/audit?limit=%d", *limit)
	if *agentID != "" {
		q += "&agentId=" + url.QueryEscape(*agentID)
	}
	var res struct {
		Entries []store.AuditRecord `json:"entries"`
	}
	if err := client.DoAdminJSON("GET", q, nil, &res); err != nil {
		return err
	}
	if asJSON {
		printJSON(res.Entries)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tAGENT\tACTION\tSECRET\tDECISION\tTARGET")
	for _, e := range res.Entries {
		ag := "-"
		if e.AgentName != nil {
			ag = *e.AgentName
		}
		sec := "-"
		if e.SecretSlug != nil {
			sec = *e.SecretSlug
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Timestamp, ag, e.Action, sec, e.Decision, e.Target)
	}
	return tw.Flush()
}

func cmdCA(cfg Config, asJSON bool, args []string) error {
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	if len(args) == 0 || args[0] == "info" {
		var info map[string]any
		if err := client.DoAdminJSON("GET", "/api/ca/info", nil, &info); err != nil {
			return err
		}
		printJSON(info)
		return nil
	}
	if args[0] == "download" {
		fs := flag.NewFlagSet("ca download", flag.ContinueOnError)
		out := fs.String("out", "", "Output file path (defaults to stdout)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		pemBytes, err := client.DownloadRaw("/api/ca.pem")
		if err != nil {
			return err
		}
		if *out == "" {
			_, err = os.Stdout.Write(pemBytes)
			return err
		}
		if err := os.WriteFile(*out, pemBytes, 0o644); err != nil {
			return err
		}
		fmt.Printf("Saved Lockbox Local Root CA to %s\n", *out)
		return nil
	}
	return fmt.Errorf("unknown ca subcommand %q (use info or download)", args[0])
}

// ---- Agent / Runtime commands ----

func cmdCapabilities(cfg Config, asJSON bool, args []string) error {
	fs := flag.NewFlagSet("cap", flag.ContinueOnError)
	tok := fs.String("token", os.Getenv("LOCKBOX_TOKEN"), "Agent Bearer token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	raw, err := client.CallMCP(*tok, "tools/call", map[string]any{
		"name":      "vault_list_capabilities",
		"arguments": map[string]any{},
	})
	if err != nil {
		return err
	}
	var out struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	_ = json.Unmarshal(raw, &out)
	if len(out.Content) > 0 {
		fmt.Println(out.Content[0].Text)
		return nil
	}
	fmt.Println(string(raw))
	return nil
}

func cmdHTTP(cfg Config, args []string) error {
	fs := flag.NewFlagSet("http", flag.ContinueOnError)
	tok := fs.String("token", os.Getenv("LOCKBOX_TOKEN"), "Agent Bearer token")
	secretRef := fs.String("secret", "", "Secret slug or vault://<slug>")
	method := fs.String("method", "GET", "HTTP method")
	body := fs.String("body", "", "Request body")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *secretRef == "" || fs.NArg() < 1 {
		return errors.New("usage: lockbox http --secret <slug> [--method GET] [--body '...'] <url>")
	}
	targetURL := fs.Arg(0)

	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	raw, err := client.CallMCP(*tok, "tools/call", map[string]any{
		"name": "vault_http_request",
		"arguments": map[string]any{
			"secret_ref": *secretRef,
			"method":     strings.ToUpper(*method),
			"url":        targetURL,
			"body":       *body,
		},
	})
	if err != nil {
		return err
	}
	var out struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	_ = json.Unmarshal(raw, &out)
	if len(out.Content) > 0 {
		if out.IsError {
			return errors.New(out.Content[0].Text)
		}
		fmt.Println(out.Content[0].Text)
		return nil
	}
	fmt.Println(string(raw))
	return nil
}

func cmdProxyEnv(cfg Config, args []string) error {
	fs := flag.NewFlagSet("proxy-env", flag.ContinueOnError)
	tok := fs.String("token", os.Getenv("LOCKBOX_TOKEN"), "Agent Bearer token")
	caPath := fs.String("ca-cert", "$HOME/.lockbox-ca.pem", "Path to downloaded Lockbox CA PEM")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	var info struct {
		ProxyPublicURL string `json:"proxyPublicUrl"`
	}
	_ = client.DoAdminJSON("GET", "/api/ca/info", nil, &info)
	proxyURL := info.ProxyPublicURL
	if proxyURL == "" {
		proxyURL = "http://localhost:8443"
	}
	hostPort := strings.TrimPrefix(strings.TrimPrefix(proxyURL, "https://"), "http://")
	tokenVal := *tok
	if tokenVal == "" {
		tokenVal = "lbx_YOUR_AGENT_TOKEN"
	}
	fmt.Printf("export HTTP_PROXY=\"http://lockbox:%s@%s\"\n", tokenVal, hostPort)
	fmt.Printf("export HTTPS_PROXY=\"$HTTP_PROXY\"\n")
	fmt.Printf("export NODE_EXTRA_CA_CERTS=\"%s\"\n", *caPath)
	fmt.Printf("export SSL_CERT_FILE=\"%s\"\n", *caPath)
	fmt.Printf("export CURL_CA_BUNDLE=\"%s\"\n", *caPath)
	return nil
}

// ---- Helpers ----

func promptSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}
