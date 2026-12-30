# AGENTS.md — AI Agent Setup & Engineering Guide for Lockbox (v2 Go)

This file gives AI coding agents everything needed to build, test, deploy, or wire MCP clients into **Lockbox v2**.

## Architecture Quick Reference

| Component | Binary / Image | Port | Purpose |
|---|---|---|---|
| **Core Backend** | `lockboxd` (`Dockerfile` → `distroless:nonroot`) | `18470` → `8080` (API/MCP/CLI downloads), `18473` → `8443` (Proxy) | Vault encryption, Admin API, Streamable HTTP `/mcp`, HTTP/HTTPS MITM Proxy, `/downloads/*` CLI distribution |
| **CLI** | `lockbox` (`cmd/lockbox`) | — | Admin management, agent `cap`/`http`, native `mcp-stdio` bridge, `proxy-env` |
| **Optional Browser Sidecar** | `chromedp/headless-shell:stable` (`--profile browser`) | `9222` (internal only) | Isolated Chromium CDP runtime for `vault_browser_*` tools (`LOCKBOX_CDP_URL=http://browser:9222`) |
| **Optional Web UI** | `web/Dockerfile` (`--profile webui`) | `18480` → `8080` | Decoupled lightweight React/Tailwind Admin SPA served by `nginx-unprivileged` |

## Wiring AI Clients to Lockbox

### Antigravity (`~/.gemini/config/mcp_config.json`)
```json
{
  "mcpServers": {
    "lockbox": {
      "url": "https://<LOCKBOX_HOST>:18470/mcp",
      "headers": {
        "Authorization": "Bearer lbx_<AGENT_TOKEN>"
      }
    }
  }
}
```

### Pi Coding Agent
```bash
pi mcp add lockbox \
  --url https://<LOCKBOX_HOST>:18470/mcp \
  --header "Authorization=Bearer lbx_<AGENT_TOKEN>" \
  --exposure direct \
  --description "Model-blind secret manager for API calls and browser UI logins."
```

### Hermes Agent (`~/.hermes/config.yaml`)
```yaml
mcp_servers:
  lockbox:
    url: https://<LOCKBOX_HOST>:18470/mcp
    headers:
      Authorization: Bearer lbx_<AGENT_TOKEN>
```

### Stdio MCP Clients (Claude Code / Cursor)
Install the Go CLI from the backend first (`curl -fsSL https://<LOCKBOX_HOST>:18470/downloads/install.sh | sh`), then configure:
```json
{
  "mcpServers": {
    "lockbox": {
      "command": "lockbox",
      "args": ["mcp-stdio"],
      "env": {
        "LOCKBOX_URL": "https://<LOCKBOX_HOST>:18470",
        "LOCKBOX_TOKEN": "lbx_<AGENT_TOKEN>"
      }
    }
  }
}
```

## Public Repository Privacy & Hygiene Rules

This is a **public open-source repository**. Never include private, personal, or environment-specific details in code, tests, comments, docs, example configs, or git commits:

1. **No personal or local machine info:** Never commit real names, personal email addresses, local OS usernames, or local machine hostnames. Ensure `git config user.email` uses a GitHub noreply address before committing.
2. **No real LAN IPs or homelab hostnames:** Never commit real private LAN server IPs, internal hostnames, or personal service names. Use `localhost`, `127.0.0.1`, `example.com`, `lockbox.local`, or RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in examples, `.env.example`, and test fixtures.
3. **No secrets or runtime artifacts:** Never commit `.env`, `*.db`, `*.pem`, `*.key`, `lockbox-ca.*`, real `lbx_*`/`lba_*` tokens, or live deployment credentials.
4. **Pre-commit check:** Before pushing, inspect `git diff --cached` and `git log -1 --format='%an <%ae>'` to verify no private details or local metadata are included.

## Security Invariants (Never Violate)

1. **Model-blind guarantee:** No `/mcp` tool or proxy response may return raw API keys, passwords, or TOTP seeds. Always force `Accept-Encoding: identity` on brokered upstream requests and scrub response bytes (`security.ScrubBytes`).
2. **Strict plane separation:** Admin endpoints reject `Authorization: Bearer lbx_*` with `403`, require `lba_*` admin tokens or HttpOnly cookies + `X-Lockbox-CSRF: 1`, and emit `Cache-Control: no-store`.
3. **Fail-closed policy & SSRF:** Origin/method/path matching uses linear-time glob matching with encoded traversal rejection (`%2e`, `%2f`, `%5c`); outbound connections validate resolved IPs via `security.SafeDialContext`.
4. **Per-secret TLS:** Strict TLS verification (`InsecureSkipVerify: false`) is the default everywhere; self-signed LAN certs require explicit per-secret `allowInsecureTls: true`.
5. **Sealed Root CA:** Never write the Root CA private key unencrypted to disk; keep it sealed under the Argon2id master KEK inside SQLite `vault_meta`.
6. **Least privilege:** New agents default to `canCreateSecrets: false`; `web_login` secrets are blocked from HTTP/proxy placeholder injection unless `allowHttpPlaceholder: true`.

## Build & Verification Commands

```bash
go vet ./...
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
npm --prefix web run typecheck && npm --prefix web run build && npm --prefix web test
```
