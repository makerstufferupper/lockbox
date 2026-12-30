# Lockbox

**Self-hosted, model-blind unified secret manager for AI agents — written in Go.**

Lockbox keeps API keys, passwords, and TOTP 2FA seeds completely out of LLM prompts, tool outputs, and agent configs. Credentials are encrypted at rest with **Argon2id + AES-256-GCM** envelope encryption and injected only at the network or browser boundary after strict origin/method/path verification.

---

## Architecture

Lockbox v2 is split into four clean, decoupled components:

1. **`lockboxd` (Single Static Go Backend Binary + ~30 MB Non-Root Docker Image):**
   - Admin REST API (`/api/*`)
   - Model-blind Streamable HTTP MCP server (`/mcp`)
   - Credential-injecting HTTP & TLS MITM Proxy (`18473` → `8443`)
   - Built-in CLI binary download server (`/downloads/`, `/downloads/install.sh`, `/downloads/install.ps1`, `/downloads/SHA256SUMS`)
   - Pure-Go SQLite (`CGO_ENABLED=0`), native ECDSA P-256 Root CA (sealed inside the vault!), **HTTPS enabled by default** (`LOCKBOX_TLS_MODE=auto`)
2. **`lockbox` (Single Static Go CLI Binary):**
   - Available via Homebrew, Scoop, WinGet, `.deb`/`.rpm`, GitHub Releases, or served directly from your running `lockboxd` backend for Linux, macOS, and Windows (`amd64`/`arm64`)
   - Full admin management (`init`, `unlock`, `lock`, `secrets`, `agents`, `grants`, `audit`, `ca`)
   - Agent runtime & native stdio MCP bridge (`cap`, `http`, `mcp-stdio`, `proxy-env`)
3. **Optional Isolated Chromium CDP Sidecar (`--profile browser`):**
   - Separate unprivileged `chromedp/headless-shell` container on an internal Docker network for `vault_browser_*` logins — keeps the core backend image tiny and isolates browser memory from vault keys and SQLite.
4. **Optional Lightweight Standalone Web UI (`--profile webui`):**
   - Separate `nginx-unprivileged` SPA container (`web/Dockerfile`) with strict CSP headers, Light/Dark/System themes, high-density Secrets & Agents tables, and scalable bulk Grant Manager.

---

## Security Highlights

- **Envelope Encryption + Sealed Root CA:** Per-secret random 256-bit DEKs wrapped by Argon2id (`64 MiB`, 3 passes) + AES-256-GCM. The Local Root CA private key is encrypted inside SQLite and decrypted into RAM only while the vault is unlocked.
- **Compression-Safe Byte-Level Scrubber:** Brokered requests force `Accept-Encoding: identity` (with transparent gzip/deflate fallback decompression) and scrub raw, URL-encoded, Base64, Basic-auth, JSON-escaped, and HTML-entity variants across all response bytes regardless of `Content-Type`.
- **Per-Secret TLS Verification:** Strict TLS certificate verification is enforced by default on all outbound requests; self-signed LAN services (e.g., pfSense, Homebridge) opt in per secret via `allowInsecureTls`.
- **Strict `web_login` Isolation:** `web_login` secrets are restricted to live-origin-verified browser form-fill (`vault_browser_fill_login`) and blocked from HTTP/proxy substitution unless explicitly opted in (`allowHttpPlaceholder`).
- **SSRF & DNS Rebinding Protection:** Custom `DialContext` validates resolved IPs before dialing, blocking loopback (`127.0.0.0/8`, `::1`) and link-local/metadata (`169.254.0.0/16`) unless explicitly granted. Browser navigation is restricted to granted secret origins by default.
- **Brute-Force, CSRF & Least-Privilege Defaults:** Rate-limited concurrent-bounded unlock with audit logging, `X-Lockbox-CSRF: 1` + `Origin` checks on cookie-authenticated admin writes, `canCreateSecrets: false` default for new agents, `0600` DB/config permissions, and `distroless:nonroot` (`read_only: true`, `cap_drop: [ALL]`).

---

## Quick Start

### 1. Run the Go-Only Backend (Docker Compose)

```bash
cp .env.example .env
# Edit LOCKBOX_PUBLIC_URL and LOCKBOX_PROXY_PUBLIC_URL in .env

# Core Go backend only (~30 MB non-root image)
docker compose up -d --build
```

Enable optional components anytime with Compose profiles:

```bash
# With optional standalone Web UI (https://<host>:18480)
docker compose --profile webui up -d --build

# With optional isolated Chromium CDP sidecar for vault_browser_* logins
LOCKBOX_CDP_URL=http://browser:9222 docker compose --profile browser up -d --build

# Everything together (backend + isolated browser + optional Web UI)
LOCKBOX_CDP_URL=http://browser:9222 docker compose --profile browser --profile webui up -d --build
```

### 2. Install the CLI (`lockbox`) & Optional Bare-Metal Server (`lockboxd`)

**macOS & Linux (Homebrew):**
```bash
brew install makerstufferupper/tap/lockbox
```

**Windows (Scoop, WinGet, or PowerShell):**
```powershell
# Scoop
scoop bucket add makerstufferupper https://github.com/makerstufferupper/scoop-bucket
scoop install lockbox

# WinGet
winget install makerstufferupper.Lockbox

# PowerShell one-liner (verifies SHA256SUMS and updates User PATH)
irm https://raw.githubusercontent.com/makerstufferupper/lockbox/main/scripts/install.ps1 | iex
```

**Linux (`.deb` / `.rpm`):**
Download the `.deb` or `.rpm` package for `amd64` or `arm64` from [GitHub Releases](https://github.com/makerstufferupper/lockbox/releases/latest) and install with `sudo apt install ./lockbox_*.deb` or `sudo rpm -i lockbox_*.rpm`.

**Directly from your running Lockbox server:**
```bash
# macOS / Linux
curl -fsSL https://<lockbox-host>:18470/downloads/install.sh | sh

# Windows (PowerShell)
irm https://<lockbox-host>:18470/downloads/install.ps1 | iex
```

Both scripts auto-detect OS/architecture, verify `SHA256SUMS`, and install `lockbox`.

### 3. Initialize, Create a Secret, and Mint an Agent Token

```bash
lockbox config set --url https://<lockbox-host>:18470 --ca-cert ~/.config/lockbox/ca.pem
lockbox init

# Add an API key (strict TLS by default)
lockbox secrets create --type api_key --name "GitHub PAT" \
  --origins "https://api.github.com" --mode bearer

# Add a LAN Web UI login with self-signed TLS + 2FA
lockbox secrets create --type web_login --name "pfSense" \
  --origins "https://192.168.1.1:8080" --username admin --insecure-tls

# Create an agent (can_create_secrets defaults to false)
lockbox agents create --name antigravity
lockbox grants grant --agent <agent-id> --secret <secret-id>
```

### 4. Connect AI Agents

- **Streamable HTTP MCP (Antigravity / Pi / Hermes):**
  - Endpoint: `https://<lockbox-host>:18470/mcp`
  - Header: `Authorization: Bearer lbx_<agent-token>`
- **Stdio MCP Bridge (Claude Code / Cursor):**
  - Command: `lockbox mcp-stdio` with env `LOCKBOX_URL` and `LOCKBOX_TOKEN`
- **HTTP/HTTPS Proxy (CLIs & Scripts):**
  ```bash
  lockbox ca download --out ~/.lockbox-ca.pem
  eval "$(LOCKBOX_TOKEN=lbx_... lockbox proxy-env)"
  ```

See [AGENTS.md](AGENTS.md) and [docs/agent-setup.md](docs/agent-setup.md) for agent-specific setup recipes.

---

## Development & Testing

```bash
# Vet, race-test, and measure Go coverage
make test-cover

# Build local lockboxd + lockbox binaries
make build

# Cross-compile all 4 CLI targets into dist/cli/
make build-cli
```
