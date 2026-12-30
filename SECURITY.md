# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `2.x` (Go) | Yes |
| `< 2.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability` on this repository).

Please include:
- A clear description of the vulnerability and affected component (`lockboxd`, `lockbox` CLI, proxy, MCP server, browser broker, or optional Web UI).
- Steps to reproduce or a minimal proof of concept.
- Your assessment of potential impact.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Model & Boundaries

Lockbox is designed to be **model-blind**: AI agents holding `lbx_*` tokens can invoke granted API endpoints or log into granted web UIs without ever receiving raw API keys, passwords, or TOTP seeds.

### Guarantees
- **At-rest encryption:** Per-secret random 256-bit DEKs wrapped by an Argon2id (`64 MiB`, 3 passes) master KEK using AES-256-GCM. The Local Root CA private key is sealed inside SQLite and decrypted into RAM only while unlocked.
- **Transport encryption:** HTTPS (`LOCKBOX_TLS_MODE=auto`) is enabled by default with automatic `308` HTTP→HTTPS redirection on both backend and optional Web UI ports.
- **Strict plane separation:** Admin routes reject `lbx_*` agent tokens (`403`) and enforce `X-Lockbox-CSRF: 1` + `Origin` checks on cookie-authenticated mutations.
- **Fail-closed injection & SSRF defense:** Origin/method/path matching rejects encoded path traversal (`%2e`, `%2f`, `%5c`) and uses linear-time glob matching; outbound requests use DNS-rebinding-safe IP validation and strict TLS verification unless opted in per secret (`allowInsecureTls`).
- **Compression-safe scrubbing:** Brokered HTTP responses force `Accept-Encoding: identity` (with fallback decompression) and scrub multiple encoded variants at the byte level.
- **Browser isolation:** Optional Chromium runs in a separate unprivileged CDP sidecar container with zero access to `lockboxd` memory, SQLite, or CA keys.

### Out-of-Scope / Deployment Assumptions
- **Host / Docker root compromise:** An attacker with root access on the host running `lockboxd` can inspect process memory while the vault is unlocked.
- **Visual exfiltration via screenshots:** If `LOCKBOX_BROWSER_ALLOW_SCREENSHOTS=true` (default), a multimodal agent could visually read secrets displayed on an authenticated web page or after toggling a site's "Show password" button. Set `LOCKBOX_BROWSER_ALLOW_SCREENSHOTS=false` if you want to disable screenshots completely.
- **First-run initialization on untrusted networks:** Set `LOCKBOX_INIT_TOKEN` before exposing an uninitialized container on a shared network.
