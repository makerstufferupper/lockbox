# Contributing to Lockbox

Contributions, bug reports, and security hardening PRs are welcome.

## Development Setup

### Prerequisites
- Go `1.27+` (for `lockboxd` backend and `lockbox` CLI)
- Node.js `22+` (only if modifying the optional standalone `web/` UI)
- Docker + Docker Compose (optional, for container builds and Chromium CDP sidecar)

### Running Checks Locally

```bash
# Vet, race-test, and check Go coverage
go vet ./...
go test -race -coverpkg=./internal/... -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | tail -n 10

# Build local backend + CLI binaries
make build

# Optional Web UI checks
npm --prefix web run typecheck
npm --prefix web run build
npm --prefix web test
```

## Security Invariants (Required for All PRs)

Please read [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md) before modifying core vault, proxy, MCP, or browser code:
1. Never expose raw secrets, passwords, or TOTP seeds in MCP tool outputs, proxy responses, error messages, or logs.
2. Keep `CGO_ENABLED=0` static compilation working for `lockboxd` and all 4 CLI targets (`make build-cli`).
3. Keep `web/` fully optional and decoupled from `lockboxd`.
4. Add unit/regression tests for any security, policy, or API change.
