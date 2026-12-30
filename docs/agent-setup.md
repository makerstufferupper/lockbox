# Lockbox v2 Agent Setup Guide

## 1. Download & Install the Lockbox CLI

Every running `lockboxd` backend serves signed/checksummed `lockbox` CLI binaries for Linux and macOS (`amd64` & `arm64`):

```bash
curl -fsSL https://<LOCKBOX_HOST>:18470/downloads/install.sh | sh
```

Or inspect available artifacts directly:
- Manifest: `GET https://<LOCKBOX_HOST>:18470/downloads/`
- Checksums: `GET https://<LOCKBOX_HOST>:18470/downloads/SHA256SUMS`
- Direct binaries: `/downloads/lockbox-{linux,darwin}-{amd64,arm64}`

## 2. Configure & Unlock via CLI

```bash
lockbox config set --url https://<LOCKBOX_HOST>:18470
lockbox init     # First run only
lockbox unlock   # Subsequent runs
```

If using native HTTPS (`LOCKBOX_TLS_MODE=auto`), download and trust the Lockbox Root CA first:

```bash
curl -fsSk https://<LOCKBOX_HOST>:18470/api/ca.pem -o ~/.config/lockbox/ca.pem
lockbox config set --url https://<LOCKBOX_HOST>:18470 --ca-cert ~/.config/lockbox/ca.pem
```

## 3. Mint Per-Agent Tokens & Grant Secrets

```bash
lockbox agents create --name my-agent
# Copy the one-time lbx_... token

lockbox secrets list
lockbox grants grant --agent <agent-id> --secret <secret-id>
```

To allow an agent to store new secrets via `vault_create_secret`:

```bash
lockbox agents permissions --can-create-secrets=true <agent-id>
```

## 4. Verify Model-Blind Access

```bash
export LOCKBOX_URL=https://<LOCKBOX_HOST>:18470
export LOCKBOX_TOKEN=lbx_<YOUR_AGENT_TOKEN>

lockbox cap
lockbox http --secret my-api-key https://api.example.com/v1/status
```
