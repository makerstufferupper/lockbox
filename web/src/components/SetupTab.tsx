import { useState } from "react";
import { Check, Copy, Download, Shield } from "lucide-react";
import type { AgentRecord, CaInfo, VaultStatus } from "../api";

interface SetupTabProps {
  caInfo: CaInfo | null;
  status: VaultStatus;
  agents: AgentRecord[];
}

export function SetupTab({ caInfo, status, agents }: SetupTabProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const baseUrl = (caInfo?.publicUrl || status.publicUrl || window.location.origin).replace(/\/+$/, "");
  const proxyUrl = (caInfo?.proxyPublicUrl || status.proxyPublicUrl || "http://localhost:18473").replace(/\/+$/, "");
  const proxyHostPort = proxyUrl.replace(/^https?:\/\//, "");
  const sampleAgent = agents[0]?.name || "my-agent";

  const copy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const mcpHttpSnippet = JSON.stringify(
    {
      mcpServers: {
        lockbox: {
          url: `${baseUrl}/mcp`,
          headers: {
            Authorization: "Bearer lbx_YOUR_AGENT_TOKEN",
          },
        },
      },
    },
    null,
    2,
  );

  const piSnippet = `pi mcp add lockbox \\
  --url ${baseUrl}/mcp \\
  --header "Authorization=Bearer lbx_YOUR_AGENT_TOKEN" \\
  --exposure direct \\
  --description "Model-blind secret manager for API calls and browser UI logins."`;

  const hermesSnippet = `mcp_servers:
  lockbox:
    url: ${baseUrl}/mcp
    headers:
      Authorization: Bearer lbx_YOUR_AGENT_TOKEN`;

  const cliInstallSnippet = `# Install the single-binary Lockbox CLI (auto-detects OS/arch + verifies SHA-256)
curl -fsSL ${baseUrl}/downloads/install.sh | sh

# Point CLI at this Lockbox server and unlock
lockbox config set --url ${baseUrl}
lockbox unlock
lockbox secrets list`;

  const mcpStdioSnippet = JSON.stringify(
    {
      mcpServers: {
        lockbox: {
          command: "lockbox",
          args: ["mcp-stdio"],
          env: {
            LOCKBOX_URL: baseUrl,
            LOCKBOX_TOKEN: "lbx_YOUR_AGENT_TOKEN",
          },
        },
      },
    },
    null,
    2,
  );

  const proxySnippet = `# 1. Download Lockbox Local Root CA (once per machine)
curl -fsS ${baseUrl}/api/ca.pem -o ~/.lockbox-ca.pem

# 2. Point any CLI, SDK, or agent through Lockbox Proxy (${sampleAgent})
export HTTP_PROXY="http://lockbox:lbx_YOUR_AGENT_TOKEN@${proxyHostPort}"
export HTTPS_PROXY="$HTTP_PROXY"
export NODE_EXTRA_CA_CERTS="$HOME/.lockbox-ca.pem"
export SSL_CERT_FILE="$HOME/.lockbox-ca.pem"
export CURL_CA_BUNDLE="$HOME/.lockbox-ca.pem"

# 3. Use placeholders or automatic host-matched injection
curl -H "Authorization: Bearer vault://my-api-key" https://api.example.com/v1/status`;

  const cards = [
    {
      key: "cli",
      title: "Lockbox CLI (Single Go Binary — Served by Backend)",
      desc: "Manage secrets, agents, grants, and run agent commands or stdio MCP directly from your terminal.",
      code: cliInstallSnippet,
    },
    {
      key: "mcp-http",
      title: "Antigravity / Streamable HTTP MCP (~/.gemini/config/mcp_config.json)",
      desc: "Grants any MCP-capable agent model-blind API calls, browser logins, and secret creation.",
      code: mcpHttpSnippet,
    },
    {
      key: "pi",
      title: "Pi Coding Agent (CLI)",
      desc: "Adds Lockbox directly into ~/.pi/agent/mcp.json with direct tool exposure.",
      code: piSnippet,
    },
    {
      key: "hermes",
      title: "Hermes Agent (~/.hermes/config.yaml)",
      desc: "Append to config.yaml (use http://127.0.0.1:8080/mcp if Hermes runs on the same host).",
      code: hermesSnippet,
    },
    {
      key: "mcp-stdio",
      title: "Stdio MCP Bridge (Claude Code / Cursor)",
      desc: "For MCP clients that connect via stdio instead of Streamable HTTP.",
      code: mcpStdioSnippet,
    },
    {
      key: "proxy",
      title: "HTTP/HTTPS Credential-Injecting Proxy (CLIs, Scripts, Containers)",
      desc: "Intercepts outbound requests, verifies destination host binding, injects real credentials on the wire, and scrubs responses.",
      code: proxySnippet,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-xs dark:shadow-none">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-blue-600 dark:text-blue-300" />
            <h3 className="font-semibold text-neutral-900 dark:text-neutral-100">Lockbox Local Root CA</h3>
          </div>
          <p className="text-xs text-neutral-500 dark:text-neutral-400">
            Trust once to use Lockbox HTTPS and the HTTPS MITM Proxy without certificate warnings.
          </p>
          {caInfo?.fingerprintSha256 && (
            <p className="text-[11px] font-mono text-neutral-500 dark:text-neutral-400 break-all">
              SHA-256: {caInfo.fingerprintSha256}
            </p>
          )}
        </div>
        <a
          href="/api/ca.pem"
          download="lockbox-ca.crt.pem"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-full bg-blue-50 hover:bg-blue-100 dark:bg-blue-300/15 dark:hover:bg-blue-300/25 border border-blue-200 dark:border-blue-300/30 text-xs font-medium text-blue-700 dark:text-blue-300 shrink-0"
        >
          <Download className="w-4 h-4" />
          Download CA (.pem)
        </a>
      </div>

      <div className="space-y-4">
        {cards.map((card) => (
          <div
            key={card.key}
            className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl p-5 space-y-3 shadow-xs dark:shadow-none"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="font-semibold text-sm text-neutral-900 dark:text-neutral-100">{card.title}</h3>
                <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5">{card.desc}</p>
              </div>
              <button
                onClick={() => copy(card.key, card.code)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-neutral-100 hover:bg-neutral-200 dark:bg-neutral-800 dark:hover:bg-neutral-700 border border-neutral-300 dark:border-neutral-700 text-xs text-neutral-700 dark:text-neutral-200 cursor-pointer shrink-0"
              >
                {copiedKey === card.key ? (
                  <Check className="w-3.5 h-3.5 text-green-600 dark:text-green-300" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {copiedKey === card.key ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="p-4 rounded-xl bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-xs text-neutral-800 dark:text-neutral-300 font-mono overflow-x-auto">
              {card.code}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
