import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import type { AgentRecord, AuditRecord, CaInfo, GrantRecord, SecretMetadata } from "../src/api";
import { AgentsTab } from "../src/components/AgentsTab";
import { AuditTab } from "../src/components/AuditTab";
import { SecretsTab } from "../src/components/SecretsTab";
import { SetupTab } from "../src/components/SetupTab";
import { ThemeToggle } from "../src/components/ThemeToggle";
import { UnlockScreen } from "../src/components/UnlockScreen";

function mockMatchMedia(matchesDark = false) {
  const listeners = new Set<() => void>();
  let dark = matchesDark;
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: vi.fn().mockImplementation(() => ({
      get matches() {
        return dark;
      },
      media: "(prefers-color-scheme: dark)",
      addEventListener: (_: string, cb: () => void) => listeners.add(cb),
      removeEventListener: (_: string, cb: () => void) => listeners.delete(cb),
    })),
  });
  return {
    setSystemDark(next: boolean) {
      dark = next;
      listeners.forEach((cb) => cb());
    },
  };
}

const sampleSecrets: SecretMetadata[] = [
  {
    id: "sec-1",
    slug: "pfsense",
    name: "pfSense",
    type: "web_login",
    description: "Main home router",
    allowedOrigins: ["https://192.168.1.1:8080", "https://router.local:8080"],
    allowedPaths: ["*"],
    allowedMethods: ["GET", "POST"],
    injectionMode: null,
    headerName: null,
    queryParam: null,
    jsonField: null,
    placeholder: "vault://pfsense",
    hasTotp: true,
    sharedWithAll: false,
    createdAt: "2026-12-29T00:00:00.000Z",
    updatedAt: "2026-12-29T00:00:00.000Z",
  },
  {
    id: "sec-2",
    slug: "github-pat",
    name: "GitHub PAT",
    type: "api_key",
    description: "Repo automation",
    allowedOrigins: ["https://api.github.com"],
    allowedPaths: ["/repos/*"],
    allowedMethods: ["GET", "POST"],
    injectionMode: "bearer",
    headerName: null,
    queryParam: null,
    jsonField: null,
    placeholder: "vault://github-pat",
    hasTotp: false,
    sharedWithAll: true,
    createdAt: "2026-12-29T00:00:00.000Z",
    updatedAt: "2026-12-29T00:00:00.000Z",
  },
];

const sampleAgents: AgentRecord[] = [
  {
    id: "ag-1",
    name: "antigravity",
    description: "Mac IDE agent",
    tokenPrefix: "lbx_12345678",
    revoked: false,
    canCreateSecrets: true,
    expiresAt: null,
    createdAt: "2026-12-29T00:00:00.000Z",
    lastUsedAt: "2026-12-29T10:00:00.000Z",
  },
];

const sampleGrants: GrantRecord[] = [
  {
    id: "gr-1",
    agentId: "ag-1",
    secretId: "sec-1",
    secretSlug: "pfsense",
    secretName: "pfSense",
    secretType: "web_login",
    allowedMethods: [],
    allowedPaths: [],
    expiresAt: null,
    createdAt: "2026-12-29T00:00:00.000Z",
  },
];

const sampleAudit: AuditRecord[] = [
  {
    id: 1,
    timestamp: "2026-12-29T12:00:00.000Z",
    agentId: "ag-1",
    agentName: "antigravity",
    secretId: "sec-1",
    secretSlug: "pfsense",
    action: "browser_fill_login",
    target: "https://192.168.1.1:8080",
    decision: "allowed",
    statusCode: 200,
    detail: "Filled login",
  },
];

const sampleCa: CaInfo = {
  fingerprintSha256: "AA:BB:CC",
  publicUrl: "https://lockbox.local:18470",
  proxyPublicUrl: "http://lockbox.local:18473",
};

beforeEach(() => {
  localStorage.clear();
  document.documentElement.classList.remove("dark");
  window.history.replaceState(null, "", "/");
  Object.assign(navigator, {
    clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
  });
  vi.spyOn(window, "confirm").mockReturnValue(true);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("ThemeToggle & UnlockScreen", () => {
  it("switches between Light, Dark, and System themes", () => {
    const onChange = vi.fn();
    render(<ThemeToggle preference="dark" onChange={onChange} />);

    fireEvent.click(screen.getByRole("button", { name: "Light theme" }));
    expect(onChange).toHaveBeenCalledWith("light");
    fireEvent.click(screen.getByRole("button", { name: "System theme" }));
    expect(onChange).toHaveBeenCalledWith("system");
  });

  it("validates passphrase confirmation on UnlockScreen init", async () => {
    const onUnlocked = vi.fn().mockResolvedValue(undefined);
    render(
      <UnlockScreen
        initialized={false}
        themePreference="light"
        onThemeChange={vi.fn()}
        onUnlocked={onUnlocked}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("At least 8 characters"), {
      target: { value: "passphrase-one" },
    });
    fireEvent.change(screen.getByPlaceholderText("Re-enter passphrase"), {
      target: { value: "passphrase-two" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Encrypted Vault" }));

    expect(await screen.findByText("Passphrases do not match")).toBeInTheDocument();
    expect(onUnlocked).not.toHaveBeenCalled();
  });
});

describe("SecretsTab compact table & detail/edit modal", () => {
  it("filters rows by search and type, copies placeholder, and triggers edit modal on row click", () => {
    const onEditSecret = vi.fn();
    const onShowFormChange = vi.fn();
    render(
      <SecretsTab
        secrets={sampleSecrets}
        agents={sampleAgents}
        grants={sampleGrants}
        showForm={false}
        editSecretId={null}
        onShowFormChange={onShowFormChange}
        onEditSecret={onEditSecret}
        onChanged={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    // Compact rows show concise target +1, 2FA, All Agents, and 1 agent
    expect(screen.getByText("pfSense")).toBeInTheDocument();
    expect(screen.getByText("+1")).toBeInTheDocument();
    expect(screen.getByText("2FA")).toBeInTheDocument();
    expect(screen.getByText("1 agent")).toBeInTheDocument();
    expect(screen.getByText("All Agents")).toBeInTheDocument();

    // Type filter -> Web only
    fireEvent.click(screen.getByRole("button", { name: "Web" }));
    expect(screen.getByText("pfSense")).toBeInTheDocument();
    expect(screen.queryByText("GitHub PAT")).not.toBeInTheDocument();

    // Back to All + search filter
    fireEvent.click(screen.getByRole("button", { name: /^All/ }));
    fireEvent.change(screen.getByPlaceholderText("Filter name, slug, or site..."), {
      target: { value: "github" },
    });
    expect(screen.getByText("GitHub PAT")).toBeInTheDocument();
    expect(screen.queryByText("pfSense")).not.toBeInTheDocument();

    // Clear filter and click row -> opens edit modal
    fireEvent.change(screen.getByPlaceholderText("Filter name, slug, or site..."), {
      target: { value: "" },
    });
    fireEvent.click(screen.getByText("pfSense"));
    expect(onEditSecret).toHaveBeenCalledWith("sec-1");

    // Copy placeholder button doesn't bubble to row click
    onEditSecret.mockClear();
    fireEvent.click(screen.getByTitle("Copy vault://pfsense"));
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith("vault://pfsense");
    expect(onEditSecret).not.toHaveBeenCalled();

    // Add Secret button opens create modal
    fireEvent.click(screen.getByRole("button", { name: "Add Secret" }));
    expect(onShowFormChange).toHaveBeenCalledWith(true);
  });

  it("loads secret into modal, toggles show/hide credentials, previews TOTP, toggles grant, saves, and closes on Escape", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/secrets/sec-1" && (!init?.method || init.method === "GET")) {
        return new Response(
          JSON.stringify({
            metadata: sampleSecrets[0],
            payload: { username: "admin", password: "router-secret-pw", totpSecret: "JBSWY3DPEHPK3PXP" },
          }),
          { status: 200 },
        );
      }
      if (url === "/api/secrets/sec-1/totp") {
        return new Response(JSON.stringify({ code: "654321", remainingSeconds: 22, period: 30 }), {
          status: 200,
        });
      }
      if (url === "/api/grants/gr-1" && init?.method === "DELETE") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/secrets/sec-1" && init?.method === "PUT") {
        return new Response(JSON.stringify({ secret: sampleSecrets[0] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const onEditSecret = vi.fn();
    const onChanged = vi.fn().mockResolvedValue(undefined);
    render(
      <SecretsTab
        secrets={sampleSecrets}
        agents={sampleAgents}
        grants={sampleGrants}
        showForm={false}
        editSecretId="sec-1"
        onShowFormChange={vi.fn()}
        onEditSecret={onEditSecret}
        onChanged={onChanged}
      />,
    );

    // Lazy decrypt (M-3): plaintext is NOT fetched until admin clicks Decrypt & Edit Credentials
    expect(fetchMock).not.toHaveBeenCalledWith("/api/secrets/sec-1", expect.anything());
    fireEvent.click(screen.getByRole("button", { name: "Decrypt & Edit Credentials" }));

    const passInput = await screen.findByDisplayValue("router-secret-pw");
    expect(passInput).toHaveAttribute("type", "password");

    fireEvent.click(screen.getByRole("button", { name: "Show credentials" }));
    expect(passInput).toHaveAttribute("type", "text");

    fireEvent.click(screen.getByRole("button", { name: "Preview TOTP" }));
    expect(await screen.findByText("654321 (22s)")).toBeInTheDocument();

    // Toggle agent grant pill inside modal -> DELETE /api/grants/gr-1 (without Content-Type!)
    fireEvent.click(screen.getByRole("button", { name: "antigravity" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/grants/gr-1",
        expect.objectContaining({ method: "DELETE" }),
      );
    });

    // Save changes -> PUT /api/secrets/sec-1
    fireEvent.click(screen.getByRole("button", { name: "Save Changes" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/secrets/sec-1",
        expect.objectContaining({ method: "PUT" }),
      );
    });
    expect(onEditSecret).toHaveBeenCalledWith(null);

    // Pressing Escape calls closeModal
    onEditSecret.mockClear();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onEditSecret).toHaveBeenCalledWith(null);
  });
});

describe("AgentsTab, AuditTab, SetupTab, and App URL/Theme integration", () => {
  it("renders compact AgentsTab table, filters, and scalable Grant Manager with search, filters, and bulk grant/revoke", async () => {
    const extraSecret: SecretMetadata = {
      id: "sec-3",
      slug: "openai-key",
      name: "OpenAI Key",
      type: "api_key",
      description: "LLM API key",
      allowedOrigins: ["https://api.openai.com"],
      allowedPaths: ["/v1/*"],
      allowedMethods: ["POST"],
      injectionMode: "bearer",
      headerName: null,
      queryParam: null,
      jsonField: null,
      placeholder: "vault://openai-key",
      hasTotp: false,
      sharedWithAll: false,
      createdAt: "2026-12-29T00:00:00.000Z",
      updatedAt: "2026-12-29T00:00:00.000Z",
    };
    const threeSecrets = [...sampleSecrets, extraSecret];

    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/agents/ag-1/permissions" && init?.method === "POST") {
        return new Response(JSON.stringify({ agent: { ...sampleAgents[0], canCreateSecrets: false } }));
      }
      if (url === "/api/agents/ag-1/rotate" && init?.method === "POST") {
        return new Response(JSON.stringify({ agent: sampleAgents[0], token: "lbx_rotated_999" }));
      }
      if (url === "/api/grants" && init?.method === "POST") {
        return new Response(JSON.stringify({ grant: { id: "gr-2" } }), { status: 201 });
      }
      if (url === "/api/grants/gr-1" && init?.method === "DELETE") {
        return new Response(JSON.stringify({ ok: true }));
      }
      return new Response(JSON.stringify({ ok: true }));
    });
    vi.stubGlobal("fetch", fetchMock);

    const onChanged = vi.fn().mockResolvedValue(undefined);
    render(
      <>
        <AgentsTab
          agents={sampleAgents}
          secrets={threeSecrets}
          grants={sampleGrants}
          onChanged={onChanged}
        />
        <AuditTab entries={sampleAudit} onRefresh={onChanged} />
        <SetupTab
          caInfo={sampleCa}
          status={{
            initialized: true,
            unlocked: true,
            adminAuthenticated: true,
            publicUrl: sampleCa.publicUrl,
            proxyPublicUrl: sampleCa.proxyPublicUrl,
          }}
          agents={sampleAgents}
        />
      </>,
    );

    // Compact Agents row shows concise summary (Can Add, 1 secret, +1 shared, Active)
    expect(screen.getByText("Can Add")).toBeInTheDocument();
    expect(screen.getByText("1 secret")).toBeInTheDocument();
    expect(screen.getByText("+1 shared")).toBeInTheDocument();
    expect(screen.getByText("browser_fill_login")).toBeInTheDocument();
    expect(screen.getByText(/Pi Coding Agent/)).toBeInTheDocument();
    expect(screen.getByText(/Hermes Agent/)).toBeInTheDocument();

    // Filter by Revoked -> empty, back to All -> visible
    fireEvent.click(screen.getByRole("button", { name: "Revoked" }));
    expect(screen.getByText("No agents match your filter.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^All \(1\)/ }));

    // Click row -> opens Agent Detail & Scalable Grant Manager modal
    fireEvent.click(screen.getAllByText("antigravity")[0]);
    const dialog = screen.getByRole("dialog", { name: "Agent antigravity" });
    expect(dialog).toBeInTheDocument();
    expect(screen.getByText("Can Add Secrets")).toBeInTheDocument();

    // Default tab is Granted (2): shows pfSense (Granted) + GitHub PAT (Shared), hides unassigned OpenAI Key
    expect(screen.getByRole("button", { name: "Granted (2)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Browse All (3)" })).toBeInTheDocument();
    expect(screen.getByText("Shared")).toBeInTheDocument();
    expect(screen.getByLabelText("Grant GitHub PAT")).toBeDisabled();
    expect(screen.queryByText("OpenAI Key")).not.toBeInTheDocument();

    // Toggle permissions & rotate token inside modal
    fireEvent.click(screen.getByRole("button", { name: "Can Add Secrets" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/agents/ag-1/permissions",
        expect.objectContaining({ method: "POST" }),
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Rotate Token" }));
    expect(await screen.findByText("lbx_rotated_999")).toBeInTheDocument();

    // Uncheck pfSense row directly -> DELETE /api/grants/gr-1
    fireEvent.click(screen.getByLabelText("Grant pfSense"));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/grants/gr-1",
        expect.objectContaining({ method: "DELETE" }),
      );
    });

    // Bulk revoke shown (1 revocable explicit grant)
    fetchMock.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "Revoke shown (1)" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/grants/gr-1",
        expect.objectContaining({ method: "DELETE" }),
      );
    });

    // Switch to Browse All (3), filter by type + unassigned + search, then bulk Grant shown (1)
    fireEvent.click(screen.getByRole("button", { name: "Browse All (3)" }));
    expect(screen.getByText("OpenAI Key")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter secret type"), {
      target: { value: "api_key" },
    });
    expect(screen.queryByText("pfSense")).not.toBeInTheDocument();
    expect(screen.getByText("GitHub PAT")).toBeInTheDocument();
    expect(screen.getByText("OpenAI Key")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter grant status"), {
      target: { value: "unassigned" },
    });
    expect(screen.queryByText("GitHub PAT")).not.toBeInTheDocument();
    expect(screen.getByText("OpenAI Key")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("Search name, slug, target..."), {
      target: { value: "api.openai.com" },
    });
    expect(screen.getByText("OpenAI Key")).toBeInTheDocument();

    fetchMock.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "Grant shown (1)" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/grants",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ agentId: "ag-1", secretId: "sec-3" }),
        }),
      );
    });

    const copyButtons = screen.getAllByRole("button", { name: "Copy" });
    fireEvent.click(copyButtons[0]);
    expect(navigator.clipboard.writeText).toHaveBeenCalled();
  });

  it("syncs App tabs with browser URLs and reacts to system dark mode changes", async () => {
    const mq = mockMatchMedia(false);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/vault/status") {
          return new Response(
            JSON.stringify({
              initialized: true,
              unlocked: true,
              adminAuthenticated: true,
              publicUrl: sampleCa.publicUrl,
              proxyPublicUrl: sampleCa.proxyPublicUrl,
            }),
            { status: 200 },
          );
        }
        if (url === "/api/secrets") return new Response(JSON.stringify({ secrets: sampleSecrets }));
        if (url === "/api/agents") return new Response(JSON.stringify({ agents: sampleAgents }));
        if (url === "/api/grants") return new Response(JSON.stringify({ grants: sampleGrants }));
        if (url.startsWith("/api/audit")) return new Response(JSON.stringify({ entries: sampleAudit }));
        if (url === "/api/ca/info") return new Response(JSON.stringify(sampleCa));
        return new Response(JSON.stringify({ ok: true }));
      }),
    );

    render(<App />);
    await screen.findByText("Vault Unlocked");
    await waitFor(() => expect(window.location.pathname).toBe("/secrets"));
    expect(document.documentElement.classList.contains("dark")).toBe(false);

    // System switches to dark -> follows automatically
    mq.setSystemDark(true);
    await waitFor(() => expect(document.documentElement.classList.contains("dark")).toBe(true));

    // Explicit Light overrides system
    fireEvent.click(screen.getByRole("button", { name: "Light theme" }));
    await waitFor(() => expect(document.documentElement.classList.contains("dark")).toBe(false));
    expect(localStorage.getItem("lockbox-theme")).toBe("light");

    // Navigate tabs -> URL updates
    fireEvent.click(screen.getByRole("link", { name: /Agents & Grants/ }));
    await waitFor(() => expect(window.location.pathname).toBe("/agents"));

    fireEvent.click(screen.getByRole("link", { name: /Agent Setup & CA/ }));
    await waitFor(() => expect(window.location.pathname).toBe("/setup"));
  });
});
