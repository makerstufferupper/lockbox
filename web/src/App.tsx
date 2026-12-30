import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  KeyRound,
  Lock,
  Shield,
  Terminal,
} from "lucide-react";
import {
  api,
  type AgentRecord,
  type AuditRecord,
  type CaInfo,
  type GrantRecord,
  type SecretMetadata,
  type VaultStatus,
} from "./api";
import { AgentsTab } from "./components/AgentsTab";
import { AuditTab } from "./components/AuditTab";
import { SecretsTab } from "./components/SecretsTab";
import { SetupTab } from "./components/SetupTab";
import { ThemeToggle } from "./components/ThemeToggle";
import { UnlockScreen } from "./components/UnlockScreen";
import { useTheme } from "./theme";

type TabId = "secrets" | "agents" | "audit" | "setup";

interface RouteState {
  tab: TabId;
  subview: "new" | "edit" | null;
  editId?: string;
}

const TAB_TITLES: Record<TabId, string> = {
  secrets: "Secrets",
  agents: "Agents & Grants",
  audit: "Audit Log",
  setup: "Agent Setup & CA",
};

function parseRoute(pathname: string): RouteState {
  const clean = pathname.replace(/\/+$/, "") || "/";
  if (clean === "/secrets/new") return { tab: "secrets", subview: "new" };
  const editMatch = clean.match(/^\/secrets\/([^/]+)\/edit$/);
  if (editMatch) {
    return { tab: "secrets", subview: "edit", editId: decodeURIComponent(editMatch[1]) };
  }
  if (clean === "/agents/new") return { tab: "agents", subview: "new" };
  const agentMatch = clean.match(/^\/agents\/([^/]+)$/);
  if (agentMatch) {
    return { tab: "agents", subview: "edit", editId: decodeURIComponent(agentMatch[1]) };
  }
  if (clean === "/agents") return { tab: "agents", subview: null };
  if (clean === "/audit") return { tab: "audit", subview: null };
  if (clean === "/setup") return { tab: "setup", subview: null };
  return { tab: "secrets", subview: null };
}

function routeToPath(route: RouteState): string {
  if (route.tab === "secrets" && route.subview === "new") return "/secrets/new";
  if (route.tab === "secrets" && route.subview === "edit" && route.editId) {
    return `/secrets/${encodeURIComponent(route.editId)}/edit`;
  }
  if (route.tab === "agents" && route.subview === "new") return "/agents/new";
  if (route.tab === "agents" && route.subview === "edit" && route.editId) {
    return `/agents/${encodeURIComponent(route.editId)}`;
  }
  return `/${route.tab}`;
}

export function App() {
  const { preference: themePreference, setPreference: setThemePreference } = useTheme();
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [route, setRoute] = useState<RouteState>(() => parseRoute(window.location.pathname));

  const tab = route.tab;

  const navigate = useCallback((next: RouteState, replace = false) => {
    const targetPath = routeToPath(next);
    if (window.location.pathname !== targetPath) {
      if (replace) {
        window.history.replaceState(null, "", targetPath);
      } else {
        window.history.pushState(null, "", targetPath);
      }
    }
    setRoute(next);
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoute(parseRoute(window.location.pathname));
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    if (status?.unlocked && status?.adminAuthenticated) {
      const canonical = routeToPath(route);
      if (window.location.pathname !== canonical) {
        window.history.replaceState(null, "", canonical);
      }
      document.title = `${TAB_TITLES[route.tab]} — Lockbox`;
    } else if (status) {
      document.title = status.initialized ? "Unlock — Lockbox" : "Setup — Lockbox";
    }
  }, [route, status]);

  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [grants, setGrants] = useState<GrantRecord[]>([]);
  const [audit, setAudit] = useState<AuditRecord[]>([]);
  const [caInfo, setCaInfo] = useState<CaInfo | null>(null);

  const refreshData = useCallback(async () => {
    const [secRes, agRes, grRes, auRes, caRes] = await Promise.all([
      api.listSecrets(),
      api.listAgents(),
      api.listGrants(),
      api.listAudit(150),
      api.getCaInfo(),
    ]);
    setSecrets(secRes.secrets);
    setAgents(agRes.agents);
    setGrants(grRes.grants);
    setAudit(auRes.entries);
    setCaInfo(caRes);
  }, []);

  const checkStatus = useCallback(async () => {
    try {
      const s = await api.getStatus();
      setStatus(s);
      if (s.unlocked && s.adminAuthenticated) {
        await refreshData();
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to Lockbox");
    } finally {
      setLoading(false);
    }
  }, [refreshData]);

  useEffect(() => {
    void checkStatus();
  }, [checkStatus]);

  const handleLock = async () => {
    await api.lockVault();
    setSecrets([]);
    setAgents([]);
    setGrants([]);
    setAudit([]);
    await checkStatus();
  };

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-neutral-50 dark:bg-neutral-950 text-neutral-500 dark:text-neutral-400">
        Connecting to Lockbox...
      </div>
    );
  }

  if (error || !status) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-neutral-50 dark:bg-neutral-950 p-6">
        <div className="max-w-md w-full bg-white dark:bg-neutral-900 border border-red-200 dark:border-red-300/30 rounded-2xl p-6 text-center shadow-sm">
          <p className="text-red-600 dark:text-red-300 font-medium mb-2">Connection Error</p>
          <p className="text-sm text-neutral-500 dark:text-neutral-400 mb-4">{error || "Unknown error"}</p>
          <button
            onClick={() => void checkStatus()}
            className="px-4 py-2 rounded-full bg-blue-600 hover:bg-blue-700 dark:bg-blue-300 dark:hover:bg-blue-200 text-sm font-medium text-white dark:text-blue-950 cursor-pointer"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!status.initialized || !status.unlocked || !status.adminAuthenticated) {
    return (
      <UnlockScreen
        initialized={status.initialized}
        themePreference={themePreference}
        onThemeChange={setThemePreference}
        onUnlocked={async () => {
          await checkStatus();
        }}
      />
    );
  }

  const tabs: { id: TabId; label: string; icon: typeof KeyRound; count?: number }[] = [
    { id: "secrets", label: "Secrets", icon: KeyRound, count: secrets.length },
    { id: "agents", label: "Agents & Grants", icon: Bot, count: agents.length },
    { id: "audit", label: "Audit Log", icon: Activity, count: audit.length },
    { id: "setup", label: "Agent Setup & CA", icon: Terminal },
  ];

  return (
    <div className="min-h-screen bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-neutral-100 flex flex-col transition-colors">
      <header className="border-b border-neutral-200 dark:border-neutral-800 bg-white/95 dark:bg-neutral-900/95 backdrop-blur sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-5 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-blue-50 dark:bg-blue-300/15 border border-blue-200 dark:border-blue-300/30 flex items-center justify-center">
              <Shield className="w-5 h-5 text-blue-600 dark:text-blue-300" />
            </div>
            <div>
              <h1 className="font-semibold tracking-tight text-neutral-900 dark:text-neutral-100 leading-none">
                Lockbox
              </h1>
              <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5">
                Model-Blind Secret Vault &amp; Browser Broker
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <ThemeToggle preference={themePreference} onChange={setThemePreference} />
            <span className="hidden md:inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-green-50 dark:bg-green-300/15 text-green-700 dark:text-green-300 border border-green-200 dark:border-green-300/25">
              <span className="w-1.5 h-1.5 rounded-full bg-green-600 dark:bg-green-300" />
              Vault Unlocked
            </span>
            <button
              onClick={() => void handleLock()}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-red-50 hover:bg-red-100 dark:bg-red-300/15 dark:hover:bg-red-300/25 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-300/30 text-xs font-medium transition cursor-pointer"
              title="Immediately lock vault and revoke all admin sessions"
            >
              <Lock className="w-3.5 h-3.5" />
              Lock Vault
            </button>
          </div>
        </div>

        <nav className="max-w-7xl mx-auto px-5 flex gap-1 overflow-x-auto">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            const href = `/${t.id}`;
            return (
              <a
                key={t.id}
                href={href}
                onClick={(e) => {
                  if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                  e.preventDefault();
                  navigate({ tab: t.id, subview: null });
                }}
                className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition cursor-pointer whitespace-nowrap ${
                  active
                    ? "border-blue-600 dark:border-blue-300 text-blue-700 dark:text-blue-300"
                    : "border-transparent text-neutral-500 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-100"
                }`}
              >
                <Icon className="w-4 h-4" />
                {t.label}
                {t.count !== undefined && (
                  <span
                    className={`text-xs px-1.5 py-0.5 rounded-full ${
                      active
                        ? "bg-blue-50 text-blue-700 dark:bg-blue-300/15 dark:text-blue-300"
                        : "bg-neutral-100 dark:bg-neutral-800 text-neutral-500 dark:text-neutral-400"
                    }`}
                  >
                    {t.count}
                  </span>
                )}
              </a>
            );
          })}
        </nav>
      </header>

      <main className="max-w-7xl w-full mx-auto px-5 py-4 flex-1">
        {tab === "secrets" && (
          <SecretsTab
            secrets={secrets}
            agents={agents}
            grants={grants}
            showForm={route.subview === "new"}
            editSecretId={route.subview === "edit" ? route.editId ?? null : null}
            onShowFormChange={(open) =>
              navigate({ tab: "secrets", subview: open ? "new" : null })
            }
            onEditSecret={(id) =>
              navigate(
                id
                  ? { tab: "secrets", subview: "edit", editId: id }
                  : { tab: "secrets", subview: null },
              )
            }
            onChanged={refreshData}
          />
        )}
        {tab === "agents" && (
          <AgentsTab
            agents={agents}
            secrets={secrets}
            grants={grants}
            showCreateModal={route.subview === "new"}
            selectedAgentId={route.subview === "edit" ? route.editId ?? null : null}
            onShowCreateChange={(open) =>
              navigate({ tab: "agents", subview: open ? "new" : null })
            }
            onSelectAgent={(id) =>
              navigate(
                id
                  ? { tab: "agents", subview: "edit", editId: id }
                  : { tab: "agents", subview: null },
              )
            }
            onChanged={refreshData}
          />
        )}
        {tab === "audit" && (
          <AuditTab entries={audit} onRefresh={refreshData} />
        )}
        {tab === "setup" && (
          <SetupTab caInfo={caInfo} status={status} agents={agents} />
        )}
      </main>
    </div>
  );
}
