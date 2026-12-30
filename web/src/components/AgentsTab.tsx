import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Ban,
  Bot,
  Check,
  Copy,
  Globe,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from "lucide-react";
import {
  api,
  type AgentRecord,
  type GrantRecord,
  type SecretMetadata,
  type SecretType,
} from "../api";

interface AgentsTabProps {
  agents: AgentRecord[];
  secrets: SecretMetadata[];
  grants: GrantRecord[];
  showCreateModal?: boolean;
  selectedAgentId?: string | null;
  onShowCreateChange?: (open: boolean) => void;
  onSelectAgent?: (id: string | null) => void;
  onChanged: () => Promise<void>;
}

export function AgentsTab({
  agents,
  secrets,
  grants,
  showCreateModal = false,
  selectedAgentId = null,
  onShowCreateChange,
  onSelectAgent,
  onChanged,
}: AgentsTabProps) {
  const [localCreateOpen, setLocalCreateOpen] = useState(false);
  const [localSelectedId, setLocalSelectedId] = useState<string | null>(null);

  const createOpen = onShowCreateChange ? showCreateModal : localCreateOpen;
  const activeAgentId = onSelectAgent ? selectedAgentId : localSelectedId;

  const setCreateOpen = (open: boolean) => {
    if (onShowCreateChange) onShowCreateChange(open);
    else setLocalCreateOpen(open);
  };

  const setActiveAgentId = (id: string | null) => {
    if (onSelectAgent) onSelectAgent(id);
    else setLocalSelectedId(id);
  };

  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "active" | "revoked">("all");

  // Scalable Grant Manager state inside Agent Detail modal
  const [grantTab, setGrantTab] = useState<"granted" | "all">("granted");
  const [secretQuery, setSecretQuery] = useState("");
  const [secretTypeFilter, setSecretTypeFilter] = useState<"all" | SecretType>("all");
  const [grantStateFilter, setGrantStateFilter] = useState<"all" | "granted" | "unassigned">("all");
  const [bulkBusy, setBulkBusy] = useState(false);

  // Create form fields
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [canCreateSecrets, setCanCreateSecrets] = useState(false);
  const [busy, setBusy] = useState(false);

  const [revealedToken, setRevealedToken] = useState<{ agentName: string; token: string } | null>(
    null,
  );
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selectedAgent = useMemo(
    () => (activeAgentId ? agents.find((a) => a.id === activeAgentId) ?? null : null),
    [agents, activeAgentId],
  );

  // Reset modal filters whenever switching to a different agent
  useEffect(() => {
    setGrantTab("granted");
    setSecretQuery("");
    setSecretTypeFilter("all");
    setGrantStateFilter("all");
    setError(null);
  }, [activeAgentId]);

  const sharedSecretsCount = useMemo(
    () => secrets.filter((s) => s.sharedWithAll).length,
    [secrets],
  );

  const grantCountByAgent = useMemo(() => {
    const map = new Map<string, number>();
    for (const g of grants) {
      map.set(g.agentId, (map.get(g.agentId) ?? 0) + 1);
    }
    return map;
  }, [grants]);

  const filteredAgents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return agents.filter((a) => {
      if (statusFilter === "active" && a.revoked) return false;
      if (statusFilter === "revoked" && !a.revoked) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q) ||
        a.tokenPrefix.toLowerCase().includes(q)
      );
    });
  }, [agents, query, statusFilter]);

  const selectedAgentGrantsBySecret = useMemo(() => {
    const map = new Map<string, GrantRecord>();
    if (!selectedAgent) return map;
    for (const g of grants) {
      if (g.agentId === selectedAgent.id) {
        map.set(g.secretId, g);
      }
    }
    return map;
  }, [grants, selectedAgent]);

  const totalAccessibleForSelected = useMemo(() => {
    if (!selectedAgent) return 0;
    let count = 0;
    for (const s of secrets) {
      if (s.sharedWithAll || selectedAgentGrantsBySecret.has(s.id)) count++;
    }
    return count;
  }, [secrets, selectedAgent, selectedAgentGrantsBySecret]);

  const filteredModalSecrets = useMemo(() => {
    if (!selectedAgent) return [];
    const q = secretQuery.trim().toLowerCase();
    return secrets.filter((s) => {
      const hasExplicit = selectedAgentGrantsBySecret.has(s.id);
      const hasAccess = s.sharedWithAll || hasExplicit;

      if (grantTab === "granted" && !hasAccess) return false;
      if (grantTab === "all") {
        if (grantStateFilter === "granted" && !hasAccess) return false;
        if (grantStateFilter === "unassigned" && hasAccess) return false;
      }
      if (secretTypeFilter !== "all" && s.type !== secretTypeFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.slug.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q) ||
        s.allowedOrigins.some((o) => o.toLowerCase().includes(q))
      );
    });
  }, [
    secrets,
    selectedAgent,
    selectedAgentGrantsBySecret,
    grantTab,
    grantStateFilter,
    secretTypeFilter,
    secretQuery,
  ]);

  const grantableFiltered = useMemo(
    () =>
      filteredModalSecrets.filter(
        (s) => !s.sharedWithAll && !selectedAgentGrantsBySecret.has(s.id),
      ),
    [filteredModalSecrets, selectedAgentGrantsBySecret],
  );

  const revocableFiltered = useMemo(
    () =>
      filteredModalSecrets.filter(
        (s) => !s.sharedWithAll && selectedAgentGrantsBySecret.has(s.id),
      ),
    [filteredModalSecrets, selectedAgentGrantsBySecret],
  );

  const closeModals = () => {
    setError(null);
    setSecretQuery("");
    if (createOpen) setCreateOpen(false);
    if (activeAgentId) setActiveAgentId(null);
  };

  useEffect(() => {
    if (!createOpen && !activeAgentId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeModals();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  });

  const handleCreateAgent = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api.createAgent({ name, description, canCreateSecrets });
      setRevealedToken({ agentName: res.agent.name, token: res.token });
      setName("");
      setDescription("");
      setCanCreateSecrets(false);
      setCreateOpen(false);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create agent");
    } finally {
      setBusy(false);
    }
  };

  const handleRotate = async (agent: AgentRecord) => {
    setError(null);
    try {
      const res = await api.rotateAgent(agent.id);
      setRevealedToken({ agentName: res.agent.name, token: res.token });
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to rotate token");
    }
  };

  const handleToggleRevoke = async (agent: AgentRecord) => {
    setError(null);
    try {
      await api.revokeAgent(agent.id, !agent.revoked);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update agent status");
    }
  };

  const handleToggleCanCreate = async (agent: AgentRecord) => {
    setError(null);
    try {
      await api.setAgentPermissions(agent.id, !agent.canCreateSecrets);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update permissions");
    }
  };

  const handleDelete = async (agent: AgentRecord) => {
    if (!confirm(`Delete agent "${agent.name}"?`)) return;
    setError(null);
    try {
      await api.deleteAgent(agent.id);
      if (activeAgentId === agent.id) {
        setActiveAgentId(null);
      }
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete agent");
    }
  };

  const toggleGrant = async (agentId: string, secretId: string, existing?: GrantRecord) => {
    setError(null);
    try {
      if (existing) {
        await api.deleteGrant(existing.id);
      } else {
        await api.upsertGrant({ agentId, secretId });
      }
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update grant");
    }
  };

  const handleBulkGrant = async () => {
    if (!selectedAgent || grantableFiltered.length === 0) return;
    setError(null);
    setBulkBusy(true);
    try {
      await Promise.all(
        grantableFiltered.map((sec) =>
          api.upsertGrant({ agentId: selectedAgent.id, secretId: sec.id }),
        ),
      );
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to grant filtered secrets");
    } finally {
      setBulkBusy(false);
    }
  };

  const handleBulkRevoke = async () => {
    if (!selectedAgent || revocableFiltered.length === 0) return;
    setError(null);
    setBulkBusy(true);
    try {
      await Promise.all(
        revocableFiltered
          .map((sec) => selectedAgentGrantsBySecret.get(sec.id))
          .filter((g): g is GrantRecord => Boolean(g))
          .map((g) => api.deleteGrant(g.id)),
      );
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke filtered secrets");
    } finally {
      setBulkBusy(false);
    }
  };

  const copyToken = (token: string) => {
    void navigator.clipboard.writeText(token);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="space-y-3">
      {/* Compact toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2.5 flex-wrap">
          <h2 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
            Agents &amp; Grants
          </h2>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-neutral-400 absolute left-2.5 top-1/2 -tranneutral-y-1/2 pointer-events-none" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter agent name or token..."
              className="pl-8 pr-2.5 py-1 w-56 rounded-lg bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 text-xs text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
            />
          </div>
          <div className="inline-flex rounded-lg p-0.5 bg-neutral-200/70 dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 text-xs">
            {(
              [
                ["all", `All (${agents.length})`],
                ["active", "Active"],
                ["revoked", "Revoked"],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setStatusFilter(val)}
                className={`px-2 py-0.5 rounded-md font-medium transition cursor-pointer ${
                  statusFilter === val
                    ? "bg-white dark:bg-neutral-800 text-neutral-900 dark:text-neutral-100 shadow-xs"
                    : "text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            setError(null);
            setCreateOpen(true);
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 dark:bg-blue-300 dark:hover:bg-blue-200 text-white dark:text-blue-950 font-semibold text-xs transition cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Agent
        </button>
      </div>

      {/* One-time revealed token banner */}
      {revealedToken && (
        <div className="p-3 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-300 dark:border-amber-500/30 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-amber-800 dark:text-amber-300">
              New Token for &ldquo;{revealedToken.agentName}&rdquo; — Copy Now (shown once)
            </span>
            <button
              type="button"
              onClick={() => setRevealedToken(null)}
              className="text-xs text-neutral-600 hover:text-neutral-900 dark:text-neutral-400 dark:hover:text-neutral-200 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <div className="flex items-center gap-2">
            <code className="flex-1 px-2.5 py-1.5 rounded-lg bg-white dark:bg-neutral-950 border border-amber-200 dark:border-neutral-800 text-xs text-green-700 dark:text-green-300 font-mono break-all">
              {revealedToken.token}
            </code>
            <button
              type="button"
              onClick={() => copyToken(revealedToken.token)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-neutral-950 font-semibold text-xs cursor-pointer shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
      )}

      {!createOpen && !selectedAgent && error && (
        <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* High-density scannable Agents table */}
      {agents.length === 0 ? (
        <div className="bg-white/80 dark:bg-neutral-900/60 border border-neutral-200 dark:border-neutral-800 border-dashed rounded-xl p-8 text-center text-sm text-neutral-500 dark:text-neutral-400">
          No agents created yet. Click <strong>Add Agent</strong> to mint a scoped token.
        </div>
      ) : filteredAgents.length === 0 ? (
        <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-6 text-center text-xs text-neutral-500 dark:text-neutral-400">
          No agents match your filter.
        </div>
      ) : (
        <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl overflow-hidden shadow-xs dark:shadow-none">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-neutral-50 dark:bg-neutral-950/60 border-b border-neutral-200 dark:border-neutral-800 text-neutral-500 dark:text-neutral-400">
                <tr>
                  <th className="py-1.5 px-3 font-medium">Agent</th>
                  <th className="py-1.5 px-3 font-medium">Access</th>
                  <th className="py-1.5 px-3 font-medium">Status</th>
                  <th className="py-1.5 px-3 font-medium">Last Used</th>
                  <th className="py-1.5 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-200/70 dark:divide-neutral-800/70">
                {filteredAgents.map((agent) => {
                  const explicitCount = grantCountByAgent.get(agent.id) ?? 0;
                  return (
                    <tr
                      key={agent.id}
                      onClick={() => setActiveAgentId(agent.id)}
                      className="hover:bg-neutral-50 dark:hover:bg-neutral-800/40 transition-colors cursor-pointer group"
                    >
                      <td className="py-1.5 px-3 align-middle">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className={`inline-flex items-center justify-center w-5 h-5 rounded shrink-0 border ${
                              agent.revoked
                                ? "bg-red-50 text-red-600 border-red-200 dark:bg-red-500/10 dark:text-red-300 dark:border-red-500/20"
                                : "bg-green-50 text-green-700 border-green-200 dark:bg-green-500/10 dark:text-green-300 dark:border-green-500/20"
                            }`}
                          >
                            <Bot className="w-3 h-3" />
                          </span>
                          <span className="font-medium text-neutral-900 dark:text-neutral-100 group-hover:text-blue-700 dark:group-hover:text-blue-300 truncate">
                            {agent.name}
                          </span>
                          <code className="font-mono text-[11px] text-neutral-400 dark:text-neutral-500 hidden sm:inline">
                            {agent.tokenPrefix}...
                          </code>
                          {agent.canCreateSecrets && (
                            <span
                              className="text-[10px] font-medium px-1.5 py-0.2 rounded bg-blue-50 text-blue-700 border border-blue-200 dark:bg-blue-500/10 dark:text-blue-300 dark:border-blue-500/25 shrink-0"
                              title="Permitted to add new secrets via vault_create_secret"
                            >
                              Can Add
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-1.5 px-3 align-middle whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {explicitCount > 0 && (
                            <span className="text-[11px] font-medium px-1.5 py-0.5 rounded bg-green-50 text-green-700 border border-green-200 dark:bg-green-500/10 dark:text-green-300 dark:border-green-500/20">
                              {explicitCount} {explicitCount === 1 ? "secret" : "secrets"}
                            </span>
                          )}
                          {sharedSecretsCount > 0 && (
                            <span className="inline-flex items-center gap-1 text-[11px] font-medium px-1.5 py-0.5 rounded bg-teal-50 text-teal-700 border border-teal-200 dark:bg-teal-500/15 dark:text-teal-300 dark:border-teal-500/30">
                              <Users className="w-3 h-3" />+{sharedSecretsCount} shared
                            </span>
                          )}
                          {explicitCount === 0 && sharedSecretsCount === 0 && (
                            <span className="text-[11px] text-neutral-400 dark:text-neutral-500">
                              None
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-1.5 px-3 align-middle whitespace-nowrap">
                        {agent.revoked ? (
                          <span className="text-[11px] font-medium px-1.5 py-0.5 rounded-full bg-red-50 dark:bg-red-500/15 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-500/30">
                            Revoked
                          </span>
                        ) : (
                          <span className="text-[11px] font-medium px-1.5 py-0.5 rounded-full bg-green-50 dark:bg-green-500/10 text-green-700 dark:text-green-300 border border-green-200 dark:border-green-500/20">
                            Active
                          </span>
                        )}
                      </td>

                      <td className="py-1.5 px-3 align-middle whitespace-nowrap text-[11px] text-neutral-500 dark:text-neutral-400 font-mono">
                        {agent.lastUsedAt
                          ? new Date(agent.lastUsedAt).toLocaleString(undefined, {
                              month: "short",
                              day: "numeric",
                              hour: "2-digit",
                              minute: "2-digit",
                            })
                          : "Never"}
                      </td>

                      <td
                        className="py-1.5 px-3 align-middle whitespace-nowrap text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => void handleRotate(agent)}
                            className="p-1 rounded text-neutral-400 hover:text-neutral-800 dark:hover:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition cursor-pointer"
                            title="Rotate token"
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleToggleRevoke(agent)}
                            className={`p-1 rounded transition cursor-pointer ${
                              agent.revoked
                                ? "text-green-600 dark:text-green-400 hover:bg-green-50 dark:hover:bg-green-500/10"
                                : "text-amber-600 dark:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-500/10"
                            }`}
                            title={agent.revoked ? "Restore agent" : "Revoke agent"}
                          >
                            {agent.revoked ? (
                              <ShieldCheck className="w-3.5 h-3.5" />
                            ) : (
                              <Ban className="w-3.5 h-3.5" />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDelete(agent)}
                            className="p-1 rounded text-neutral-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-500/10 transition cursor-pointer"
                            title="Delete agent"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create Agent Modal */}
      {createOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-neutral-950/60 backdrop-blur-xs p-4"
          onClick={closeModals}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Add Agent"
            className="w-full max-w-md bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-neutral-200 dark:border-neutral-800 flex items-center justify-between bg-neutral-50/70 dark:bg-neutral-950/40">
              <h3 className="text-sm font-semibold text-neutral-900 dark:text-neutral-100">
                Add New Agent
              </h3>
              <button
                type="button"
                onClick={closeModals}
                className="p-1 rounded-lg text-neutral-500 hover:text-neutral-900 dark:text-neutral-400 dark:hover:text-neutral-100 hover:bg-neutral-200/70 dark:hover:bg-neutral-800 cursor-pointer"
                aria-label="Close"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={(e) => void handleCreateAgent(e)} className="p-5 space-y-3.5">
              <div>
                <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                  Agent Name
                </label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. antigravity-mac, pi-mac, hermes-dot"
                  autoFocus
                  required
                  className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                  Description (optional)
                </label>
                <input
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Where this agent runs"
                  className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-neutral-700 dark:text-neutral-300 cursor-pointer select-none pt-1">
                <input
                  type="checkbox"
                  checked={canCreateSecrets}
                  onChange={(e) => setCanCreateSecrets(e.target.checked)}
                  className="rounded border-neutral-300 dark:border-neutral-700 bg-white dark:bg-neutral-950 accent-blue-600 dark:accent-blue-300"
                />
                <span>
                  <strong className="text-neutral-900 dark:text-neutral-100">
                    Can add new secrets
                  </strong>{" "}
                  <span className="text-neutral-500 dark:text-neutral-400">
                    (via vault_create_secret)
                  </span>
                </span>
              </label>

              {error && (
                <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-xs text-red-700 dark:text-red-300">
                  {error}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2 border-t border-neutral-200 dark:border-neutral-800">
                <button
                  type="button"
                  onClick={closeModals}
                  className="px-3.5 py-1.5 rounded-lg bg-neutral-100 hover:bg-neutral-200 dark:bg-neutral-800 dark:hover:bg-neutral-700 text-xs font-medium text-neutral-700 dark:text-neutral-200 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 dark:bg-blue-300 dark:hover:bg-blue-200 disabled:opacity-50 text-white dark:text-blue-950 font-semibold text-xs cursor-pointer"
                >
                  {busy ? "Creating..." : "Create Agent"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Agent Detail & Scalable Grant Manager Modal */}
      {selectedAgent && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-neutral-950/60 backdrop-blur-xs p-4 overflow-y-auto"
          onClick={closeModals}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={`Agent ${selectedAgent.name}`}
            className="w-full max-w-3xl bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl shadow-2xl overflow-hidden my-auto"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="px-5 py-3 border-b border-neutral-200 dark:border-neutral-800 flex items-center justify-between gap-3 bg-neutral-50/70 dark:bg-neutral-950/40">
              <div className="flex items-center gap-2 min-w-0 flex-wrap">
                <h3 className="text-sm font-semibold text-neutral-900 dark:text-neutral-100 truncate">
                  {selectedAgent.name}
                </h3>
                <code className="text-[11px] px-2 py-0.5 rounded bg-neutral-200/80 dark:bg-neutral-800 text-neutral-600 dark:text-neutral-400 font-mono">
                  {selectedAgent.tokenPrefix}...
                </code>
                {selectedAgent.revoked ? (
                  <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-red-50 dark:bg-red-500/15 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-500/30">
                    Revoked
                  </span>
                ) : (
                  <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-green-50 dark:bg-green-500/10 text-green-700 dark:text-green-300 border border-green-200 dark:border-green-500/20">
                    Active
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={closeModals}
                className="p-1 rounded-lg text-neutral-500 hover:text-neutral-900 dark:text-neutral-400 dark:hover:text-neutral-100 hover:bg-neutral-200/70 dark:hover:bg-neutral-800 cursor-pointer"
                aria-label="Close"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 space-y-4">
              {/* Info & Quick Controls */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                <div className="text-xs text-neutral-600 dark:text-neutral-400 space-y-0.5">
                  {selectedAgent.description && <p>{selectedAgent.description}</p>}
                  <p className="text-[11px] text-neutral-500">
                    Created: {new Date(selectedAgent.createdAt).toLocaleString()} · Last used:{" "}
                    {selectedAgent.lastUsedAt
                      ? new Date(selectedAgent.lastUsedAt).toLocaleString()
                      : "Never"}
                  </p>
                </div>

                <div className="flex items-center gap-1.5 flex-wrap shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleToggleCanCreate(selectedAgent)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs border cursor-pointer transition ${
                      selectedAgent.canCreateSecrets
                        ? "bg-blue-50 border-blue-200 text-blue-700 hover:bg-blue-100 dark:bg-blue-500/15 dark:border-blue-500/30 dark:text-blue-300 dark:hover:bg-blue-500/25"
                        : "bg-neutral-50 border-neutral-200 text-neutral-600 hover:text-neutral-900 dark:bg-neutral-950 dark:border-neutral-700 dark:text-neutral-400 dark:hover:text-neutral-200"
                    }`}
                  >
                    <Plus className="w-3.5 h-3.5" />
                    {selectedAgent.canCreateSecrets ? "Can Add Secrets" : "Add Secrets Off"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRotate(selectedAgent)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-neutral-100 hover:bg-neutral-200 dark:bg-neutral-800 dark:hover:bg-neutral-700 border border-neutral-200 dark:border-neutral-700 text-xs text-neutral-700 dark:text-neutral-200 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    Rotate Token
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleToggleRevoke(selectedAgent)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs cursor-pointer ${
                      selectedAgent.revoked
                        ? "bg-green-50 text-green-700 hover:bg-green-100 dark:bg-green-500/15 dark:text-green-300 dark:hover:bg-green-500/25"
                        : "bg-amber-50 text-amber-700 hover:bg-amber-100 dark:bg-amber-500/15 dark:text-amber-300 dark:hover:bg-amber-500/25"
                    }`}
                  >
                    {selectedAgent.revoked ? (
                      <>
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Restore
                      </>
                    ) : (
                      <>
                        <Ban className="w-3.5 h-3.5" />
                        Revoke
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* Scalable Grant Manager */}
              <div className="pt-3 border-t border-neutral-200 dark:border-neutral-800 space-y-2.5">
                {/* View Tabs + Search + Type/State Filters */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex rounded-lg p-0.5 bg-neutral-200/70 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-xs">
                    <button
                      type="button"
                      onClick={() => setGrantTab("granted")}
                      className={`px-2.5 py-1 rounded-md font-medium transition cursor-pointer ${
                        grantTab === "granted"
                          ? "bg-white dark:bg-neutral-800 text-neutral-900 dark:text-neutral-100 shadow-xs"
                          : "text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-200"
                      }`}
                    >
                      Granted ({totalAccessibleForSelected})
                    </button>
                    <button
                      type="button"
                      onClick={() => setGrantTab("all")}
                      className={`px-2.5 py-1 rounded-md font-medium transition cursor-pointer ${
                        grantTab === "all"
                          ? "bg-white dark:bg-neutral-800 text-neutral-900 dark:text-neutral-100 shadow-xs"
                          : "text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-200"
                      }`}
                    >
                      Browse All ({secrets.length})
                    </button>
                  </div>

                  <div className="flex items-center gap-1.5 flex-wrap flex-1 justify-end">
                    <div className="relative flex-1 min-w-[160px] max-w-[240px]">
                      <Search className="w-3.5 h-3.5 text-neutral-400 absolute left-2.5 top-1/2 -tranneutral-y-1/2 pointer-events-none" />
                      <input
                        value={secretQuery}
                        onChange={(e) => setSecretQuery(e.target.value)}
                        placeholder="Search name, slug, target..."
                        className="w-full pl-8 pr-2 py-1 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-xs text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                      />
                    </div>

                    <select
                      aria-label="Filter secret type"
                      value={secretTypeFilter}
                      onChange={(e) => setSecretTypeFilter(e.target.value as "all" | SecretType)}
                      className="px-2 py-1 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-xs text-neutral-700 dark:text-neutral-300"
                    >
                      <option value="all">All types</option>
                      <option value="api_key">API only</option>
                      <option value="web_login">Web only</option>
                    </select>

                    {grantTab === "all" && (
                      <select
                        aria-label="Filter grant status"
                        value={grantStateFilter}
                        onChange={(e) =>
                          setGrantStateFilter(e.target.value as "all" | "granted" | "unassigned")
                        }
                        className="px-2 py-1 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-xs text-neutral-700 dark:text-neutral-300"
                      >
                        <option value="all">Any access</option>
                        <option value="granted">Granted</option>
                        <option value="unassigned">Unassigned</option>
                      </select>
                    )}
                  </div>
                </div>

                {/* Bulk Actions Bar */}
                {secrets.length > 0 && (
                  <div className="flex items-center justify-between gap-2 text-[11px] text-neutral-500 dark:text-neutral-400 px-0.5">
                    <span>
                      Showing {filteredModalSecrets.length} of{" "}
                      {grantTab === "granted" ? totalAccessibleForSelected : secrets.length}
                    </span>
                    <div className="inline-flex items-center gap-1.5">
                      {grantableFiltered.length > 0 && (
                        <button
                          type="button"
                          disabled={bulkBusy}
                          onClick={() => void handleBulkGrant()}
                          className="px-2 py-0.5 rounded bg-green-50 hover:bg-green-100 dark:bg-green-500/15 dark:hover:bg-green-500/25 border border-green-200 dark:border-green-500/30 text-green-700 dark:text-green-300 font-medium disabled:opacity-50 cursor-pointer"
                        >
                          Grant shown ({grantableFiltered.length})
                        </button>
                      )}
                      {revocableFiltered.length > 0 && (
                        <button
                          type="button"
                          disabled={bulkBusy}
                          onClick={() => void handleBulkRevoke()}
                          className="px-2 py-0.5 rounded bg-red-50 hover:bg-red-100 dark:bg-red-500/15 dark:hover:bg-red-500/25 border border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-300 font-medium disabled:opacity-50 cursor-pointer"
                        >
                          Revoke shown ({revocableFiltered.length})
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {/* Scrollable Structured Checkbox Table */}
                {secrets.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-neutral-200 dark:border-neutral-800 p-6 text-center text-xs text-neutral-500">
                    No secrets stored yet. Add secrets on the Secrets tab first.
                  </div>
                ) : filteredModalSecrets.length === 0 ? (
                  <div className="rounded-lg border border-neutral-200 dark:border-neutral-800 p-6 text-center text-xs text-neutral-500 space-y-2">
                    <p>
                      {grantTab === "granted" && totalAccessibleForSelected === 0
                        ? "This agent does not have access to any secrets yet."
                        : "No secrets match your filter."}
                    </p>
                    {grantTab === "granted" && (
                      <button
                        type="button"
                        onClick={() => setGrantTab("all")}
                        className="px-3 py-1 rounded-md bg-green-50 hover:bg-green-100 dark:bg-green-500/15 dark:hover:bg-green-500/25 text-green-700 dark:text-green-300 font-medium cursor-pointer"
                      >
                        Browse all {secrets.length} secrets to grant access
                      </button>
                    )}
                  </div>
                ) : (
                  <div className="border border-neutral-200 dark:border-neutral-800 rounded-lg overflow-hidden">
                    <div className="max-h-72 overflow-y-auto">
                      <table className="w-full text-left text-xs border-collapse">
                        <thead className="sticky top-0 z-10 bg-neutral-50 dark:bg-neutral-950 border-b border-neutral-200 dark:border-neutral-800 text-[11px] text-neutral-500 dark:text-neutral-400">
                          <tr>
                            <th className="py-1.5 px-2.5 font-medium w-8"></th>
                            <th className="py-1.5 px-2 font-medium">Secret</th>
                            <th className="py-1.5 px-2 font-medium">Target Site</th>
                            <th className="py-1.5 px-2.5 font-medium text-right">Access</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-neutral-200/70 dark:divide-neutral-800/70">
                          {filteredModalSecrets.map((sec) => {
                            const existing = selectedAgentGrantsBySecret.get(sec.id);
                            const isGranted = Boolean(existing);
                            const primaryTarget = sec.allowedOrigins[0] ?? "";
                            const extraTargets = sec.allowedOrigins.length - 1;

                            return (
                              <tr
                                key={sec.id}
                                onClick={() => {
                                  if (!sec.sharedWithAll) {
                                    void toggleGrant(selectedAgent.id, sec.id, existing);
                                  }
                                }}
                                className={`transition-colors ${
                                  sec.sharedWithAll
                                    ? "bg-teal-50/30 dark:bg-teal-500/5"
                                    : "hover:bg-neutral-50 dark:hover:bg-neutral-800/40 cursor-pointer"
                                }`}
                              >
                                <td className="py-1.5 px-2.5 align-middle">
                                  <input
                                    type="checkbox"
                                    aria-label={`Grant ${sec.name}`}
                                    checked={sec.sharedWithAll || isGranted}
                                    disabled={sec.sharedWithAll}
                                    onChange={() => {
                                      if (!sec.sharedWithAll) {
                                        void toggleGrant(selectedAgent.id, sec.id, existing);
                                      }
                                    }}
                                    onClick={(e) => e.stopPropagation()}
                                    className="rounded border-neutral-300 dark:border-neutral-700 accent-blue-600 dark:accent-blue-300 disabled:opacity-60 cursor-pointer"
                                  />
                                </td>

                                <td className="py-1.5 px-2 align-middle">
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span
                                      className={`inline-flex items-center justify-center w-4 h-4 rounded shrink-0 ${
                                        sec.type === "api_key"
                                          ? "text-green-600 dark:text-green-400"
                                          : "text-blue-600 dark:text-blue-400"
                                      }`}
                                      title={sec.type === "api_key" ? "API Key" : "Web Login"}
                                    >
                                      {sec.type === "api_key" ? (
                                        <KeyRound className="w-3 h-3" />
                                      ) : (
                                        <Globe className="w-3 h-3" />
                                      )}
                                    </span>
                                    <span className="font-medium text-neutral-900 dark:text-neutral-100 truncate">
                                      {sec.name}
                                    </span>
                                    <span className="font-mono text-[10px] text-neutral-400 dark:text-neutral-500 hidden sm:inline truncate">
                                      {sec.slug}
                                    </span>
                                  </div>
                                </td>

                                <td className="py-1.5 px-2 align-middle max-w-[220px]">
                                  <div className="flex items-center gap-1 font-mono text-[11px] text-neutral-500 dark:text-neutral-400">
                                    <span
                                      className="truncate"
                                      title={sec.allowedOrigins.join(", ")}
                                    >
                                      {primaryTarget}
                                    </span>
                                    {extraTargets > 0 && (
                                      <span className="text-[10px] px-1 rounded bg-neutral-100 dark:bg-neutral-800 text-neutral-500 shrink-0">
                                        +{extraTargets}
                                      </span>
                                    )}
                                  </div>
                                </td>

                                <td className="py-1.5 px-2.5 align-middle whitespace-nowrap text-right">
                                  {sec.sharedWithAll ? (
                                    <span
                                      className="inline-flex items-center gap-1 text-[10px] font-medium px-1.5 py-0.5 rounded bg-teal-50 text-teal-700 border border-teal-200 dark:bg-teal-500/15 dark:text-teal-300 dark:border-teal-500/30"
                                      title="Shared with all agents (change in Secrets tab)"
                                    >
                                      <Users className="w-2.5 h-2.5" />
                                      Shared
                                    </span>
                                  ) : isGranted ? (
                                    <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-green-50 text-green-700 border border-green-200 dark:bg-green-500/10 dark:text-green-300 dark:border-green-500/20">
                                      Granted
                                    </span>
                                  ) : (
                                    <span className="text-[10px] text-neutral-400 dark:text-neutral-500">
                                      —
                                    </span>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>

              {error && (
                <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-xs text-red-700 dark:text-red-300">
                  {error}
                </div>
              )}

              {/* Modal Footer */}
              <div className="flex items-center justify-between pt-3 border-t border-neutral-200 dark:border-neutral-800">
                <button
                  type="button"
                  onClick={() => void handleDelete(selectedAgent)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-500/10 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Delete Agent
                </button>
                <button
                  type="button"
                  onClick={closeModals}
                  className="px-4 py-1.5 rounded-lg bg-neutral-100 hover:bg-neutral-200 dark:bg-neutral-800 dark:hover:bg-neutral-700 text-xs font-medium text-neutral-700 dark:text-neutral-200 cursor-pointer"
                >
                  Done
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
