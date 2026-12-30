import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Check,
  Clock,
  Copy,
  Eye,
  EyeOff,
  Globe,
  Key,
  KeyRound,
  Plus,
  Search,
  Trash2,
  Users,
  X,
} from "lucide-react";
import {
  api,
  type AgentRecord,
  type ApiInjectionMode,
  type ApiKeyPayload,
  type GrantRecord,
  type SecretMetadata,
  type SecretType,
  type WebLoginPayload,
} from "../api";

interface SecretsTabProps {
  secrets: SecretMetadata[];
  agents: AgentRecord[];
  grants: GrantRecord[];
  showForm: boolean;
  editSecretId: string | null;
  onShowFormChange: (open: boolean) => void;
  onEditSecret: (id: string | null) => void;
  onChanged: () => Promise<void>;
}

export function SecretsTab({
  secrets,
  agents,
  grants,
  showForm,
  editSecretId,
  onShowFormChange,
  onEditSecret,
  onChanged,
}: SecretsTabProps) {
  const isEditing = Boolean(editSecretId);
  const modalOpen = showForm || isEditing;
  const [loadingEdit, setLoadingEdit] = useState(false);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | SecretType>("all");

  const [type, setType] = useState<SecretType>("api_key");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [originsText, setOriginsText] = useState("");
  const [pathsText, setPathsText] = useState("*");
  const [methodsText, setMethodsText] = useState("GET, POST, PUT, PATCH, DELETE");
  const [sharedWithAll, setSharedWithAll] = useState(false);
  const [allowInsecureTls, setAllowInsecureTls] = useState(false);

  // API key fields
  const [apiValue, setApiValue] = useState("");
  const [apiUsername, setApiUsername] = useState("");
  const [injectionMode, setInjectionMode] = useState<ApiInjectionMode>("bearer");
  const [headerName, setHeaderName] = useState("X-API-Key");
  const [queryParam, setQueryParam] = useState("api_key");
  const [jsonField, setJsonField] = useState("password");

  // Web login fields
  const [loginUser, setLoginUser] = useState("");
  const [loginPass, setLoginPass] = useState("");
  const [totpSecret, setTotpSecret] = useState("");

  // Show/hide secret inputs & lazy-decrypt state (M-3: avoid eager plaintext fetch on modal open)
  const [revealSecret, setRevealSecret] = useState(false);
  const [credentialsLoaded, setCredentialsLoaded] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [totpPreview, setTotpPreview] = useState<{ code: string; remainingSeconds: number } | null>(
    null,
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeSecret = useMemo(
    () => (editSecretId ? secrets.find((s) => s.id === editSecretId) ?? null : null),
    [secrets, editSecretId],
  );

  const resetForm = () => {
    setType("api_key");
    setName("");
    setDescription("");
    setOriginsText("");
    setPathsText("*");
    setMethodsText("GET, POST, PUT, PATCH, DELETE");
    setSharedWithAll(false);
    setAllowInsecureTls(false);
    setApiValue("");
    setApiUsername("");
    setInjectionMode("bearer");
    setHeaderName("X-API-Key");
    setQueryParam("api_key");
    setJsonField("password");
    setLoginUser("");
    setLoginPass("");
    setTotpSecret("");
    setRevealSecret(false);
    setCredentialsLoaded(false);
    setTotpPreview(null);
    setError(null);
  };

  useEffect(() => {
    if (!editSecretId) {
      if (showForm) resetForm();
      return;
    }
    const meta = secrets.find((s) => s.id === editSecretId);
    if (!meta) return;
    setRevealSecret(false);
    setCredentialsLoaded(false);
    setTotpPreview(null);
    setError(null);
    setType(meta.type);
    setName(meta.name);
    setDescription(meta.description);
    setOriginsText(meta.allowedOrigins.join(", "));
    setPathsText(meta.allowedPaths.join(", "));
    setMethodsText(meta.allowedMethods.join(", "));
    setSharedWithAll(Boolean(meta.sharedWithAll));
    setAllowInsecureTls(Boolean(meta.allowInsecureTls));
    if (meta.type === "api_key") {
      setInjectionMode(meta.injectionMode || "bearer");
      setHeaderName(meta.headerName || "X-API-Key");
      setQueryParam(meta.queryParam || "api_key");
      setJsonField(meta.jsonField || "password");
      setApiValue("");
      setApiUsername("");
    } else {
      setLoginUser("");
      setLoginPass("");
      setTotpSecret("");
    }
  }, [editSecretId, showForm, secrets]);

  const handleDecryptCredentials = async () => {
    if (!editSecretId) return;
    setLoadingEdit(true);
    setError(null);
    try {
      const { metadata, payload } = await api.getSecret(editSecretId);
      if (metadata.type === "api_key") {
        const p = payload as ApiKeyPayload;
        setApiValue(p.value || "");
        setApiUsername(p.username || "");
        setInjectionMode(p.injectionMode || "bearer");
        setHeaderName(p.headerName || "X-API-Key");
        setQueryParam(p.queryParam || "api_key");
        setJsonField(p.jsonField || "password");
      } else {
        const p = payload as WebLoginPayload;
        setLoginUser(p.username || "");
        setLoginPass(p.password || "");
        setTotpSecret(p.totpSecret || "");
      }
      setCredentialsLoaded(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to decrypt secret");
    } finally {
      setLoadingEdit(false);
    }
  };

  const closeModal = () => {
    resetForm();
    if (isEditing) {
      onEditSecret(null);
    } else {
      onShowFormChange(false);
    }
  };

  // Close modal on Escape key
  useEffect(() => {
    if (!modalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeModal();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  });

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const allowedOrigins = originsText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedPaths = pathsText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedMethods = methodsText
        .split(/[\n,]/)
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean);

      const payload =
        type === "api_key"
          ? {
              value: apiValue,
              username: injectionMode === "basic" ? apiUsername : undefined,
              injectionMode,
              headerName: injectionMode === "header" ? headerName : undefined,
              queryParam: injectionMode === "query" ? queryParam : undefined,
              jsonField: injectionMode === "json_body" ? jsonField : undefined,
            }
          : {
              username: loginUser,
              password: loginPass,
              totpSecret: totpSecret.trim() || undefined,
            };

      if (editSecretId) {
        await api.updateSecret(editSecretId, {
          name,
          description,
          allowedOrigins,
          sharedWithAll,
          allowInsecureTls,
          ...(type === "api_key" ? { allowedPaths, allowedMethods } : {}),
          ...(credentialsLoaded ? { payload } : {}),
        });
      } else {
        await api.createSecret({
          type,
          name,
          description,
          allowedOrigins,
          sharedWithAll,
          allowInsecureTls,
          ...(type === "api_key" ? { allowedPaths, allowedMethods } : {}),
          payload,
        });
      }

      closeModal();
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save secret");
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string, secretName: string) => {
    if (!confirm(`Delete secret "${secretName}" and all its agent grants?`)) return;
    setError(null);
    try {
      await api.deleteSecret(id);
      if (editSecretId === id) {
        closeModal();
      }
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete secret");
    }
  };

  const handleToggleAgentGrant = async (agentId: string, secretId: string, existing?: GrantRecord) => {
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

  const handleTotp = async (id: string) => {
    try {
      const res = await api.getTotp(id);
      setTotpPreview(res);
    } catch {
      // ignore
    }
  };

  const copyPlaceholder = (id: string, placeholder: string) => {
    void navigator.clipboard.writeText(placeholder);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const grantedCountBySecret = useMemo(() => {
    const counts = new Map<string, number>();
    for (const g of grants) {
      counts.set(g.secretId, (counts.get(g.secretId) ?? 0) + 1);
    }
    return counts;
  }, [grants]);

  const filteredSecrets = useMemo(() => {
    const q = query.trim().toLowerCase();
    return secrets.filter((s) => {
      if (typeFilter !== "all" && s.type !== typeFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.slug.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q) ||
        s.allowedOrigins.some((o) => o.toLowerCase().includes(q))
      );
    });
  }, [secrets, query, typeFilter]);

  return (
    <div className="space-y-3">
      {/* Compact toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2.5 flex-wrap">
          <h2 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">Secrets</h2>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-neutral-400 absolute left-2.5 top-1/2 -tranneutral-y-1/2 pointer-events-none" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter name, slug, or site..."
              className="pl-8 pr-2.5 py-1 w-56 rounded-lg bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 text-xs text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
            />
          </div>
          <div className="inline-flex rounded-lg p-0.5 bg-neutral-200/70 dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 text-xs">
            {(
              [
                ["all", `All (${secrets.length})`],
                ["api_key", "API"],
                ["web_login", "Web"],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setTypeFilter(val)}
                className={`px-2 py-0.5 rounded-md font-medium transition cursor-pointer ${
                  typeFilter === val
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
          onClick={() => onShowFormChange(true)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 dark:bg-blue-300 dark:hover:bg-blue-200 text-white dark:text-blue-950 font-semibold text-xs transition cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Secret
        </button>
      </div>

      {!modalOpen && error && (
        <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* High-density scannable list — click any row to view/edit in modal */}
      {secrets.length === 0 ? (
        <div className="bg-white/80 dark:bg-neutral-900/60 border border-neutral-200 dark:border-neutral-800 border-dashed rounded-xl p-8 text-center text-sm text-neutral-500 dark:text-neutral-400">
          No secrets stored yet. Click <strong>Add Secret</strong> to add your first API key or Web UI login.
        </div>
      ) : filteredSecrets.length === 0 ? (
        <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-6 text-center text-xs text-neutral-500 dark:text-neutral-400">
          No secrets match your filter.
        </div>
      ) : (
        <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl overflow-hidden shadow-xs dark:shadow-none">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-neutral-50 dark:bg-neutral-950/60 border-b border-neutral-200 dark:border-neutral-800 text-neutral-500 dark:text-neutral-400">
                <tr>
                  <th className="py-1.5 px-3 font-medium">Secret</th>
                  <th className="py-1.5 px-3 font-medium">Target</th>
                  <th className="py-1.5 px-3 font-medium">Access</th>
                  <th className="py-1.5 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-200/70 dark:divide-neutral-800/70">
                {filteredSecrets.map((s) => {
                  const count = grantedCountBySecret.get(s.id) ?? 0;
                  const primaryTarget = s.allowedOrigins[0] ?? "";
                  const extraTargets = s.allowedOrigins.length - 1;
                  return (
                    <tr
                      key={s.id}
                      onClick={() => onEditSecret(s.id)}
                      className="hover:bg-neutral-50 dark:hover:bg-neutral-800/40 transition-colors cursor-pointer group"
                    >
                      <td className="py-1.5 px-3 align-middle">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className={`inline-flex items-center justify-center w-5 h-5 rounded shrink-0 border ${
                              s.type === "api_key"
                                ? "bg-green-50 text-green-700 border-green-200 dark:bg-green-500/10 dark:text-green-300 dark:border-green-500/20"
                                : "bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-500/10 dark:text-blue-300 dark:border-blue-500/20"
                            }`}
                            title={s.type === "api_key" ? `API Key (${s.injectionMode})` : "Web UI Login"}
                          >
                            {s.type === "api_key" ? (
                              <KeyRound className="w-3 h-3" />
                            ) : (
                              <Globe className="w-3 h-3" />
                            )}
                          </span>
                          <span className="font-medium text-neutral-900 dark:text-neutral-100 group-hover:text-blue-700 dark:group-hover:text-blue-300 truncate">
                            {s.name}
                          </span>
                          <span className="font-mono text-[11px] text-neutral-400 dark:text-neutral-500 hidden sm:inline truncate">
                            {s.slug}
                          </span>
                          {s.hasTotp && (
                            <span className="text-[10px] font-semibold px-1 py-0.2 rounded bg-amber-50 text-amber-700 border border-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:border-amber-500/25 shrink-0">
                              2FA
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-1.5 px-3 align-middle max-w-[280px]">
                        <div className="flex items-center gap-1.5 font-mono text-[11px] text-neutral-600 dark:text-neutral-400">
                          <span className="truncate" title={s.allowedOrigins.join(", ")}>
                            {primaryTarget}
                          </span>
                          {extraTargets > 0 && (
                            <span className="text-[10px] px-1 rounded bg-neutral-100 dark:bg-neutral-800 text-neutral-500 shrink-0">
                              +{extraTargets}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-1.5 px-3 align-middle whitespace-nowrap">
                        {s.sharedWithAll ? (
                          <span className="inline-flex items-center gap-1 text-[11px] font-medium px-1.5 py-0.5 rounded bg-teal-50 text-teal-700 border border-teal-200 dark:bg-teal-500/15 dark:text-teal-300 dark:border-teal-500/30">
                            <Users className="w-3 h-3" />
                            All Agents
                          </span>
                        ) : count > 0 ? (
                          <span className="inline-flex items-center gap-1 text-[11px] font-medium px-1.5 py-0.5 rounded bg-green-50 text-green-700 border border-green-200 dark:bg-green-500/10 dark:text-green-300 dark:border-green-500/20">
                            {count} {count === 1 ? "agent" : "agents"}
                          </span>
                        ) : (
                          <span className="text-[11px] text-neutral-400 dark:text-neutral-500">
                            None
                          </span>
                        )}
                      </td>

                      <td
                        className="py-1.5 px-3 align-middle whitespace-nowrap text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => copyPlaceholder(s.id, s.placeholder)}
                            className="p-1 rounded text-neutral-400 hover:text-neutral-800 dark:hover:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition cursor-pointer"
                            title={`Copy ${s.placeholder}`}
                          >
                            {copiedId === s.id ? (
                              <Check className="w-3.5 h-3.5 text-green-600 dark:text-green-400" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDelete(s.id, s.name)}
                            className="p-1 rounded text-neutral-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-500/10 transition cursor-pointer"
                            title="Delete secret"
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

      {/* Secret Detail / Create / Edit Modal */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-neutral-950/60 backdrop-blur-xs p-4 overflow-y-auto"
          onClick={closeModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={isEditing ? "Secret Details" : "Add Secret"}
            className="w-full max-w-2xl bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl shadow-2xl overflow-hidden my-auto"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal header */}
            <div className="px-5 py-3.5 border-b border-neutral-200 dark:border-neutral-800 flex items-center justify-between gap-3 bg-neutral-50/70 dark:bg-neutral-950/40">
              <div className="flex items-center gap-2 min-w-0 flex-wrap">
                <h3 className="text-sm font-semibold text-neutral-900 dark:text-neutral-100 truncate">
                  {isEditing ? name || "Secret Details" : "Add New Secret"}
                </h3>
                {activeSecret && (
                  <>
                    <button
                      type="button"
                      onClick={() => copyPlaceholder(activeSecret.id, activeSecret.placeholder)}
                      className="inline-flex items-center gap-1 font-mono text-[11px] px-2 py-0.5 rounded bg-neutral-200/80 hover:bg-neutral-200 dark:bg-neutral-800 dark:hover:bg-neutral-700 text-neutral-700 dark:text-neutral-300 cursor-pointer"
                      title="Copy placeholder"
                    >
                      {copiedId === activeSecret.id ? (
                        <Check className="w-3 h-3 text-green-600 dark:text-green-400" />
                      ) : (
                        <Copy className="w-3 h-3 opacity-70" />
                      )}
                      {copiedId === activeSecret.id ? "Copied" : activeSecret.placeholder}
                    </button>
                    {activeSecret.hasTotp && (
                      <button
                        type="button"
                        onClick={() => void handleTotp(activeSecret.id)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-50 hover:bg-amber-100 dark:bg-neutral-800 dark:hover:bg-neutral-700 border border-amber-200 dark:border-neutral-700 text-[11px] text-amber-800 dark:text-amber-300 font-mono cursor-pointer"
                      >
                        <Clock className="w-3 h-3" />
                        {totpPreview
                          ? `${totpPreview.code} (${totpPreview.remainingSeconds}s)`
                          : "Preview TOTP"}
                      </button>
                    )}
                  </>
                )}
                {loadingEdit && (
                  <span className="text-xs text-neutral-500 dark:text-neutral-400">Decrypting...</span>
                )}
              </div>
              <button
                type="button"
                onClick={closeModal}
                className="p-1 rounded-lg text-neutral-500 hover:text-neutral-900 dark:text-neutral-400 dark:hover:text-neutral-100 hover:bg-neutral-200/70 dark:hover:bg-neutral-800 cursor-pointer"
                aria-label="Close"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal body / form */}
            <form onSubmit={(e) => void handleSubmit(e)} className="p-5 space-y-4 max-h-[82vh] overflow-y-auto">
              {!isEditing && (
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setType("api_key")}
                    className={`flex-1 py-2 rounded-lg text-xs font-medium border transition cursor-pointer flex items-center justify-center gap-2 ${
                      type === "api_key"
                        ? "bg-green-50 border-green-300 text-green-800 dark:bg-green-500/15 dark:border-green-500/40 dark:text-green-300"
                        : "bg-neutral-50 border-neutral-200 text-neutral-600 hover:text-neutral-900 dark:bg-neutral-950 dark:border-neutral-800 dark:text-neutral-400 dark:hover:text-neutral-200"
                    }`}
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    API Key / Token
                  </button>
                  <button
                    type="button"
                    onClick={() => setType("web_login")}
                    className={`flex-1 py-2 rounded-lg text-xs font-medium border transition cursor-pointer flex items-center justify-center gap-2 ${
                      type === "web_login"
                        ? "bg-blue-50 border-blue-300 text-blue-800 dark:bg-blue-500/15 dark:border-blue-500/40 dark:text-blue-300"
                        : "bg-neutral-50 border-neutral-200 text-neutral-600 hover:text-neutral-900 dark:bg-neutral-950 dark:border-neutral-800 dark:text-neutral-400 dark:hover:text-neutral-200"
                    }`}
                  >
                    <Globe className="w-3.5 h-3.5" />
                    Web UI Login (Browser Broker)
                  </button>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                    Name
                  </label>
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder={type === "api_key" ? "GitHub API Token" : "Homebridge Web UI"}
                    required
                    className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                    Description (visible to granted agents)
                  </label>
                  <input
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Used to check accessories / status"
                    className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                  Target Site / Allowed Base URLs
                </label>
                <input
                  value={originsText}
                  onChange={(e) => setOriginsText(e.target.value)}
                  placeholder={
                    type === "api_key"
                      ? "https://api.github.com, http://192.168.1.50:8581"
                      : "https://192.168.1.1:8080"
                  }
                  required
                  className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                />
                <p className="text-[11px] text-neutral-500 mt-1">
                  Where this credential is allowed to be used (scheme://host:port, comma-separated). Lockbox refuses to send it anywhere else.
                </p>
              </div>

              {type === "api_key" ? (
                <>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                        Injection Mode
                      </label>
                      <select
                        value={injectionMode}
                        onChange={(e) => setInjectionMode(e.target.value as ApiInjectionMode)}
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                      >
                        <option value="bearer">Authorization: Bearer &lt;key&gt;</option>
                        <option value="header">Custom Header (e.g. X-API-Key)</option>
                        <option value="basic">HTTP Basic Auth</option>
                        <option value="query">URL Query Parameter</option>
                        <option value="json_body">JSON Body Field</option>
                        <option value="placeholder">Placeholder Only (vault://slug)</option>
                      </select>
                    </div>

                    {injectionMode === "header" && (
                      <div>
                        <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                          Header Name
                        </label>
                        <input
                          value={headerName}
                          onChange={(e) => setHeaderName(e.target.value)}
                          className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono"
                        />
                      </div>
                    )}

                    {injectionMode === "basic" && (
                      <div>
                        <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                          Basic Auth Username
                        </label>
                        <input
                          value={apiUsername}
                          onChange={(e) => setApiUsername(e.target.value)}
                          className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100"
                        />
                      </div>
                    )}

                    {injectionMode === "query" && (
                      <div>
                        <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                          Query Parameter Name
                        </label>
                        <input
                          value={queryParam}
                          onChange={(e) => setQueryParam(e.target.value)}
                          className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono"
                        />
                      </div>
                    )}

                    {injectionMode === "json_body" && (
                      <div>
                        <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                          JSON Field Path (dot notation)
                        </label>
                        <input
                          value={jsonField}
                          onChange={(e) => setJsonField(e.target.value)}
                          placeholder="password"
                          className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono"
                        />
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300">
                        Secret Value / API Key
                      </label>
                      {isEditing && !credentialsLoaded ? null : (
                        <button
                          type="button"
                          onClick={() => setRevealSecret((v) => !v)}
                          className="inline-flex items-center gap-1 text-[11px] text-neutral-500 hover:text-neutral-800 dark:text-neutral-400 dark:hover:text-neutral-200 cursor-pointer"
                        >
                          {revealSecret ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                          {revealSecret ? "Hide" : "Show"}
                        </button>
                      )}
                    </div>
                    {isEditing && !credentialsLoaded ? (
                      <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800">
                        <span className="text-xs text-neutral-500 dark:text-neutral-400">
                          Encrypted at rest (not fetched until requested)
                        </span>
                        <button
                          type="button"
                          disabled={loadingEdit}
                          onClick={() => void handleDecryptCredentials()}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-blue-50 hover:bg-blue-100 dark:bg-blue-300/15 dark:hover:bg-blue-300/25 border border-blue-200 dark:border-blue-300/30 text-[11px] font-medium text-blue-700 dark:text-blue-300 cursor-pointer shrink-0"
                        >
                          <Eye className="w-3 h-3" />
                          {loadingEdit ? "Decrypting..." : "Decrypt & Edit Value"}
                        </button>
                      </div>
                    ) : (
                      <input
                        type={revealSecret ? "text" : "password"}
                        value={apiValue}
                        onChange={(e) => setApiValue(e.target.value)}
                        placeholder="Paste API key or token"
                        required
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
                      />
                    )}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                        Allowed URL Paths (glob)
                      </label>
                      <input
                        value={pathsText}
                        onChange={(e) => setPathsText(e.target.value)}
                        placeholder="*, /api/*"
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                        Allowed HTTP Methods
                      </label>
                      <input
                        value={methodsText}
                        onChange={(e) => setMethodsText(e.target.value)}
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono"
                      />
                    </div>
                  </div>
                </>
              ) : isEditing && !credentialsLoaded ? (
                <div className="flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800">
                  <span className="text-xs text-neutral-500 dark:text-neutral-400">
                    Login credentials are encrypted at rest (not decrypted until requested)
                  </span>
                  <button
                    type="button"
                    disabled={loadingEdit}
                    onClick={() => void handleDecryptCredentials()}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-blue-50 hover:bg-blue-100 dark:bg-blue-300/15 dark:hover:bg-blue-300/25 border border-blue-200 dark:border-blue-300/30 text-[11px] font-medium text-blue-700 dark:text-blue-300 cursor-pointer shrink-0"
                  >
                    <Eye className="w-3 h-3" />
                    {loadingEdit ? "Decrypting..." : "Decrypt & Edit Credentials"}
                  </button>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={() => setRevealSecret((v) => !v)}
                      className="inline-flex items-center gap-1 text-[11px] text-neutral-500 hover:text-neutral-800 dark:text-neutral-400 dark:hover:text-neutral-200 cursor-pointer"
                    >
                      {revealSecret ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                      {revealSecret ? "Hide credentials" : "Show credentials"}
                    </button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                        Username / Email
                      </label>
                      <input
                        value={loginUser}
                        onChange={(e) => setLoginUser(e.target.value)}
                        placeholder="admin"
                        required
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                        Password
                      </label>
                      <input
                        type={revealSecret ? "text" : "password"}
                        value={loginPass}
                        onChange={(e) => setLoginPass(e.target.value)}
                        required
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-1">
                        TOTP Seed (optional)
                      </label>
                      <input
                        type={revealSecret ? "text" : "password"}
                        value={totpSecret}
                        onChange={(e) => setTotpSecret(e.target.value)}
                        placeholder="JBSWY3DPEHPK3PXP"
                        className="w-full px-3 py-1.5 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-sm text-neutral-900 dark:text-neutral-100 font-mono"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* Access & per-agent grants inside the modal */}
              <div className="pt-2 border-t border-neutral-200 dark:border-neutral-800 space-y-2.5">
                <label className="flex items-center gap-2 text-xs text-neutral-700 dark:text-neutral-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={sharedWithAll}
                    onChange={(e) => setSharedWithAll(e.target.checked)}
                    className="rounded border-neutral-300 dark:border-neutral-700 bg-white dark:bg-neutral-950 accent-blue-600 dark:accent-blue-300"
                  />
                  <span>
                    <strong className="text-neutral-900 dark:text-neutral-100">
                      Accessible to all agents
                    </strong>{" "}
                    <span className="text-neutral-500 dark:text-neutral-400">
                      (present and future)
                    </span>
                  </span>
                </label>

                <label className="flex items-center gap-2 text-xs text-neutral-700 dark:text-neutral-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={allowInsecureTls}
                    onChange={(e) => setAllowInsecureTls(e.target.checked)}
                    className="rounded border-neutral-300 dark:border-neutral-700 bg-white dark:bg-neutral-950 accent-blue-600 dark:accent-blue-300"
                  />
                  <span>
                    <strong className="text-neutral-900 dark:text-neutral-100">
                      Allow self-signed TLS certificate
                    </strong>{" "}
                    <span className="text-neutral-500 dark:text-neutral-400">
                      (for LAN devices like pfSense / Homebridge; strict TLS stays on for all other targets)
                    </span>
                  </span>
                </label>

                {isEditing && editSecretId && !sharedWithAll && agents.length > 0 && (
                  <div>
                    <p className="text-[11px] font-medium text-neutral-500 dark:text-neutral-400 mb-1.5">
                      Agent Access (click to toggle immediately)
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {agents.map((ag) => {
                        const existing = grants.find(
                          (g) => g.agentId === ag.id && g.secretId === editSecretId,
                        );
                        return (
                          <button
                            key={ag.id}
                            type="button"
                            onClick={() =>
                              void handleToggleAgentGrant(ag.id, editSecretId, existing)
                            }
                            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium border transition cursor-pointer ${
                              existing
                                ? "bg-green-50 border-green-300 text-green-800 dark:bg-green-500/15 dark:border-green-500/40 dark:text-green-300"
                                : "bg-neutral-50 border-neutral-200 text-neutral-600 hover:border-neutral-300 hover:text-neutral-900 dark:bg-neutral-950 dark:border-neutral-800 dark:text-neutral-400 dark:hover:border-neutral-700 dark:hover:text-neutral-200"
                            }`}
                          >
                            <Key className="w-3 h-3" />
                            {ag.name}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {error && (
                <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-xs text-red-700 dark:text-red-300">
                  {error}
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-3 border-t border-neutral-200 dark:border-neutral-800">
                <div>
                  {isEditing && editSecretId && (
                    <button
                      type="button"
                      onClick={() => void handleDelete(editSecretId, name || "this secret")}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-500/10 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Delete
                    </button>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={closeModal}
                    className="px-3.5 py-1.5 rounded-lg bg-neutral-100 hover:bg-neutral-200 dark:bg-neutral-800 dark:hover:bg-neutral-700 text-xs font-medium text-neutral-700 dark:text-neutral-200 cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={busy || loadingEdit}
                    className="px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 dark:bg-blue-300 dark:hover:bg-blue-200 disabled:opacity-50 text-white dark:text-blue-950 font-semibold text-xs cursor-pointer"
                  >
                    {busy ? "Encrypting..." : isEditing ? "Save Changes" : "Save Secret"}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
