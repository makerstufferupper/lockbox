export type SecretType = "api_key" | "web_login";
export type ApiInjectionMode =
  | "bearer"
  | "basic"
  | "header"
  | "query"
  | "json_body"
  | "placeholder";

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  adminAuthenticated: boolean;
  publicUrl: string;
  proxyPublicUrl: string;
}

export interface ApiKeyPayload {
  value: string;
  username?: string;
  injectionMode: ApiInjectionMode;
  headerName?: string;
  queryParam?: string;
  jsonField?: string;
}

export interface WebLoginPayload {
  username: string;
  password: string;
  totpSecret?: string;
}

export interface SecretMetadata {
  id: string;
  slug: string;
  name: string;
  type: SecretType;
  description: string;
  allowedOrigins: string[];
  allowedPaths: string[];
  allowedMethods: string[];
  injectionMode: ApiInjectionMode | null;
  headerName: string | null;
  queryParam: string | null;
  jsonField: string | null;
  placeholder: string;
  hasTotp: boolean;
  sharedWithAll: boolean;
  allowInsecureTls?: boolean;
  allowHttpPlaceholder?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AgentRecord {
  id: string;
  name: string;
  description: string;
  tokenPrefix: string;
  revoked: boolean;
  canCreateSecrets: boolean;
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface GrantRecord {
  id: string;
  agentId: string;
  secretId: string;
  secretSlug?: string;
  secretName?: string;
  secretType?: SecretType;
  allowedMethods: string[];
  allowedPaths: string[];
  expiresAt: string | null;
  createdAt: string;
}

export interface AuditRecord {
  id: number;
  timestamp: string;
  agentId: string | null;
  agentName: string | null;
  secretId: string | null;
  secretSlug: string | null;
  action: string;
  target: string;
  decision: string;
  statusCode: number | null;
  detail: string | null;
}

export interface CaInfo {
  fingerprintSha256: string;
  publicUrl: string;
  proxyPublicUrl: string;
}

const API_BASE = ((import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_BASE || "").replace(/\/+$/, "");

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    "X-Lockbox-CSRF": "1",
  };
  if (init?.body !== undefined) {
    headers["content-type"] = "application/json";
  }
  const res = await fetch(`${API_BASE}${url}`, {
    credentials: "include",
    ...init,
    headers: {
      ...headers,
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

const enc = (id: string) => encodeURIComponent(id);

export const api = {
  getStatus: () => req<VaultStatus>("/api/vault/status"),
  initVault: (passphrase: string) =>
    req<VaultStatus>("/api/vault/init", {
      method: "POST",
      body: JSON.stringify({ passphrase }),
    }),
  unlockVault: (passphrase: string) =>
    req<VaultStatus>("/api/vault/unlock", {
      method: "POST",
      body: JSON.stringify({ passphrase }),
    }),
  lockVault: () => req<{ ok: boolean }>("/api/vault/lock", { method: "POST", body: "{}" }),
  listSecrets: () => req<{ secrets: SecretMetadata[] }>("/api/secrets"),
  getSecret: (id: string) =>
    req<{ metadata: SecretMetadata; payload: ApiKeyPayload | WebLoginPayload }>(
      `/api/secrets/${enc(id)}`,
    ),
  createSecret: (body: unknown) =>
    req<{ secret: SecretMetadata }>("/api/secrets", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateSecret: (id: string, body: unknown) =>
    req<{ secret: SecretMetadata }>(`/api/secrets/${enc(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  deleteSecret: (id: string) =>
    req<{ ok: boolean }>(`/api/secrets/${enc(id)}`, { method: "DELETE" }),
  getTotp: (id: string) =>
    req<{ code: string; remainingSeconds: number; period: number }>(`/api/secrets/${enc(id)}/totp`),
  listAgents: () => req<{ agents: AgentRecord[] }>("/api/agents"),
  createAgent: (body: { name: string; description?: string; canCreateSecrets?: boolean }) =>
    req<{ agent: AgentRecord; token: string }>("/api/agents", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rotateAgent: (id: string) =>
    req<{ agent: AgentRecord; token: string }>(`/api/agents/${enc(id)}/rotate`, {
      method: "POST",
      body: "{}",
    }),
  revokeAgent: (id: string, revoked: boolean) =>
    req<{ agent: AgentRecord }>(`/api/agents/${enc(id)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ revoked }),
    }),
  setAgentPermissions: (id: string, canCreateSecrets: boolean) =>
    req<{ agent: AgentRecord }>(`/api/agents/${enc(id)}/permissions`, {
      method: "POST",
      body: JSON.stringify({ canCreateSecrets }),
    }),
  deleteAgent: (id: string) =>
    req<{ ok: boolean }>(`/api/agents/${enc(id)}`, { method: "DELETE" }),
  listGrants: () => req<{ grants: GrantRecord[] }>("/api/grants"),
  upsertGrant: (body: {
    agentId: string;
    secretId: string;
    allowedMethods?: string[];
    allowedPaths?: string[];
  }) =>
    req<{ grant: GrantRecord }>("/api/grants", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteGrant: (id: string) =>
    req<{ ok: boolean }>(`/api/grants/${enc(id)}`, { method: "DELETE" }),
  listAudit: (limit = 150) => req<{ entries: AuditRecord[] }>(`/api/audit?limit=${limit}`),
  getCaInfo: () => req<CaInfo>("/api/ca/info"),
};
