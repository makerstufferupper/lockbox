package vault

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/store"
	_ "modernc.org/sqlite"
)

type MigrationSummary struct {
	Secrets   int `json:"secrets"`
	Agents    int `json:"agents"`
	Grants    int `json:"grants"`
	AuditLogs int `json:"auditLogs"`
}

// MigrateV1Database performs a zero-knowledge migration from a Node.js v0.1 SQLite DB
// into a Go v2 SQLite DB. It re-frames AES-256-GCM ciphertexts (appending the GCM auth tag)
// without ever needing the master passphrase or decrypting any secret.
func MigrateV1Database(srcPath, dstPath string) (MigrationSummary, error) {
	srcDSN := fmt.Sprintf("file:%s?mode=ro&immutable=1", srcPath)
	src, err := sql.Open("sqlite", srcDSN)
	if err != nil {
		return MigrationSummary{}, fmt.Errorf("open v1 source db: %w", err)
	}
	defer src.Close()

	dst, err := store.Open(dstPath)
	if err != nil {
		return MigrationSummary{}, fmt.Errorf("open v2 target db: %w", err)
	}
	defer dst.Close()

	// 1. Migrate vault_meta (kdf_params verbatim + canary re-framed to v2)
	var kdfParams, canaryV1 string
	if err := src.QueryRow("SELECT value FROM vault_meta WHERE key = 'kdf_params'").Scan(&kdfParams); err != nil {
		return MigrationSummary{}, fmt.Errorf("read v1 kdf_params: %w", err)
	}
	if err := src.QueryRow("SELECT value FROM vault_meta WHERE key = 'canary'").Scan(&canaryV1); err != nil {
		return MigrationSummary{}, fmt.Errorf("read v1 canary: %w", err)
	}
	canaryV2, err := lcrypto.ConvertV1BlobToV2(canaryV1)
	if err != nil {
		return MigrationSummary{}, fmt.Errorf("convert v1 canary: %w", err)
	}
	canaryV2JSON, _ := json.Marshal(canaryV2)
	if err := dst.SetMeta("kdf_params", kdfParams); err != nil {
		return MigrationSummary{}, err
	}
	if err := dst.SetMeta("canary", string(canaryV2JSON)); err != nil {
		return MigrationSummary{}, err
	}

	var summary MigrationSummary

	// 2. Migrate secrets (re-frame each encrypted envelope without decrypting!)
	secRows, err := src.Query(`
		SELECT id, slug, name, type, description,
		       allowed_origins, allowed_paths, allowed_methods,
		       injection_mode, header_name, query_param, json_field,
		       placeholder, has_totp, shared_with_all, encrypted_payload,
		       created_at, updated_at
		FROM secrets`)
	if err != nil {
		return summary, fmt.Errorf("read v1 secrets: %w", err)
	}
	defer secRows.Close()

	for secRows.Next() {
		var r store.RawSecretRow
		var typ string
		var hasTOTP, shared int
		var envV1 string
		if err := secRows.Scan(
			&r.ID, &r.Slug, &r.Name, &typ, &r.Description,
			&r.AllowedOriginsJSON, &r.AllowedPathsJSON, &r.AllowedMethodsJSON,
			&r.InjectionMode, &r.HeaderName, &r.QueryParam, &r.JSONField,
			&r.Placeholder, &hasTOTP, &shared, &envV1,
			&r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return summary, fmt.Errorf("scan v1 secret: %w", err)
		}
		envV2, err := lcrypto.ConvertV1EnvelopeToV2(envV1)
		if err != nil {
			return summary, fmt.Errorf("convert secret %q envelope: %w", r.Slug, err)
		}
		envV2JSON, _ := json.Marshal(envV2)
		r.Type = store.SecretType(typ)
		r.HasTOTP = hasTOTP != 0
		r.SharedWithAll = shared != 0
		r.AllowInsecureTLS = originsIncludePrivateLAN(r.AllowedOriginsJSON)
		r.AllowHTTPPlaceholder = false
		r.EncryptedPayloadJSON = string(envV2JSON)

		if err := dst.InsertSecret(r); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
				continue
			}
			return summary, fmt.Errorf("insert migrated secret %q: %w", r.Slug, err)
		}
		summary.Secrets++
	}
	if err := secRows.Err(); err != nil {
		return summary, err
	}

	// 3. Migrate agents (token_hash is identical SHA-256 hex, so all existing lbx_* tokens keep working!)
	agRows, err := src.Query(`
		SELECT id, name, description, token_prefix, token_hash,
		       revoked, can_create_secrets, expires_at, created_at, last_used_at
		FROM agents`)
	if err != nil {
		return summary, fmt.Errorf("read v1 agents: %w", err)
	}
	defer agRows.Close()

	for agRows.Next() {
		var a store.RawAgentRow
		var revoked, canCreate int
		if err := agRows.Scan(
			&a.ID, &a.Name, &a.Description, &a.TokenPrefix, &a.TokenHash,
			&revoked, &canCreate, &a.ExpiresAt, &a.CreatedAt, &a.LastUsedAt,
		); err != nil {
			return summary, fmt.Errorf("scan v1 agent: %w", err)
		}
		a.Revoked = revoked != 0
		a.CanCreateSecrets = canCreate != 0
		if err := dst.InsertAgent(a); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
				continue
			}
			return summary, fmt.Errorf("insert migrated agent %q: %w", a.Name, err)
		}
		summary.Agents++
	}
	if err := agRows.Err(); err != nil {
		return summary, err
	}

	// 4. Migrate grants
	grRows, err := src.Query(`
		SELECT id, agent_id, secret_id, allowed_methods, allowed_paths, expires_at, created_at
		FROM grants`)
	if err != nil {
		return summary, fmt.Errorf("read v1 grants: %w", err)
	}
	defer grRows.Close()

	for grRows.Next() {
		var g store.GrantRecord
		var methodsJSON, pathsJSON string
		if err := grRows.Scan(&g.ID, &g.AgentID, &g.SecretID, &methodsJSON, &pathsJSON, &g.ExpiresAt, &g.CreatedAt); err != nil {
			return summary, fmt.Errorf("scan v1 grant: %w", err)
		}
		_ = json.Unmarshal([]byte(methodsJSON), &g.AllowedMethods)
		_ = json.Unmarshal([]byte(pathsJSON), &g.AllowedPaths)
		if g.AllowedMethods == nil {
			g.AllowedMethods = []string{}
		}
		if g.AllowedPaths == nil {
			g.AllowedPaths = []string{}
		}
		if err := dst.UpsertGrant(g); err != nil {
			return summary, fmt.Errorf("upsert migrated grant: %w", err)
		}
		summary.Grants++
	}
	if err := grRows.Err(); err != nil {
		return summary, err
	}

	// 5. Migrate audit_logs (best effort)
	auRows, err := src.Query(`
		SELECT timestamp, agent_id, agent_name, secret_id, secret_slug,
		       action, target, decision, status_code, detail
		FROM audit_logs ORDER BY id ASC`)
	if err == nil {
		defer auRows.Close()
		for auRows.Next() {
			var e store.AuditRecord
			var dec string
			if err := auRows.Scan(
				&e.Timestamp, &e.AgentID, &e.AgentName, &e.SecretID, &e.SecretSlug,
				&e.Action, &e.Target, &dec, &e.StatusCode, &e.Detail,
			); err != nil {
				break
			}
			e.Decision = store.AuditDecision(dec)
			if err := dst.InsertAudit(e); err == nil {
				summary.AuditLogs++
			}
		}
	}

	return summary, nil
}

// originsIncludePrivateLAN enables per-secret AllowInsecureTLS only for migrated LAN/RFC1918
// or .local targets (like pfSense at https://192.168.1.1:8080), keeping strict TLS on public APIs.
func originsIncludePrivateLAN(originsJSON string) bool {
	var origins []string
	if err := json.Unmarshal([]byte(originsJSON), &origins); err != nil {
		return false
	}
	for _, raw := range origins {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") {
			return true
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsPrivate() {
			return true
		}
	}
	return false
}
