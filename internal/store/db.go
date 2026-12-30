package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

type DB struct {
	sql *sql.DB
}

func Open(dbPath string) (*DB, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", dbPath)
	}
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single writer pool avoids SQLITE_BUSY under concurrent goroutines.
	conn.SetMaxOpenConns(1)

	if _, err := conn.Exec("PRAGMA foreign_keys = ON;"); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("enable foreign keys: %w", err)
	}

	db := &DB{sql: conn}
	if err := db.migrate(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if dbPath != ":memory:" {
		_ = os.Chmod(dbPath, 0o600)
	}
	return db, nil
}

func (d *DB) Close() error {
	return d.sql.Close()
}

func (d *DB) migrate() error {
	const schema = `
	CREATE TABLE IF NOT EXISTS vault_meta (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS secrets (
		id TEXT PRIMARY KEY,
		slug TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL,
		type TEXT NOT NULL CHECK (type IN ('api_key', 'web_login')),
		description TEXT NOT NULL DEFAULT '',
		allowed_origins TEXT NOT NULL DEFAULT '[]',
		allowed_paths TEXT NOT NULL DEFAULT '["*"]',
		allowed_methods TEXT NOT NULL DEFAULT '["GET","POST","PUT","PATCH","DELETE"]',
		injection_mode TEXT,
		header_name TEXT,
		query_param TEXT,
		json_field TEXT,
		placeholder TEXT NOT NULL UNIQUE,
		has_totp INTEGER NOT NULL DEFAULT 0,
		shared_with_all INTEGER NOT NULL DEFAULT 0,
		allow_insecure_tls INTEGER NOT NULL DEFAULT 0,
		allow_http_placeholder INTEGER NOT NULL DEFAULT 0,
		encrypted_payload TEXT NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS agents (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		description TEXT NOT NULL DEFAULT '',
		token_prefix TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		revoked INTEGER NOT NULL DEFAULT 0,
		can_create_secrets INTEGER NOT NULL DEFAULT 0,
		expires_at TEXT,
		created_at TEXT NOT NULL,
		last_used_at TEXT
	);

	CREATE TABLE IF NOT EXISTS grants (
		id TEXT PRIMARY KEY,
		agent_id TEXT NOT NULL,
		secret_id TEXT NOT NULL,
		allowed_methods TEXT NOT NULL DEFAULT '[]',
		allowed_paths TEXT NOT NULL DEFAULT '[]',
		expires_at TEXT,
		created_at TEXT NOT NULL,
		UNIQUE(agent_id, secret_id),
		FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE,
		FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp TEXT NOT NULL,
		agent_id TEXT,
		agent_name TEXT,
		secret_id TEXT,
		secret_slug TEXT,
		action TEXT NOT NULL,
		target TEXT NOT NULL,
		decision TEXT NOT NULL,
		status_code INTEGER,
		detail TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_grants_agent ON grants(agent_id);
	CREATE INDEX IF NOT EXISTS idx_grants_secret ON grants(secret_id);
	`
	if _, err := d.sql.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

// ---- Meta ----

func (d *DB) GetMeta(key string) (string, bool, error) {
	var val string
	err := d.sql.QueryRow("SELECT value FROM vault_meta WHERE key = ?", key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (d *DB) SetMeta(key, value string) error {
	_, err := d.sql.Exec(
		"INSERT INTO vault_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		key, value,
	)
	return err
}

// ---- Secrets ----

func (d *DB) InsertSecret(row RawSecretRow) error {
	_, err := d.sql.Exec(`
		INSERT INTO secrets (
			id, slug, name, type, description,
			allowed_origins, allowed_paths, allowed_methods,
			injection_mode, header_name, query_param, json_field,
			placeholder, has_totp, shared_with_all, allow_insecure_tls, allow_http_placeholder,
			encrypted_payload, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.ID, row.Slug, row.Name, string(row.Type), row.Description,
		row.AllowedOriginsJSON, row.AllowedPathsJSON, row.AllowedMethodsJSON,
		row.InjectionMode, row.HeaderName, row.QueryParam, row.JSONField,
		row.Placeholder, boolInt(row.HasTOTP), boolInt(row.SharedWithAll),
		boolInt(row.AllowInsecureTLS), boolInt(row.AllowHTTPPlaceholder),
		row.EncryptedPayloadJSON, row.CreatedAt, row.UpdatedAt,
	)
	return err
}

func (d *DB) UpdateSecret(row RawSecretRow) error {
	_, err := d.sql.Exec(`
		UPDATE secrets SET
			slug = ?, name = ?, type = ?, description = ?,
			allowed_origins = ?, allowed_paths = ?, allowed_methods = ?,
			injection_mode = ?, header_name = ?, query_param = ?, json_field = ?,
			placeholder = ?, has_totp = ?, shared_with_all = ?,
			allow_insecure_tls = ?, allow_http_placeholder = ?,
			encrypted_payload = ?, updated_at = ?
		WHERE id = ?`,
		row.Slug, row.Name, string(row.Type), row.Description,
		row.AllowedOriginsJSON, row.AllowedPathsJSON, row.AllowedMethodsJSON,
		row.InjectionMode, row.HeaderName, row.QueryParam, row.JSONField,
		row.Placeholder, boolInt(row.HasTOTP), boolInt(row.SharedWithAll),
		boolInt(row.AllowInsecureTLS), boolInt(row.AllowHTTPPlaceholder),
		row.EncryptedPayloadJSON, row.UpdatedAt, row.ID,
	)
	return err
}

func (d *DB) DeleteSecret(id string) (bool, error) {
	res, err := d.sql.Exec("DELETE FROM secrets WHERE id = ?", id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

const selectSecretCols = `
	id, slug, name, type, description,
	allowed_origins, allowed_paths, allowed_methods,
	injection_mode, header_name, query_param, json_field,
	placeholder, has_totp, shared_with_all, allow_insecure_tls, allow_http_placeholder,
	encrypted_payload, created_at, updated_at`

func scanSecretRow(scanner interface{ Scan(dest ...any) error }) (*RawSecretRow, error) {
	var r RawSecretRow
	var typ string
	var hasTOTP, shared, insecureTLS, allowHTTP int
	err := scanner.Scan(
		&r.ID, &r.Slug, &r.Name, &typ, &r.Description,
		&r.AllowedOriginsJSON, &r.AllowedPathsJSON, &r.AllowedMethodsJSON,
		&r.InjectionMode, &r.HeaderName, &r.QueryParam, &r.JSONField,
		&r.Placeholder, &hasTOTP, &shared, &insecureTLS, &allowHTTP,
		&r.EncryptedPayloadJSON, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Type = SecretType(typ)
	r.HasTOTP = hasTOTP != 0
	r.SharedWithAll = shared != 0
	r.AllowInsecureTLS = insecureTLS != 0
	r.AllowHTTPPlaceholder = allowHTTP != 0
	return &r, nil
}

func (d *DB) GetSecretByID(id string) (*RawSecretRow, error) {
	return scanSecretRow(d.sql.QueryRow("SELECT "+selectSecretCols+" FROM secrets WHERE id = ?", id))
}

func (d *DB) GetSecretBySlug(slug string) (*RawSecretRow, error) {
	return scanSecretRow(d.sql.QueryRow("SELECT "+selectSecretCols+" FROM secrets WHERE slug = ?", slug))
}

func (d *DB) ListSecrets() ([]RawSecretRow, error) {
	rows, err := d.sql.Query("SELECT " + selectSecretCols + " FROM secrets ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RawSecretRow
	for rows.Next() {
		r, err := scanSecretRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func RowToSecretMetadata(r RawSecretRow) SecretMetadata {
	var origins, paths, methods []string
	_ = json.Unmarshal([]byte(r.AllowedOriginsJSON), &origins)
	_ = json.Unmarshal([]byte(r.AllowedPathsJSON), &paths)
	_ = json.Unmarshal([]byte(r.AllowedMethodsJSON), &methods)
	if origins == nil {
		origins = []string{}
	}
	if paths == nil {
		paths = []string{}
	}
	if methods == nil {
		methods = []string{}
	}
	var mode *APIInjectionMode
	if r.InjectionMode != nil {
		m := APIInjectionMode(*r.InjectionMode)
		mode = &m
	}
	return SecretMetadata{
		ID:                   r.ID,
		Slug:                 r.Slug,
		Name:                 r.Name,
		Type:                 r.Type,
		Description:          r.Description,
		AllowedOrigins:       origins,
		AllowedPaths:         paths,
		AllowedMethods:       methods,
		InjectionMode:        mode,
		HeaderName:           r.HeaderName,
		QueryParam:           r.QueryParam,
		JSONField:            r.JSONField,
		Placeholder:          r.Placeholder,
		HasTOTP:              r.HasTOTP,
		SharedWithAll:        r.SharedWithAll,
		AllowInsecureTLS:     r.AllowInsecureTLS,
		AllowHTTPPlaceholder: r.AllowHTTPPlaceholder,
		CreatedAt:            r.CreatedAt,
		UpdatedAt:            r.UpdatedAt,
	}
}

// ---- Agents ----

func (d *DB) InsertAgent(row RawAgentRow) error {
	_, err := d.sql.Exec(`
		INSERT INTO agents (
			id, name, description, token_prefix, token_hash, revoked, can_create_secrets, expires_at, created_at, last_used_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.ID, row.Name, row.Description, row.TokenPrefix, row.TokenHash,
		boolInt(row.Revoked), boolInt(row.CanCreateSecrets), row.ExpiresAt, row.CreatedAt, row.LastUsedAt,
	)
	return err
}

func scanAgentRow(scanner interface{ Scan(dest ...any) error }) (*RawAgentRow, error) {
	var r RawAgentRow
	var revoked, canCreate int
	err := scanner.Scan(
		&r.ID, &r.Name, &r.Description, &r.TokenPrefix, &r.TokenHash,
		&revoked, &canCreate, &r.ExpiresAt, &r.CreatedAt, &r.LastUsedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Revoked = revoked != 0
	r.CanCreateSecrets = canCreate != 0
	return &r, nil
}

const selectAgentCols = `id, name, description, token_prefix, token_hash, revoked, can_create_secrets, expires_at, created_at, last_used_at`

func (d *DB) GetAgentByID(id string) (*RawAgentRow, error) {
	return scanAgentRow(d.sql.QueryRow("SELECT "+selectAgentCols+" FROM agents WHERE id = ?", id))
}

func (d *DB) GetAgentByName(name string) (*RawAgentRow, error) {
	return scanAgentRow(d.sql.QueryRow("SELECT "+selectAgentCols+" FROM agents WHERE name = ?", name))
}

func (d *DB) GetAgentByTokenHash(tokenHash string) (*RawAgentRow, error) {
	return scanAgentRow(d.sql.QueryRow("SELECT "+selectAgentCols+" FROM agents WHERE token_hash = ?", tokenHash))
}

func (d *DB) ListAgents() ([]RawAgentRow, error) {
	rows, err := d.sql.Query("SELECT " + selectAgentCols + " FROM agents ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RawAgentRow
	for rows.Next() {
		r, err := scanAgentRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (d *DB) UpdateAgentToken(id, tokenPrefix, tokenHash string) (bool, error) {
	res, err := d.sql.Exec(
		"UPDATE agents SET token_prefix = ?, token_hash = ?, revoked = 0 WHERE id = ?",
		tokenPrefix, tokenHash, id,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) SetAgentRevoked(id string, revoked bool) (bool, error) {
	res, err := d.sql.Exec("UPDATE agents SET revoked = ? WHERE id = ?", boolInt(revoked), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) SetAgentCanCreateSecrets(id string, canCreate bool) (bool, error) {
	res, err := d.sql.Exec("UPDATE agents SET can_create_secrets = ? WHERE id = ?", boolInt(canCreate), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) TouchAgentLastUsed(id, timestamp string) error {
	_, err := d.sql.Exec("UPDATE agents SET last_used_at = ? WHERE id = ?", timestamp, id)
	return err
}

func (d *DB) DeleteAgent(id string) (bool, error) {
	res, err := d.sql.Exec("DELETE FROM agents WHERE id = ?", id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ---- Grants ----

func (d *DB) UpsertGrant(g GrantRecord) error {
	methodsJSON, _ := json.Marshal(g.AllowedMethods)
	pathsJSON, _ := json.Marshal(g.AllowedPaths)
	_, err := d.sql.Exec(`
		INSERT INTO grants (id, agent_id, secret_id, allowed_methods, allowed_paths, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(agent_id, secret_id) DO UPDATE SET
			allowed_methods = excluded.allowed_methods,
			allowed_paths = excluded.allowed_paths,
			expires_at = excluded.expires_at`,
		g.ID, g.AgentID, g.SecretID, string(methodsJSON), string(pathsJSON), g.ExpiresAt, g.CreatedAt,
	)
	return err
}

func (d *DB) DeleteGrant(id string) (bool, error) {
	res, err := d.sql.Exec("DELETE FROM grants WHERE id = ?", id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) GetGrant(agentID, secretID string) (*GrantRecord, error) {
	var g GrantRecord
	var methodsJSON, pathsJSON string
	err := d.sql.QueryRow(`
		SELECT id, agent_id, secret_id, allowed_methods, allowed_paths, expires_at, created_at
		FROM grants WHERE agent_id = ? AND secret_id = ?`, agentID, secretID).
		Scan(&g.ID, &g.AgentID, &g.SecretID, &methodsJSON, &pathsJSON, &g.ExpiresAt, &g.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(methodsJSON), &g.AllowedMethods)
	_ = json.Unmarshal([]byte(pathsJSON), &g.AllowedPaths)
	if g.AllowedMethods == nil {
		g.AllowedMethods = []string{}
	}
	if g.AllowedPaths == nil {
		g.AllowedPaths = []string{}
	}
	return &g, nil
}

func (d *DB) ListGrantsForAgent(agentID string) ([]GrantRecord, error) {
	rows, err := d.sql.Query(`
		SELECT g.id, g.agent_id, g.secret_id, g.allowed_methods, g.allowed_paths, g.expires_at, g.created_at,
		       s.slug, s.name, s.type
		FROM grants g
		JOIN secrets s ON s.id = g.secret_id
		WHERE g.agent_id = ?
		ORDER BY g.created_at DESC`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

func (d *DB) ListAllGrants() ([]GrantRecord, error) {
	rows, err := d.sql.Query(`
		SELECT g.id, g.agent_id, g.secret_id, g.allowed_methods, g.allowed_paths, g.expires_at, g.created_at,
		       s.slug, s.name, s.type
		FROM grants g
		JOIN secrets s ON s.id = g.secret_id
		ORDER BY g.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

func scanGrantRows(rows *sql.Rows) ([]GrantRecord, error) {
	var out []GrantRecord
	for rows.Next() {
		var g GrantRecord
		var methodsJSON, pathsJSON, typ string
		if err := rows.Scan(
			&g.ID, &g.AgentID, &g.SecretID, &methodsJSON, &pathsJSON, &g.ExpiresAt, &g.CreatedAt,
			&g.SecretSlug, &g.SecretName, &typ,
		); err != nil {
			return nil, err
		}
		st := SecretType(typ)
		g.SecretType = &st
		_ = json.Unmarshal([]byte(methodsJSON), &g.AllowedMethods)
		_ = json.Unmarshal([]byte(pathsJSON), &g.AllowedPaths)
		if g.AllowedMethods == nil {
			g.AllowedMethods = []string{}
		}
		if g.AllowedPaths == nil {
			g.AllowedPaths = []string{}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ---- Audit ----

func (d *DB) InsertAudit(entry AuditRecord) error {
	_, err := d.sql.Exec(`
		INSERT INTO audit_logs (
			timestamp, agent_id, agent_name, secret_id, secret_slug,
			action, target, decision, status_code, detail
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Timestamp, entry.AgentID, entry.AgentName, entry.SecretID, entry.SecretSlug,
		entry.Action, entry.Target, string(entry.Decision), entry.StatusCode, entry.Detail,
	)
	return err
}

func (d *DB) ListAudit(limit int, agentID string) ([]AuditRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var (
		rows *sql.Rows
		err  error
	)
	if agentID != "" {
		rows, err = d.sql.Query(`
			SELECT id, timestamp, agent_id, agent_name, secret_id, secret_slug, action, target, decision, status_code, detail
			FROM audit_logs WHERE agent_id = ? ORDER BY id DESC LIMIT ?`, agentID, limit)
	} else {
		rows, err = d.sql.Query(`
			SELECT id, timestamp, agent_id, agent_name, secret_id, secret_slug, action, target, decision, status_code, detail
			FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditRecord
	for rows.Next() {
		var r AuditRecord
		var dec string
		if err := rows.Scan(
			&r.ID, &r.Timestamp, &r.AgentID, &r.AgentName, &r.SecretID, &r.SecretSlug,
			&r.Action, &r.Target, &dec, &r.StatusCode, &r.Detail,
		); err != nil {
			return nil, err
		}
		r.Decision = AuditDecision(dec)
		out = append(out, r)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
