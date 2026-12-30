package vault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/security"
	"github.com/makerstufferupper/lockbox/internal/store"
)

var (
	ErrVaultLocked      = errors.New("vault is locked")
	ErrNotInitialized   = errors.New("vault is not initialized")
	ErrAlreadyInit      = errors.New("vault is already initialized")
	ErrNotFound         = errors.New("not found")
	ErrForbidden        = errors.New("forbidden")
	ErrBadRequest       = errors.New("bad request")
	ErrKDFBusy          = errors.New("vault unlock busy, please retry")
)

type CreateSecretInput struct {
	Name                 string                `json:"name"`
	Slug                 string                `json:"slug,omitempty"`
	Type                 store.SecretType      `json:"type"`
	Description          string                `json:"description,omitempty"`
	AllowedOrigins       []string              `json:"allowedOrigins"`
	AllowedPaths         []string              `json:"allowedPaths,omitempty"`
	AllowedMethods       []string              `json:"allowedMethods,omitempty"`
	SharedWithAll        bool                  `json:"sharedWithAll,omitempty"`
	AllowInsecureTLS     bool                  `json:"allowInsecureTls,omitempty"`
	AllowHTTPPlaceholder bool                  `json:"allowHttpPlaceholder,omitempty"`
	Payload              json.RawMessage       `json:"payload"`
}

type UpdateSecretInput struct {
	Name                 *string          `json:"name,omitempty"`
	Description          *string          `json:"description,omitempty"`
	AllowedOrigins       []string         `json:"allowedOrigins,omitempty"`
	AllowedPaths         []string         `json:"allowedPaths,omitempty"`
	AllowedMethods       []string         `json:"allowedMethods,omitempty"`
	SharedWithAll        *bool            `json:"sharedWithAll,omitempty"`
	AllowInsecureTLS     *bool            `json:"allowInsecureTls,omitempty"`
	AllowHTTPPlaceholder *bool            `json:"allowHttpPlaceholder,omitempty"`
	Payload              json.RawMessage  `json:"payload,omitempty"`
}

type CreateAgentInput struct {
	Name             string  `json:"name"`
	Description      string  `json:"description,omitempty"`
	CanCreateSecrets *bool   `json:"canCreateSecrets,omitempty"` // defaults to FALSE (least privilege, A-7)
	ExpiresAt        *string `json:"expiresAt,omitempty"`
}

type UpsertGrantInput struct {
	AgentID        string   `json:"agentId"`
	SecretID       string   `json:"secretId"`
	AllowedMethods []string `json:"allowedMethods,omitempty"`
	AllowedPaths   []string `json:"allowedPaths,omitempty"`
	ExpiresAt      *string  `json:"expiresAt,omitempty"`
}

type AuthorizedAPISecret struct {
	Metadata    store.SecretMetadata
	Payload     store.APIKeyPayload
	Grant       store.GrantRecord
	ScrubValues []string
}

type AuthorizedWebLogin struct {
	Metadata    store.SecretMetadata
	Payload     store.WebLoginPayload
	Grant       store.GrantRecord
	ScrubValues []string
}

type Service struct {
	db              *store.DB
	ca              *lcrypto.LocalCA
	autoLockMinutes int

	mu            sync.RWMutex
	masterKey     []byte
	autoLockTimer *time.Timer
	kdfSem        chan struct{} // bounds concurrent Argon2id derivations (H-4)
}

func NewService(db *store.DB, ca *lcrypto.LocalCA, autoLockMinutes int) *Service {
	svc := &Service{
		db:              db,
		ca:              ca,
		autoLockMinutes: autoLockMinutes,
		kdfSem:          make(chan struct{}, 2),
	}
	// Load public CA cert if present so GET /api/ca.pem works even while vault is locked.
	if pubPEM, ok, err := db.GetMeta("ca_cert_pem"); err == nil && ok {
		_ = ca.LoadPublicCert(pubPEM)
	}
	return svc
}

func (s *Service) CA() *lcrypto.LocalCA {
	return s.ca
}

func (s *Service) IsInitialized() bool {
	_, ok1, err1 := s.db.GetMeta("kdf_params")
	_, ok2, err2 := s.db.GetMeta("canary")
	return err1 == nil && err2 == nil && ok1 && ok2
}

func (s *Service) IsUnlocked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.masterKey) > 0
}

func (s *Service) Status() (initialized, unlocked bool) {
	return s.IsInitialized(), s.IsUnlocked()
}

func (s *Service) Initialize(passphrase string) error {
	return s.InitializeWithKDF(passphrase, 64*1024, 3, 1)
}

func (s *Service) InitializeWithKDF(passphrase string, memory, passes uint32, parallelism uint8) error {
	if s.IsInitialized() {
		return ErrAlreadyInit
	}
	if len(passphrase) < 8 {
		return fmt.Errorf("%w: master passphrase must be at least 8 characters", ErrBadRequest)
	}

	params, err := lcrypto.NewKDFParams(memory, passes, parallelism)
	if err != nil {
		return err
	}
	key, err := s.deriveKeyBounded(passphrase, params)
	if err != nil {
		return err
	}
	canary, err := lcrypto.CreateCanary(key)
	if err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}

	// Generate Local Root CA and seal its private key inside vault_meta (A-4).
	caMaterial, err := lcrypto.GenerateRootCA()
	if err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}
	caEnvelope, err := lcrypto.SealJSON(caMaterial, key)
	if err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}

	paramsJSON, _ := json.Marshal(params)
	canaryJSON, _ := json.Marshal(canary)
	caEnvJSON, _ := json.Marshal(caEnvelope)

	if err := s.db.SetMeta("kdf_params", string(paramsJSON)); err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}
	if err := s.db.SetMeta("canary", string(canaryJSON)); err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}
	if err := s.db.SetMeta("ca_cert_pem", caMaterial.CertPEM); err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}
	if err := s.db.SetMeta("ca_sealed", string(caEnvJSON)); err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}

	if err := s.ca.LoadUnlocked(caMaterial); err != nil {
		lcrypto.ZeroBytes(key)
		return err
	}
	s.setMasterKey(key)
	s.RecordAudit(store.AuditRecord{
		Action:     "vault_init",
		Target:     "vault",
		Decision:   store.DecisionAllowed,
		StatusCode: intPtr(200),
		Detail:     strPtr("Vault initialized with Argon2id + AES-256-GCM and sealed Root CA"),
	})
	return nil
}

func (s *Service) Unlock(passphrase string, sourceIP string) (bool, error) {
	if !s.IsInitialized() {
		return false, ErrNotInitialized
	}
	paramsRaw, ok1, err := s.db.GetMeta("kdf_params")
	if err != nil || !ok1 {
		return false, ErrNotInitialized
	}
	canaryRaw, ok2, err := s.db.GetMeta("canary")
	if err != nil || !ok2 {
		return false, ErrNotInitialized
	}
	var params lcrypto.KDFParams
	var canary lcrypto.EncryptedBlob
	if err := json.Unmarshal([]byte(paramsRaw), &params); err != nil {
		return false, err
	}
	if err := json.Unmarshal([]byte(canaryRaw), &canary); err != nil {
		return false, err
	}

	key, err := s.deriveKeyBounded(passphrase, params)
	if err != nil {
		return false, err
	}
	if !lcrypto.VerifyCanary(canary, key) {
		lcrypto.ZeroBytes(key)
		s.RecordAudit(store.AuditRecord{
			Action:     "vault_unlock",
			Target:     sourceIP,
			Decision:   store.DecisionDenied,
			StatusCode: intPtr(401),
			Detail:     strPtr("Invalid master passphrase"),
		})
		return false, nil
	}

	// Unseal the Local Root CA private key into RAM.
	if err := s.unsealOrCreateCA(key); err != nil {
		lcrypto.ZeroBytes(key)
		return false, err
	}

	s.setMasterKey(key)
	s.RecordAudit(store.AuditRecord{
		Action:     "vault_unlock",
		Target:     sourceIP,
		Decision:   store.DecisionAllowed,
		StatusCode: intPtr(200),
		Detail:     strPtr("Vault unlocked"),
	})
	return true, nil
}

func (s *Service) unsealOrCreateCA(key []byte) error {
	caEnvRaw, ok, err := s.db.GetMeta("ca_sealed")
	if err != nil {
		return err
	}
	if ok {
		var env lcrypto.EncryptedEnvelope
		if err := json.Unmarshal([]byte(caEnvRaw), &env); err != nil {
			return err
		}
		var material lcrypto.SealedRootCA
		if err := lcrypto.UnsealJSON(env, key, &material); err != nil {
			return err
		}
		return s.ca.LoadUnlocked(material)
	}
	material, err := lcrypto.GenerateRootCA()
	if err != nil {
		return err
	}
	env, err := lcrypto.SealJSON(material, key)
	if err != nil {
		return err
	}
	envJSON, _ := json.Marshal(env)
	_ = s.db.SetMeta("ca_cert_pem", material.CertPEM)
	_ = s.db.SetMeta("ca_sealed", string(envJSON))
	return s.ca.LoadUnlocked(material)
}

func (s *Service) Lock() {
	s.mu.Lock()
	if s.autoLockTimer != nil {
		s.autoLockTimer.Stop()
		s.autoLockTimer = nil
	}
	if s.masterKey != nil {
		lcrypto.ZeroBytes(s.masterKey)
		s.masterKey = nil
	}
	s.mu.Unlock()
	s.ca.Lock()
	s.RecordAudit(store.AuditRecord{
		Action:     "vault_lock",
		Target:     "vault",
		Decision:   store.DecisionAllowed,
		StatusCode: intPtr(200),
		Detail:     strPtr("Vault locked and master key wiped from RAM"),
	})
}

func (s *Service) deriveKeyBounded(passphrase string, params lcrypto.KDFParams) ([]byte, error) {
	select {
	case s.kdfSem <- struct{}{}:
		defer func() { <-s.kdfSem }()
	default:
		return nil, ErrKDFBusy
	}
	return lcrypto.DeriveMasterKey(passphrase, params)
}

func (s *Service) setMasterKey(key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.masterKey != nil {
		lcrypto.ZeroBytes(s.masterKey)
	}
	s.masterKey = key
	s.resetAutoLockTimerLocked()
}

func (s *Service) resetAutoLockTimerLocked() {
	if s.autoLockTimer != nil {
		s.autoLockTimer.Stop()
		s.autoLockTimer = nil
	}
	if s.autoLockMinutes > 0 && len(s.masterKey) > 0 {
		s.autoLockTimer = time.AfterFunc(time.Duration(s.autoLockMinutes)*time.Minute, func() {
			s.Lock()
		})
	}
}

func (s *Service) requireMasterKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.masterKey) == 0 {
		return nil, ErrVaultLocked
	}
	s.resetAutoLockTimerLocked()
	cp := make([]byte, len(s.masterKey))
	copy(cp, s.masterKey)
	return cp, nil
}

// ---- Secrets CRUD ----

func normalizeAllowedOrigins(origins []string, secretType store.SecretType) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range origins {
		o := strings.TrimSpace(raw)
		if o == "" {
			continue
		}
		if strings.Contains(o, "*") {
			if secretType == store.SecretTypeWebLogin {
				return nil, fmt.Errorf("%w: web_login secrets require exact target base URLs (no wildcards)", ErrBadRequest)
			}
			norm := strings.ToLower(o)
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				out = append(out, norm)
			}
			continue
		}
		norm, err := security.NormalizeOrigin(o)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one allowed origin is required", ErrBadRequest)
	}
	return out, nil
}

func validateAndExtractPayload(secretType store.SecretType, raw json.RawMessage) (any, *string, *string, *string, *string, bool, error) {
	if secretType == store.SecretTypeAPIKey {
		var p store.APIKeyPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: invalid api_key payload: %v", ErrBadRequest, err)
		}
		if p.Value == "" {
			return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: api_key value is required", ErrBadRequest)
		}
		if p.InjectionMode == "" {
			p.InjectionMode = store.InjectBearer
		}
		if !store.ValidInjectionMode(p.InjectionMode) {
			return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: invalid injectionMode %q", ErrBadRequest, p.InjectionMode)
		}
		if p.InjectionMode == store.InjectJSONBody {
			if err := security.ValidateJSONFieldPath(p.JSONField); err != nil {
				return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: %v", ErrBadRequest, err)
			}
		}
		modeStr := string(p.InjectionMode)
		return p, &modeStr, optStrPtr(p.HeaderName), optStrPtr(p.QueryParam), optStrPtr(p.JSONField), false, nil
	}

	if secretType == store.SecretTypeWebLogin {
		var p store.WebLoginPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: invalid web_login payload: %v", ErrBadRequest, err)
		}
		if p.Password == "" {
			return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: web_login password is required", ErrBadRequest)
		}
		if strings.TrimSpace(p.TOTPSecret) != "" {
			if _, err := lcrypto.ParseTOTPInput(p.TOTPSecret); err != nil {
				return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: invalid totpSecret: %v", ErrBadRequest, err)
			}
		}
		return p, nil, nil, nil, nil, strings.TrimSpace(p.TOTPSecret) != "", nil
	}

	return nil, nil, nil, nil, nil, false, fmt.Errorf("%w: unsupported secret type %q", ErrBadRequest, secretType)
}

func (s *Service) CreateSecret(in CreateSecretInput) (store.SecretMetadata, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.SecretMetadata{}, err
	}
	defer lcrypto.ZeroBytes(key)

	if strings.TrimSpace(in.Name) == "" {
		return store.SecretMetadata{}, fmt.Errorf("%w: secret name is required", ErrBadRequest)
	}
	origins, err := normalizeAllowedOrigins(in.AllowedOrigins, in.Type)
	if err != nil {
		return store.SecretMetadata{}, err
	}

	payloadObj, mode, headerName, queryParam, jsonField, hasTOTP, err := validateAndExtractPayload(in.Type, in.Payload)
	if err != nil {
		return store.SecretMetadata{}, err
	}

	baseSlug := lcrypto.Slugify(in.Slug)
	if strings.TrimSpace(in.Slug) == "" {
		baseSlug = lcrypto.Slugify(in.Name)
	}
	slug := baseSlug
	for suffix := 2; ; suffix++ {
		existing, err := s.db.GetSecretBySlug(slug)
		if err != nil {
			return store.SecretMetadata{}, err
		}
		if existing == nil {
			break
		}
		slug = fmt.Sprintf("%s-%d", baseSlug, suffix)
	}

	paths := in.AllowedPaths
	if len(paths) == 0 {
		paths = []string{"*"}
	}
	methods := in.AllowedMethods
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	} else {
		up := make([]string, len(methods))
		for i, m := range methods {
			up[i] = strings.ToUpper(strings.TrimSpace(m))
		}
		methods = up
	}

	env, err := lcrypto.SealJSON(payloadObj, key)
	if err != nil {
		return store.SecretMetadata{}, err
	}
	envJSON, _ := json.Marshal(env)
	originsJSON, _ := json.Marshal(origins)
	pathsJSON, _ := json.Marshal(paths)
	methodsJSON, _ := json.Marshal(methods)

	now := time.Now().UTC().Format(time.RFC3339)
	row := store.RawSecretRow{
		ID:                   uuid.NewString(),
		Slug:                 slug,
		Name:                 strings.TrimSpace(in.Name),
		Type:                 in.Type,
		Description:          strings.TrimSpace(in.Description),
		AllowedOriginsJSON:   string(originsJSON),
		AllowedPathsJSON:     string(pathsJSON),
		AllowedMethodsJSON:   string(methodsJSON),
		InjectionMode:        mode,
		HeaderName:           headerName,
		QueryParam:           queryParam,
		JSONField:            jsonField,
		Placeholder:          "vault://" + slug,
		HasTOTP:              hasTOTP,
		SharedWithAll:        in.SharedWithAll,
		AllowInsecureTLS:     in.AllowInsecureTLS,
		AllowHTTPPlaceholder: in.AllowHTTPPlaceholder,
		EncryptedPayloadJSON: string(envJSON),
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	if err := s.db.InsertSecret(row); err != nil {
		return store.SecretMetadata{}, err
	}
	return store.RowToSecretMetadata(row), nil
}

func (s *Service) UpdateSecret(id string, in UpdateSecretInput) (store.SecretMetadata, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.SecretMetadata{}, err
	}
	defer lcrypto.ZeroBytes(key)

	existing, err := s.db.GetSecretByID(id)
	if err != nil {
		return store.SecretMetadata{}, err
	}
	if existing == nil {
		return store.SecretMetadata{}, ErrNotFound
	}

	updated := *existing
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		updated.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		updated.Description = strings.TrimSpace(*in.Description)
	}
	if len(in.AllowedOrigins) > 0 {
		origins, err := normalizeAllowedOrigins(in.AllowedOrigins, existing.Type)
		if err != nil {
			return store.SecretMetadata{}, err
		}
		b, _ := json.Marshal(origins)
		updated.AllowedOriginsJSON = string(b)
	}
	if len(in.AllowedPaths) > 0 {
		b, _ := json.Marshal(in.AllowedPaths)
		updated.AllowedPathsJSON = string(b)
	}
	if len(in.AllowedMethods) > 0 {
		up := make([]string, len(in.AllowedMethods))
		for i, m := range in.AllowedMethods {
			up[i] = strings.ToUpper(strings.TrimSpace(m))
		}
		b, _ := json.Marshal(up)
		updated.AllowedMethodsJSON = string(b)
	}
	if in.SharedWithAll != nil {
		updated.SharedWithAll = *in.SharedWithAll
	}
	if in.AllowInsecureTLS != nil {
		updated.AllowInsecureTLS = *in.AllowInsecureTLS
	}
	if in.AllowHTTPPlaceholder != nil {
		updated.AllowHTTPPlaceholder = *in.AllowHTTPPlaceholder
	}
	if len(in.Payload) > 0 && string(in.Payload) != "null" {
		// Strictly validate payload against existing.Type (M-4 defense).
		payloadObj, mode, headerName, queryParam, jsonField, hasTOTP, err := validateAndExtractPayload(existing.Type, in.Payload)
		if err != nil {
			return store.SecretMetadata{}, err
		}
		env, err := lcrypto.SealJSON(payloadObj, key)
		if err != nil {
			return store.SecretMetadata{}, err
		}
		envJSON, _ := json.Marshal(env)
		updated.EncryptedPayloadJSON = string(envJSON)
		updated.InjectionMode = mode
		updated.HeaderName = headerName
		updated.QueryParam = queryParam
		updated.JSONField = jsonField
		updated.HasTOTP = hasTOTP
	}
	updated.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	if err := s.db.UpdateSecret(updated); err != nil {
		return store.SecretMetadata{}, err
	}
	return store.RowToSecretMetadata(updated), nil
}

func (s *Service) DeleteSecret(id string) (bool, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return false, err
	}
	lcrypto.ZeroBytes(key)
	return s.db.DeleteSecret(id)
}

func (s *Service) ListSecrets() ([]store.SecretMetadata, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	lcrypto.ZeroBytes(key)
	rows, err := s.db.ListSecrets()
	if err != nil {
		return nil, err
	}
	out := make([]store.SecretMetadata, 0, len(rows))
	for _, r := range rows {
		out = append(out, store.RowToSecretMetadata(r))
	}
	return out, nil
}

func (s *Service) GetSecretForAdmin(id string) (store.SecretMetadata, any, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.SecretMetadata{}, nil, err
	}
	defer lcrypto.ZeroBytes(key)

	row, err := s.db.GetSecretByID(id)
	if err != nil {
		return store.SecretMetadata{}, nil, err
	}
	if row == nil {
		return store.SecretMetadata{}, nil, ErrNotFound
	}
	var env lcrypto.EncryptedEnvelope
	if err := json.Unmarshal([]byte(row.EncryptedPayloadJSON), &env); err != nil {
		return store.SecretMetadata{}, nil, err
	}
	if row.Type == store.SecretTypeAPIKey {
		var p store.APIKeyPayload
		if err := lcrypto.UnsealJSON(env, key, &p); err != nil {
			return store.SecretMetadata{}, nil, err
		}
		return store.RowToSecretMetadata(*row), p, nil
	}
	var p store.WebLoginPayload
	if err := lcrypto.UnsealJSON(env, key, &p); err != nil {
		return store.SecretMetadata{}, nil, err
	}
	return store.RowToSecretMetadata(*row), p, nil
}

func (s *Service) GetTOTPPreviewForAdmin(id string) (lcrypto.TOTPResult, error) {
	meta, payload, err := s.GetSecretForAdmin(id)
	if err != nil {
		return lcrypto.TOTPResult{}, err
	}
	if meta.Type != store.SecretTypeWebLogin {
		return lcrypto.TOTPResult{}, fmt.Errorf("%w: TOTP is only supported on web_login secrets", ErrBadRequest)
	}
	web := payload.(store.WebLoginPayload)
	if strings.TrimSpace(web.TOTPSecret) == "" {
		return lcrypto.TOTPResult{}, fmt.Errorf("%w: secret has no TOTP seed configured", ErrBadRequest)
	}
	return lcrypto.GenerateTOTP(web.TOTPSecret, time.Now())
}

// ---- Agents CRUD ----

func (s *Service) CreateAgent(in CreateAgentInput) (store.AgentRecord, string, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.AgentRecord{}, "", err
	}
	lcrypto.ZeroBytes(key)

	name := strings.TrimSpace(in.Name)
	if name == "" {
		return store.AgentRecord{}, "", fmt.Errorf("%w: agent name is required", ErrBadRequest)
	}
	if in.ExpiresAt != nil && *in.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, *in.ExpiresAt); err != nil {
			return store.AgentRecord{}, "", fmt.Errorf("%w: expiresAt must be RFC3339 timestamp", ErrBadRequest)
		}
	}

	token, prefix, hash, err := lcrypto.GenerateAgentToken()
	if err != nil {
		return store.AgentRecord{}, "", err
	}
	// Least-privilege default: agents CANNOT create secrets unless explicitly opted in (A-7).
	canCreate := false
	if in.CanCreateSecrets != nil {
		canCreate = *in.CanCreateSecrets
	}

	now := time.Now().UTC().Format(time.RFC3339)
	row := store.RawAgentRow{
		AgentRecord: store.AgentRecord{
			ID:               uuid.NewString(),
			Name:             name,
			Description:      strings.TrimSpace(in.Description),
			TokenPrefix:      prefix,
			Revoked:          false,
			CanCreateSecrets: canCreate,
			ExpiresAt:        in.ExpiresAt,
			CreatedAt:        now,
		},
		TokenHash: hash,
	}
	if err := s.db.InsertAgent(row); err != nil {
		return store.AgentRecord{}, "", err
	}
	return row.AgentRecord, token, nil
}

func (s *Service) RotateAgentToken(id string) (store.AgentRecord, string, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.AgentRecord{}, "", err
	}
	lcrypto.ZeroBytes(key)

	existing, err := s.db.GetAgentByID(id)
	if err != nil {
		return store.AgentRecord{}, "", err
	}
	if existing == nil {
		return store.AgentRecord{}, "", ErrNotFound
	}
	token, prefix, hash, err := lcrypto.GenerateAgentToken()
	if err != nil {
		return store.AgentRecord{}, "", err
	}
	if _, err := s.db.UpdateAgentToken(id, prefix, hash); err != nil {
		return store.AgentRecord{}, "", err
	}
	updated, err := s.db.GetAgentByID(id)
	if err != nil {
		return store.AgentRecord{}, "", err
	}
	return updated.AgentRecord, token, nil
}

func (s *Service) SetAgentRevoked(id string, revoked bool) (store.AgentRecord, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.AgentRecord{}, err
	}
	lcrypto.ZeroBytes(key)

	ok, err := s.db.SetAgentRevoked(id, revoked)
	if err != nil {
		return store.AgentRecord{}, err
	}
	if !ok {
		return store.AgentRecord{}, ErrNotFound
	}
	updated, err := s.db.GetAgentByID(id)
	if err != nil {
		return store.AgentRecord{}, err
	}
	return updated.AgentRecord, nil
}

func (s *Service) SetAgentCanCreateSecrets(id string, canCreate bool) (store.AgentRecord, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.AgentRecord{}, err
	}
	lcrypto.ZeroBytes(key)

	ok, err := s.db.SetAgentCanCreateSecrets(id, canCreate)
	if err != nil {
		return store.AgentRecord{}, err
	}
	if !ok {
		return store.AgentRecord{}, ErrNotFound
	}
	updated, err := s.db.GetAgentByID(id)
	if err != nil {
		return store.AgentRecord{}, err
	}
	return updated.AgentRecord, nil
}

func (s *Service) DeleteAgent(id string) (bool, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return false, err
	}
	lcrypto.ZeroBytes(key)
	return s.db.DeleteAgent(id)
}

func (s *Service) ListAgents() ([]store.AgentRecord, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	lcrypto.ZeroBytes(key)
	rows, err := s.db.ListAgents()
	if err != nil {
		return nil, err
	}
	out := make([]store.AgentRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.AgentRecord)
	}
	return out, nil
}

// ---- Grants CRUD ----

func (s *Service) UpsertGrant(in UpsertGrantInput) (store.GrantRecord, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.GrantRecord{}, err
	}
	lcrypto.ZeroBytes(key)

	ag, err := s.db.GetAgentByID(in.AgentID)
	if err != nil || ag == nil {
		return store.GrantRecord{}, fmt.Errorf("%w: agent not found", ErrNotFound)
	}
	sec, err := s.db.GetSecretByID(in.SecretID)
	if err != nil || sec == nil {
		return store.GrantRecord{}, fmt.Errorf("%w: secret not found", ErrNotFound)
	}
	if in.ExpiresAt != nil && *in.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, *in.ExpiresAt); err != nil {
			return store.GrantRecord{}, fmt.Errorf("%w: expiresAt must be RFC3339 timestamp", ErrBadRequest)
		}
	}

	methods := make([]string, 0, len(in.AllowedMethods))
	for _, m := range in.AllowedMethods {
		if trimmed := strings.ToUpper(strings.TrimSpace(m)); trimmed != "" {
			methods = append(methods, trimmed)
		}
	}
	paths := make([]string, 0, len(in.AllowedPaths))
	for _, p := range in.AllowedPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			paths = append(paths, trimmed)
		}
	}

	g := store.GrantRecord{
		ID:             uuid.NewString(),
		AgentID:        in.AgentID,
		SecretID:       in.SecretID,
		AllowedMethods: methods,
		AllowedPaths:   paths,
		ExpiresAt:      in.ExpiresAt,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.db.UpsertGrant(g); err != nil {
		return store.GrantRecord{}, err
	}
	saved, err := s.db.GetGrant(in.AgentID, in.SecretID)
	if err != nil || saved == nil {
		return store.GrantRecord{}, err
	}
	return *saved, nil
}

func (s *Service) DeleteGrant(id string) (bool, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return false, err
	}
	lcrypto.ZeroBytes(key)
	return s.db.DeleteGrant(id)
}

func (s *Service) ListAllGrants() ([]store.GrantRecord, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	lcrypto.ZeroBytes(key)
	grants, err := s.db.ListAllGrants()
	if err != nil {
		return nil, err
	}
	if grants == nil {
		return []store.GrantRecord{}, nil
	}
	return grants, nil
}

// ---- Agent Runtime Auth & Model-Blind Resolution ----

func (s *Service) AuthenticateAgent(token string) *store.AgentRecord {
	if !strings.HasPrefix(token, "lbx_") {
		return nil
	}
	hash := lcrypto.HashToken(token)
	row, err := s.db.GetAgentByTokenHash(hash)
	if err != nil || row == nil {
		return nil
	}
	if row.Revoked {
		return nil
	}
	if row.ExpiresAt != nil && *row.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, *row.ExpiresAt); err == nil && !t.After(time.Now()) {
			return nil
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_ = s.db.TouchAgentLastUsed(row.ID, now)
	rec := row.AgentRecord
	rec.LastUsedAt = &now
	return &rec
}

func (s *Service) ListCapabilitiesForAgent(agent store.AgentRecord) ([]store.AgentCapability, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	lcrypto.ZeroBytes(key)

	grants, err := s.db.ListGrantsForAgent(agent.ID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	grantBySecret := make(map[string]store.GrantRecord)
	for _, g := range grants {
		if isExpired(g.ExpiresAt, now) {
			continue
		}
		grantBySecret[g.SecretID] = g
	}

	secrets, err := s.db.ListSecrets()
	if err != nil {
		return nil, err
	}
	caps := make([]store.AgentCapability, 0)
	for _, r := range secrets {
		g, hasExplicit := grantBySecret[r.ID]
		if !hasExplicit && !r.SharedWithAll {
			continue
		}
		meta := store.RowToSecretMetadata(r)
		methods := meta.AllowedMethods
		if hasExplicit && len(g.AllowedMethods) > 0 {
			methods = g.AllowedMethods
		}
		paths := meta.AllowedPaths
		if hasExplicit && len(g.AllowedPaths) > 0 {
			paths = g.AllowedPaths
		}
		caps = append(caps, store.AgentCapability{
			Slug:                 meta.Slug,
			Name:                 meta.Name,
			Type:                 meta.Type,
			Description:          meta.Description,
			AllowedOrigins:       meta.AllowedOrigins,
			AllowedMethods:       methods,
			AllowedPaths:         paths,
			Placeholder:          meta.Placeholder,
			InjectionMode:        meta.InjectionMode,
			HasTOTP:              meta.HasTOTP,
			SharedWithAll:        meta.SharedWithAll,
			AllowInsecureTLS:     meta.AllowInsecureTLS,
			AllowHTTPPlaceholder: meta.AllowHTTPPlaceholder,
		})
	}
	return caps, nil
}

// IsOriginGrantedForAgent reports whether any active secret granted to agent includes rawURL's origin.
func (s *Service) IsOriginGrantedForAgent(agent store.AgentRecord, rawURL string) (bool, bool, error) {
	caps, err := s.ListCapabilitiesForAgent(agent)
	if err != nil {
		return false, false, err
	}
	for _, c := range caps {
		if security.OriginMatchesList(rawURL, c.AllowedOrigins) {
			return true, c.AllowInsecureTLS, nil
		}
	}
	return false, false, nil
}

func (s *Service) getEffectiveGrant(agentID string, secretRow store.RawSecretRow) (*store.GrantRecord, error) {
	raw, err := s.db.GetGrant(agentID, secretRow.ID)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		if isExpired(raw.ExpiresAt, time.Now()) {
			return nil, nil
		}
		return raw, nil
	}
	if secretRow.SharedWithAll {
		return &store.GrantRecord{
			ID:             "shared:" + secretRow.ID,
			AgentID:        agentID,
			SecretID:       secretRow.ID,
			AllowedMethods: []string{},
			AllowedPaths:   []string{},
			CreatedAt:      secretRow.CreatedAt,
		}, nil
	}
	return nil, nil
}

func (s *Service) ResolveAPISecretForRequest(agent store.AgentRecord, secretRef, targetURL, method, action string) (*AuthorizedAPISecret, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	defer lcrypto.ZeroBytes(key)

	slug := strings.TrimPrefix(strings.TrimSpace(secretRef), "vault://")
	secretRow, err := s.db.GetSecretBySlug(slug)
	if err != nil {
		return nil, err
	}
	if secretRow == nil {
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretSlug: &slug,
			Action:     action,
			Target:     targetURL,
			Decision:   store.DecisionDenied,
			StatusCode: intPtr(403),
			Detail:     strPtr("Secret not found or not granted"),
		})
		return nil, fmt.Errorf("%w: secret %q is not accessible to agent %q", ErrForbidden, slug, agent.Name)
	}

	meta := store.RowToSecretMetadata(*secretRow)
	grant, err := s.getEffectiveGrant(agent.ID, *secretRow)
	if err != nil {
		return nil, err
	}
	if grant == nil {
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &secretRow.ID,
			SecretSlug: &meta.Slug,
			Action:     action,
			Target:     targetURL,
			Decision:   store.DecisionDenied,
			StatusCode: intPtr(403),
			Detail:     strPtr("Agent has no active grant for secret"),
		})
		return nil, fmt.Errorf("%w: agent %q is not granted access to %q", ErrForbidden, agent.Name, meta.Slug)
	}

	// H-2 defense: web_login secrets cannot be resolved via HTTP/proxy unless explicitly opted in.
	if meta.Type == store.SecretTypeWebLogin && !meta.AllowHTTPPlaceholder {
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &secretRow.ID,
			SecretSlug: &meta.Slug,
			Action:     action,
			Target:     targetURL,
			Decision:   store.DecisionBlockedPolicy,
			StatusCode: intPtr(403),
			Detail:     strPtr("web_login secrets are restricted to browser fill_login unless allowHttpPlaceholder is enabled"),
		})
		return nil, fmt.Errorf("%w: web_login secret %q can only be used with vault_browser_fill_login", ErrForbidden, meta.Slug)
	}

	eval := security.EvaluateHTTPPolicy(security.PolicyEvaluationInput{
		TargetURL:     targetURL,
		Method:        method,
		SecretOrigins: meta.AllowedOrigins,
		SecretPaths:   meta.AllowedPaths,
		SecretMethods: meta.AllowedMethods,
		GrantPaths:    grant.AllowedPaths,
		GrantMethods:  grant.AllowedMethods,
	})
	if !eval.Allowed {
		dec := store.DecisionBlockedPolicy
		if strings.Contains(strings.ToLower(eval.Reason), "origin") {
			dec = store.DecisionBlockedOrigin
		}
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &secretRow.ID,
			SecretSlug: &meta.Slug,
			Action:     action,
			Target:     targetURL,
			Decision:   dec,
			StatusCode: intPtr(403),
			Detail:     strPtr(eval.Reason),
		})
		return nil, fmt.Errorf("%w: %s", ErrForbidden, eval.Reason)
	}

	var env lcrypto.EncryptedEnvelope
	if err := json.Unmarshal([]byte(secretRow.EncryptedPayloadJSON), &env); err != nil {
		return nil, err
	}

	var apiPayload store.APIKeyPayload
	var scrubValues []string
	if meta.Type == store.SecretTypeAPIKey {
		if err := lcrypto.UnsealJSON(env, key, &apiPayload); err != nil {
			return nil, err
		}
		if apiPayload.Value != "" {
			scrubValues = append(scrubValues, apiPayload.Value)
		}
		if apiPayload.InjectionMode == store.InjectBasic && apiPayload.Username != "" {
			basic := base64.StdEncoding.EncodeToString([]byte(apiPayload.Username + ":" + apiPayload.Value))
			scrubValues = append(scrubValues, basic)
		}
	} else {
		var webPayload store.WebLoginPayload
		if err := lcrypto.UnsealJSON(env, key, &webPayload); err != nil {
			return nil, err
		}
		apiPayload = store.APIKeyPayload{
			Value:         webPayload.Password,
			Username:      webPayload.Username,
			InjectionMode: store.InjectPlaceholder,
		}
		if webPayload.Password != "" {
			scrubValues = append(scrubValues, webPayload.Password)
		}
	}

	return &AuthorizedAPISecret{
		Metadata:    meta,
		Payload:     apiPayload,
		Grant:       *grant,
		ScrubValues: scrubValues,
	}, nil
}

func (s *Service) ResolveWebLoginForOrigin(agent store.AgentRecord, secretRef, liveOrigin string) (*AuthorizedWebLogin, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	defer lcrypto.ZeroBytes(key)

	slug := strings.TrimPrefix(strings.TrimSpace(secretRef), "vault://")
	secretRow, err := s.db.GetSecretBySlug(slug)
	if err != nil {
		return nil, err
	}
	if secretRow == nil || secretRow.Type != store.SecretTypeWebLogin {
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretSlug: &slug,
			Action:     "browser_fill_login",
			Target:     liveOrigin,
			Decision:   store.DecisionDenied,
			StatusCode: intPtr(403),
			Detail:     strPtr("Web login secret not found or wrong type"),
		})
		return nil, fmt.Errorf("%w: web login %q is not accessible to agent %q", ErrForbidden, slug, agent.Name)
	}

	meta := store.RowToSecretMetadata(*secretRow)
	grant, err := s.getEffectiveGrant(agent.ID, *secretRow)
	if err != nil {
		return nil, err
	}
	if grant == nil {
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &secretRow.ID,
			SecretSlug: &meta.Slug,
			Action:     "browser_fill_login",
			Target:     liveOrigin,
			Decision:   store.DecisionDenied,
			StatusCode: intPtr(403),
			Detail:     strPtr("Agent has no active grant for web login"),
		})
		return nil, fmt.Errorf("%w: agent %q is not granted access to %q", ErrForbidden, agent.Name, meta.Slug)
	}

	if !security.ExactOriginMatchesList(liveOrigin, meta.AllowedOrigins) {
		detail := fmt.Sprintf("Live page origin %s does not match bound origins [%s]", liveOrigin, strings.Join(meta.AllowedOrigins, ", "))
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &secretRow.ID,
			SecretSlug: &meta.Slug,
			Action:     "browser_fill_login",
			Target:     liveOrigin,
			Decision:   store.DecisionBlockedOrigin,
			StatusCode: intPtr(403),
			Detail:     &detail,
		})
		return nil, fmt.Errorf("%w: %s", ErrForbidden, detail)
	}

	var env lcrypto.EncryptedEnvelope
	if err := json.Unmarshal([]byte(secretRow.EncryptedPayloadJSON), &env); err != nil {
		return nil, err
	}
	var payload store.WebLoginPayload
	if err := lcrypto.UnsealJSON(env, key, &payload); err != nil {
		return nil, err
	}
	var scrub []string
	if payload.Password != "" {
		scrub = append(scrub, payload.Password)
	}
	if payload.TOTPSecret != "" {
		scrub = append(scrub, payload.TOTPSecret)
	}
	return &AuthorizedWebLogin{
		Metadata:    meta,
		Payload:     payload,
		Grant:       *grant,
		ScrubValues: scrub,
	}, nil
}

func (s *Service) FindMatchingAPISecretsForProxy(agent store.AgentRecord, targetURL, method string) ([]AuthorizedAPISecret, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	defer lcrypto.ZeroBytes(key)

	rows, err := s.db.ListSecrets()
	if err != nil {
		return nil, err
	}
	var matches []AuthorizedAPISecret
	for _, r := range rows {
		if r.Type != store.SecretTypeAPIKey {
			continue
		}
		grant, err := s.getEffectiveGrant(agent.ID, r)
		if err != nil || grant == nil {
			continue
		}
		meta := store.RowToSecretMetadata(r)
		eval := security.EvaluateHTTPPolicy(security.PolicyEvaluationInput{
			TargetURL:     targetURL,
			Method:        method,
			SecretOrigins: meta.AllowedOrigins,
			SecretPaths:   meta.AllowedPaths,
			SecretMethods: meta.AllowedMethods,
			GrantPaths:    grant.AllowedPaths,
			GrantMethods:  grant.AllowedMethods,
		})
		if !eval.Allowed {
			continue
		}
		var env lcrypto.EncryptedEnvelope
		if err := json.Unmarshal([]byte(r.EncryptedPayloadJSON), &env); err != nil {
			continue
		}
		var payload store.APIKeyPayload
		if err := lcrypto.UnsealJSON(env, key, &payload); err != nil {
			continue
		}
		scrub := []string{payload.Value}
		if payload.InjectionMode == store.InjectBasic && payload.Username != "" {
			scrub = append(scrub, base64.StdEncoding.EncodeToString([]byte(payload.Username+":"+payload.Value)))
		}
		matches = append(matches, AuthorizedAPISecret{
			Metadata:    meta,
			Payload:     payload,
			Grant:       *grant,
			ScrubValues: scrub,
		})
	}
	return matches, nil
}

// CreateSecretAsAgent lets an explicitly permitted agent add a new secret (never overwriting existing).
func (s *Service) CreateSecretAsAgent(agent store.AgentRecord, in CreateSecretInput, access string) (store.SecretMetadata, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return store.SecretMetadata{}, err
	}
	lcrypto.ZeroBytes(key)

	if !agent.CanCreateSecrets {
		s.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			Action:     "mcp_create_secret",
			Target:     strings.Join(in.AllowedOrigins, ", "),
			Decision:   store.DecisionDenied,
			StatusCode: intPtr(403),
			Detail:     strPtr("Agent is not permitted to create secrets"),
		})
		return store.SecretMetadata{}, fmt.Errorf("%w: agent %q is not permitted to create secrets", ErrForbidden, agent.Name)
	}

	shared := access == "everyone"
	in.SharedWithAll = shared
	// Agents cannot enable AllowHTTPPlaceholder on web_login via self-service
	in.AllowHTTPPlaceholder = false

	meta, err := s.CreateSecret(in)
	if err != nil {
		return store.SecretMetadata{}, err
	}
	if !shared {
		if _, err := s.UpsertGrant(UpsertGrantInput{
			AgentID:  agent.ID,
			SecretID: meta.ID,
		}); err != nil {
			return store.SecretMetadata{}, err
		}
	}

	detail := fmt.Sprintf("Created %s secret and auto-granted to %s", meta.Type, agent.Name)
	if shared {
		detail = fmt.Sprintf("Created %s secret shared with all agents", meta.Type)
	}
	s.RecordAudit(store.AuditRecord{
		AgentID:    &agent.ID,
		AgentName:  &agent.Name,
		SecretID:   &meta.ID,
		SecretSlug: &meta.Slug,
		Action:     "mcp_create_secret",
		Target:     strings.Join(meta.AllowedOrigins, ", "),
		Decision:   store.DecisionAllowed,
		StatusCode: intPtr(201),
		Detail:     &detail,
	})
	return meta, nil
}

// TargetExplicitlyAllowsRestricted checks if any allowedOrigin explicitly names a loopback/restricted host.
func TargetExplicitlyAllowsRestricted(targetURL string, allowedOrigins []string) bool {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	if !security.OriginExplicitlyTargetsRestricted(strings.ToLower(u.Hostname())) {
		return false
	}
	return security.OriginMatchesList(targetURL, allowedOrigins)
}

// ---- Audit ----

func (s *Service) RecordAudit(entry store.AuditRecord) {
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	_ = s.db.InsertAudit(entry)
}

func (s *Service) ListAudit(limit int, agentID string) ([]store.AuditRecord, error) {
	key, err := s.requireMasterKey()
	if err != nil {
		return nil, err
	}
	lcrypto.ZeroBytes(key)
	entries, err := s.db.ListAudit(limit, agentID)
	if err != nil {
		return nil, err
	}
	if entries == nil {
		return []store.AuditRecord{}, nil
	}
	return entries, nil
}

func isExpired(expiresAt *string, now time.Time) bool {
	if expiresAt == nil || *expiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, *expiresAt)
	if err != nil {
		return false
	}
	return !t.After(now)
}

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }
func optStrPtr(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := strings.TrimSpace(s)
	return &v
}
