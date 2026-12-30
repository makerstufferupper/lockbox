package store

type SecretType string

const (
	SecretTypeAPIKey   SecretType = "api_key"
	SecretTypeWebLogin SecretType = "web_login"
)

type APIInjectionMode string

const (
	InjectBearer      APIInjectionMode = "bearer"
	InjectBasic       APIInjectionMode = "basic"
	InjectHeader      APIInjectionMode = "header"
	InjectQuery       APIInjectionMode = "query"
	InjectJSONBody    APIInjectionMode = "json_body"
	InjectPlaceholder APIInjectionMode = "placeholder"
)

func ValidInjectionMode(m APIInjectionMode) bool {
	switch m {
	case InjectBearer, InjectBasic, InjectHeader, InjectQuery, InjectJSONBody, InjectPlaceholder:
		return true
	default:
		return false
	}
}

type APIKeyPayload struct {
	Value         string           `json:"value"`
	Username      string           `json:"username,omitempty"`
	InjectionMode APIInjectionMode `json:"injectionMode"`
	HeaderName    string           `json:"headerName,omitempty"`
	QueryParam    string           `json:"queryParam,omitempty"`
	JSONField     string           `json:"jsonField,omitempty"`
}

type WebLoginPayload struct {
	Username         string `json:"username"`
	Password         string `json:"password"`
	TOTPSecret       string `json:"totpSecret,omitempty"`
	UsernameSelector string `json:"usernameSelector,omitempty"`
	PasswordSelector string `json:"passwordSelector,omitempty"`
	TOTPSelector     string `json:"totpSelector,omitempty"`
	SubmitSelector   string `json:"submitSelector,omitempty"`
}

type SecretMetadata struct {
	ID                   string            `json:"id"`
	Slug                 string            `json:"slug"`
	Name                 string            `json:"name"`
	Type                 SecretType        `json:"type"`
	Description          string            `json:"description"`
	AllowedOrigins       []string          `json:"allowedOrigins"`
	AllowedPaths         []string          `json:"allowedPaths"`
	AllowedMethods       []string          `json:"allowedMethods"`
	InjectionMode        *APIInjectionMode `json:"injectionMode"`
	HeaderName           *string           `json:"headerName"`
	QueryParam           *string           `json:"queryParam"`
	JSONField            *string           `json:"jsonField"`
	Placeholder          string            `json:"placeholder"`
	HasTOTP              bool              `json:"hasTotp"`
	SharedWithAll        bool              `json:"sharedWithAll"`
	AllowInsecureTLS     bool              `json:"allowInsecureTls"`
	AllowHTTPPlaceholder bool              `json:"allowHttpPlaceholder"`
	CreatedAt            string            `json:"createdAt"`
	UpdatedAt            string            `json:"updatedAt"`
}

type RawSecretRow struct {
	ID                   string
	Slug                 string
	Name                 string
	Type                 SecretType
	Description          string
	AllowedOriginsJSON   string
	AllowedPathsJSON     string
	AllowedMethodsJSON   string
	InjectionMode        *string
	HeaderName           *string
	QueryParam           *string
	JSONField            *string
	Placeholder          string
	HasTOTP              bool
	SharedWithAll        bool
	AllowInsecureTLS     bool
	AllowHTTPPlaceholder bool
	EncryptedPayloadJSON string
	CreatedAt            string
	UpdatedAt            string
}

type AgentRecord struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Description      string  `json:"description"`
	TokenPrefix      string  `json:"tokenPrefix"`
	Revoked          bool    `json:"revoked"`
	CanCreateSecrets bool    `json:"canCreateSecrets"`
	ExpiresAt        *string `json:"expiresAt"`
	CreatedAt        string  `json:"createdAt"`
	LastUsedAt       *string `json:"lastUsedAt"`
}

type RawAgentRow struct {
	AgentRecord
	TokenHash string
}

type GrantRecord struct {
	ID             string      `json:"id"`
	AgentID        string      `json:"agentId"`
	SecretID       string      `json:"secretId"`
	SecretSlug     string      `json:"secretSlug,omitempty"`
	SecretName     string      `json:"secretName,omitempty"`
	SecretType     *SecretType `json:"secretType,omitempty"`
	AllowedMethods []string    `json:"allowedMethods"`
	AllowedPaths   []string    `json:"allowedPaths"`
	ExpiresAt      *string     `json:"expiresAt"`
	CreatedAt      string      `json:"createdAt"`
}

type AuditDecision string

const (
	DecisionAllowed       AuditDecision = "allowed"
	DecisionDenied        AuditDecision = "denied"
	DecisionBlockedOrigin AuditDecision = "blocked_origin"
	DecisionBlockedPolicy AuditDecision = "blocked_policy"
	DecisionVaultLocked   AuditDecision = "vault_locked"
	DecisionError         AuditDecision = "error"
)

type AuditRecord struct {
	ID         int64         `json:"id"`
	Timestamp  string        `json:"timestamp"`
	AgentID    *string       `json:"agentId"`
	AgentName  *string       `json:"agentName"`
	SecretID   *string       `json:"secretId"`
	SecretSlug *string       `json:"secretSlug"`
	Action     string        `json:"action"`
	Target     string        `json:"target"`
	Decision   AuditDecision `json:"decision"`
	StatusCode *int          `json:"statusCode"`
	Detail     *string       `json:"detail"`
}

type AgentCapability struct {
	Slug                 string            `json:"slug"`
	Name                 string            `json:"name"`
	Type                 SecretType        `json:"type"`
	Description          string            `json:"description"`
	AllowedOrigins       []string          `json:"allowedOrigins"`
	AllowedMethods       []string          `json:"allowedMethods"`
	AllowedPaths         []string          `json:"allowedPaths"`
	Placeholder          string            `json:"placeholder"`
	InjectionMode        *APIInjectionMode `json:"injectionMode"`
	HasTOTP              bool              `json:"hasTotp"`
	SharedWithAll        bool              `json:"sharedWithAll"`
	AllowInsecureTLS     bool              `json:"allowInsecureTls"`
	AllowHTTPPlaceholder bool              `json:"allowHttpPlaceholder"`
}
