package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/makerstufferupper/lockbox/internal/browser"
	"github.com/makerstufferupper/lockbox/internal/proxy"
	"github.com/makerstufferupper/lockbox/internal/security"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

const ProtocolVersion = "2025-03-26"

type Handler struct {
	Vault            *vault.Service
	Browser          *browser.Broker
	MaxResponseBytes int64
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// ServeHTTP handles Streamable HTTP MCP (JSON-RPC 2.0 over POST /mcp).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeRPCError(w, http.StatusMethodNotAllowed, nil, -32000, "Use POST /mcp with Authorization: Bearer <agent-token>")
		return
	}

	token := extractBearer(r.Header.Get("Authorization"))
	agent := h.Vault.AuthenticateAgent(token)
	if agent == nil {
		writeRPCError(w, http.StatusUnauthorized, nil, -32001, "Unauthorized: valid Lockbox agent Bearer token required")
		return
	}

	if !h.Vault.IsUnlocked() {
		status := http.StatusLocked
		detail := "Vault is locked"
		h.Vault.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			Action:     "mcp_request",
			Target:     "/mcp",
			Decision:   store.DecisionVaultLocked,
			StatusCode: &status,
			Detail:     &detail,
		})
		writeRPCError(w, http.StatusLocked, nil, -32002, "Vault is locked. Unlock Lockbox via CLI or Admin UI.")
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "Invalid JSON-RPC request")
		return
	}

	// JSON-RPC notifications (no id) return 202 Accepted with empty body.
	if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    "lockbox",
				"version": "2.0.0",
			},
		})
	case "ping":
		writeRPCResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeRPCResult(w, req.ID, map[string]any{
			"tools": h.listTools(),
		})
	case "tools/call":
		var callParams struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			writeRPCError(w, http.StatusBadRequest, req.ID, -32602, "Invalid tools/call params")
			return
		}
		res, err := h.callTool(r.Context(), *agent, callParams.Name, callParams.Arguments)
		if err != nil {
			if errors.Is(err, vault.ErrVaultLocked) {
				writeRPCError(w, http.StatusLocked, req.ID, -32002, err.Error())
				return
			}
			writeRPCResult(w, req.ID, toolCallResult{
				Content: []toolContent{{Type: "text", Text: err.Error()}},
				IsError: true,
			})
			return
		}
		writeRPCResult(w, req.ID, res)
	default:
		writeRPCError(w, http.StatusOK, req.ID, -32601, fmt.Sprintf("Method not found: %s", req.Method))
	}
}

func (h *Handler) listTools() []toolDefinition {
	tools := []toolDefinition{
		{
			Name:        "vault_list_capabilities",
			Description: "List secret names, types, allowed origins, and placeholders granted to this agent. Never returns raw secret values.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "vault_create_secret",
			Description: "Store a NEW API key or web UI login in Lockbox, accessible to 'self' or 'everyone'. Requires canCreateSecrets permission on the agent; never overwrites or returns raw values.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"type", "name", "allowed_origins"},
				"properties": map[string]any{
					"type":               map[string]any{"type": "string", "enum": []string{"api_key", "web_login"}},
					"name":               map[string]any{"type": "string"},
					"access":             map[string]any{"type": "string", "enum": []string{"self", "everyone"}, "default": "self"},
					"slug":               map[string]any{"type": "string"},
					"description":        map[string]any{"type": "string"},
					"allowed_origins":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allowed_paths":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allowed_methods":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allow_insecure_tls": map[string]any{"type": "boolean"},
					"value":              map[string]any{"type": "string"},
					"injection_mode":     map[string]any{"type": "string", "enum": []string{"bearer", "basic", "header", "query", "json_body", "placeholder"}},
					"header_name":        map[string]any{"type": "string"},
					"query_param":        map[string]any{"type": "string"},
					"json_field":         map[string]any{"type": "string"},
					"username":           map[string]any{"type": "string"},
					"password":           map[string]any{"type": "string"},
					"totp_secret":        map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "vault_http_request",
			Description: "Execute an authenticated HTTP/HTTPS request server-side using a granted API secret. Enforces strict origin/path/method allowlists, per-secret TLS verification, SSRF checks, and byte-level response scrubbing.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"secret_ref", "url"},
				"properties": map[string]any{
					"secret_ref": map[string]any{"type": "string"},
					"method":     map[string]any{"type": "string", "enum": []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}, "default": "GET"},
					"url":        map[string]any{"type": "string"},
					"headers":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"body":       map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "vault_browser_open",
			Description: "Open a URL in an isolated Lockbox browser session (via optional Chromium CDP sidecar) and return a password-masked page snapshot.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"url"},
				"properties": map[string]any{
					"url":        map[string]any{"type": "string"},
					"session_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "vault_browser_snapshot",
			Description: "Return the current page URL, visible text preview, and interactive elements (with password values masked).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "vault_browser_fill_login",
			Description: "Model-blind login injection: verifies live Chromium page origin strictly matches the granted web_login secret, then fills username, password, and optional TOTP directly in Chromium.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id", "secret_ref"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"secret_ref": map[string]any{"type": "string"},
					"submit":     map[string]any{"type": "boolean", "default": true},
				},
			},
		},
		{
			Name:        "vault_browser_click",
			Description: "Click an element by CSS selector in an active Lockbox browser session.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id", "selector"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"selector":   map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "vault_browser_type",
			Description: "Type non-secret text into an input element in an active Lockbox browser session.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id", "selector", "text"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"selector":   map[string]any{"type": "string"},
					"text":       map[string]any{"type": "string"},
					"submit":     map[string]any{"type": "boolean", "default": false},
				},
			},
		},
		{
			Name:        "vault_browser_screenshot",
			Description: "Capture a PNG screenshot of the active Lockbox browser session.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "vault_browser_close",
			Description: "Close an active Lockbox browser session and clear its cookies/state.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
				},
			},
		},
	}
	return tools
}

func (h *Handler) callTool(ctx context.Context, agent store.AgentRecord, name string, rawArgs json.RawMessage) (toolCallResult, error) {
	switch name {
	case "vault_list_capabilities":
		caps, err := h.Vault.ListCapabilitiesForAgent(agent)
		if err != nil {
			return toolCallResult{}, err
		}
		return jsonTextResult(map[string]any{
			"agent":            agent.Name,
			"canCreateSecrets": agent.CanCreateSecrets,
			"browserEnabled":   h.Browser != nil && h.Browser.Enabled(),
			"capabilities":     caps,
		}), nil

	case "vault_create_secret":
		var args struct {
			Type             store.SecretType       `json:"type"`
			Name             string                 `json:"name"`
			Access           string                 `json:"access"`
			Slug             string                 `json:"slug"`
			Description      string                 `json:"description"`
			AllowedOrigins   []string               `json:"allowed_origins"`
			AllowedPaths     []string               `json:"allowed_paths"`
			AllowedMethods   []string               `json:"allowed_methods"`
			AllowInsecureTLS bool                   `json:"allow_insecure_tls"`
			Value            string                 `json:"value"`
			InjectionMode    store.APIInjectionMode `json:"injection_mode"`
			HeaderName       string                 `json:"header_name"`
			QueryParam       string                 `json:"query_param"`
			JSONField        string                 `json:"json_field"`
			Username         string                 `json:"username"`
			Password         string                 `json:"password"`
			TOTPSecret       string                 `json:"totp_secret"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, fmt.Errorf("invalid arguments: %w", err)
		}
		if args.Access == "" {
			args.Access = "self"
		}
		if args.Access != "self" && args.Access != "everyone" {
			return toolCallResult{}, errors.New("access must be 'self' or 'everyone'")
		}
		var payloadBytes []byte
		if args.Type == store.SecretTypeAPIKey {
			if args.Value == "" {
				return toolCallResult{}, errors.New("field 'value' is required when type is 'api_key'")
			}
			mode := args.InjectionMode
			if mode == "" {
				mode = store.InjectBearer
			}
			payloadBytes, _ = json.Marshal(store.APIKeyPayload{
				Value:         args.Value,
				Username:      args.Username,
				InjectionMode: mode,
				HeaderName:    args.HeaderName,
				QueryParam:    args.QueryParam,
				JSONField:     args.JSONField,
			})
		} else if args.Type == store.SecretTypeWebLogin {
			if args.Password == "" {
				return toolCallResult{}, errors.New("field 'password' is required when type is 'web_login'")
			}
			payloadBytes, _ = json.Marshal(store.WebLoginPayload{
				Username:   args.Username,
				Password:   args.Password,
				TOTPSecret: args.TOTPSecret,
			})
		} else {
			return toolCallResult{}, errors.New("type must be 'api_key' or 'web_login'")
		}
		meta, err := h.Vault.CreateSecretAsAgent(agent, vault.CreateSecretInput{
			Name:             args.Name,
			Slug:             args.Slug,
			Type:             args.Type,
			Description:      args.Description,
			AllowedOrigins:   args.AllowedOrigins,
			AllowedPaths:     args.AllowedPaths,
			AllowedMethods:   args.AllowedMethods,
			AllowInsecureTLS: args.AllowInsecureTLS,
			Payload:          payloadBytes,
		}, args.Access)
		if err != nil {
			return toolCallResult{}, err
		}
		grantedTo := agent.Name
		if args.Access == "everyone" {
			grantedTo = "everyone"
		}
		return jsonTextResult(map[string]any{
			"created":   true,
			"access":    args.Access,
			"grantedTo": grantedTo,
			"secret":    meta,
		}), nil

	case "vault_http_request":
		return h.execHTTPRequest(ctx, agent, rawArgs)

	case "vault_browser_open":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		var args struct {
			URL       string `json:"url"`
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		snap, err := h.Browser.Open(ctx, agent, args.URL, args.SessionID)
		if err != nil {
			return toolCallResult{}, err
		}
		return jsonTextResult(snap), nil

	case "vault_browser_snapshot":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		snap, err := h.Browser.Snapshot(ctx, agent, args.SessionID)
		if err != nil {
			return toolCallResult{}, err
		}
		return jsonTextResult(snap), nil

	case "vault_browser_fill_login":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		args := struct {
			SessionID string `json:"session_id"`
			SecretRef string `json:"secret_ref"`
			Submit    *bool  `json:"submit"`
		}{}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		submit := true
		if args.Submit != nil {
			submit = *args.Submit
		}
		res, err := h.Browser.FillLogin(ctx, agent, args.SessionID, args.SecretRef, submit)
		if err != nil {
			return toolCallResult{}, err
		}
		return jsonTextResult(res), nil

	case "vault_browser_click":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		var args struct {
			SessionID string `json:"session_id"`
			Selector  string `json:"selector"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		snap, err := h.Browser.Click(ctx, agent, args.SessionID, args.Selector)
		if err != nil {
			return toolCallResult{}, err
		}
		return jsonTextResult(snap), nil

	case "vault_browser_type":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		var args struct {
			SessionID string `json:"session_id"`
			Selector  string `json:"selector"`
			Text      string `json:"text"`
			Submit    bool   `json:"submit"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		snap, err := h.Browser.Type(ctx, agent, args.SessionID, args.Selector, args.Text, args.Submit)
		if err != nil {
			return toolCallResult{}, err
		}
		return jsonTextResult(snap), nil

	case "vault_browser_screenshot":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		shot, err := h.Browser.Screenshot(ctx, agent, args.SessionID)
		if err != nil {
			return toolCallResult{}, err
		}
		return toolCallResult{
			Content: []toolContent{{Type: "image", Data: shot.DataBase64, MimeType: shot.MimeType}},
		}, nil

	case "vault_browser_close":
		if h.Browser == nil {
			return toolCallResult{}, browser.ErrBrowserDisabled
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolCallResult{}, err
		}
		closed := h.Browser.CloseSession(ctx, agent, args.SessionID)
		return jsonTextResult(map[string]any{"closed": closed, "sessionId": args.SessionID}), nil

	default:
		return toolCallResult{}, fmt.Errorf("unknown tool: %s", name)
	}
}

func (h *Handler) execHTTPRequest(ctx context.Context, agent store.AgentRecord, rawArgs json.RawMessage) (toolCallResult, error) {
	var args struct {
		SecretRef string            `json:"secret_ref"`
		Method    string            `json:"method"`
		URL       string            `json:"url"`
		Headers   map[string]string `json:"headers"`
		Body      string            `json:"body"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolCallResult{}, fmt.Errorf("invalid arguments: %w", err)
	}
	if args.Method == "" {
		args.Method = http.MethodGet
	}
	args.Method = strings.ToUpper(args.Method)

	auth, err := h.Vault.ResolveAPISecretForRequest(agent, args.SecretRef, args.URL, args.Method, "mcp_http_request")
	if err != nil {
		return toolCallResult{}, err
	}

	parsedURL, err := url.Parse(args.URL)
	if err != nil {
		return toolCallResult{}, fmt.Errorf("invalid url: %w", err)
	}
	hdrs := make(http.Header)
	for k, v := range args.Headers {
		hdrs.Set(k, v)
	}

	injected, err := proxy.ApplyAPIInjection(proxy.InjectionRequest{
		URL:         parsedURL,
		Headers:     hdrs,
		Body:        []byte(args.Body),
		Payload:     auth.Payload,
		Placeholder: auth.Metadata.Placeholder,
	})
	if err != nil {
		return toolCallResult{}, err
	}

	// H-1 defense: force identity encoding so compression cannot bypass secret scrubbing.
	injected.Headers.Set("Accept-Encoding", "identity")

	allowRestricted := vault.TargetExplicitlyAllowsRestricted(injected.URL.String(), auth.Metadata.AllowedOrigins)
	maxBytes := h.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = 10 * 1024 * 1024
	}

	transport := &http.Transport{
		DialContext:           security.SafeDialContext(15*time.Second, allowRestricted),
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: auth.Metadata.AllowInsecureTLS, MinVersion: tls.VersionTLS12},
		DisableCompression:    true,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   35 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var bodyReader io.Reader
	if len(injected.Body) > 0 {
		bodyReader = bytes.NewReader(injected.Body)
	}
	req, err := http.NewRequestWithContext(ctx, args.Method, injected.URL.String(), bodyReader)
	if err != nil {
		return toolCallResult{}, err
	}
	req.Header = injected.Headers
	if len(injected.Body) > 0 {
		req.ContentLength = int64(len(injected.Body))
		req.Header.Set("Content-Length", strconv.Itoa(len(injected.Body)))
	}

	resp, err := client.Do(req)
	if err != nil {
		safeErr := security.ScrubText(err.Error(), auth.ScrubValues)
		status := 502
		h.Vault.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &auth.Metadata.ID,
			SecretSlug: &auth.Metadata.Slug,
			Action:     "mcp_http_request",
			Target:     fmt.Sprintf("%s %s", args.Method, args.URL),
			Decision:   store.DecisionError,
			StatusCode: &status,
			Detail:     &safeErr,
		})
		return toolCallResult{}, errors.New(safeErr)
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return toolCallResult{}, errors.New(security.ScrubText(err.Error(), auth.ScrubValues))
	}
	if int64(len(rawBody)) > maxBytes {
		rawBody = rawBody[:maxBytes]
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		if dec, ok, decErr := security.DecompressIfNeeded(rawBody, ce, maxBytes); decErr == nil && ok {
			rawBody = dec
		}
	}

	safeHeaders := security.ScrubHTTPHeaders(resp.Header, auth.ScrubValues)
	safeBody := string(security.ScrubBytes(rawBody, auth.ScrubValues))

	status := resp.StatusCode
	detail := "Executed authenticated request via MCP"
	h.Vault.RecordAudit(store.AuditRecord{
		AgentID:    &agent.ID,
		AgentName:  &agent.Name,
		SecretID:   &auth.Metadata.ID,
		SecretSlug: &auth.Metadata.Slug,
		Action:     "mcp_http_request",
		Target:     fmt.Sprintf("%s %s%s", args.Method, injected.URL.Scheme+"://"+injected.URL.Host, injected.URL.Path),
		Decision:   store.DecisionAllowed,
		StatusCode: &status,
		Detail:     &detail,
	})

	return jsonTextResult(map[string]any{
		"statusCode": resp.StatusCode,
		"headers":    safeHeaders,
		"body":       safeBody,
	}), nil
}

func jsonTextResult(v any) toolCallResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(b)}},
	}
}

func extractBearer(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func writeRPCResult(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, httpStatus int, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}
