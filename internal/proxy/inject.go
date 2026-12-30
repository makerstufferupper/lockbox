package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/makerstufferupper/lockbox/internal/security"
	"github.com/makerstufferupper/lockbox/internal/store"
)

var placeholderRe = regexp.MustCompile(`vault://([a-z0-9][a-z0-9-]{0,63})`)

// CollectPlaceholders extracts unique secret slugs referenced via vault://<slug>.
func CollectPlaceholders(inputs ...string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, s := range inputs {
		matches := placeholderRe.FindAllStringSubmatch(s, -1)
		for _, m := range matches {
			slug := m[1]
			if _, ok := seen[slug]; !ok {
				seen[slug] = struct{}{}
				out = append(out, slug)
			}
		}
	}
	return out
}

type InjectionRequest struct {
	URL         *url.URL
	Headers     http.Header
	Body        []byte
	Payload     store.APIKeyPayload
	Placeholder string
}

type InjectionResult struct {
	URL     *url.URL
	Headers http.Header
	Body    []byte
}

// ApplyAPIInjection injects an API secret via explicit placeholder substitution or
// structured mode (bearer, basic, header, query, json_body).
func ApplyAPIInjection(in InjectionRequest) (InjectionResult, error) {
	u, err := url.Parse(in.URL.String())
	if err != nil {
		return InjectionResult{}, fmt.Errorf("clone url: %w", err)
	}
	headers := in.Headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	body := string(in.Body)
	ph := in.Placeholder
	val := in.Payload.Value

	placeholderReplaced := false

	// 1. Replace placeholder in URL query/path
	if ph != "" {
		origHref := u.String()
		decodedQuery, _ := url.QueryUnescape(u.RawQuery)
		if strings.Contains(origHref, ph) || strings.Contains(decodedQuery, ph) {
			q := u.Query()
			for k, vals := range q {
				for i, v := range vals {
					if strings.Contains(v, ph) {
						vals[i] = strings.ReplaceAll(v, ph, val)
						placeholderReplaced = true
					}
				}
				q[k] = vals
			}
			u.RawQuery = q.Encode()
			if strings.Contains(u.Path, ph) {
				u.Path = strings.ReplaceAll(u.Path, ph, val)
				u.RawPath = ""
				placeholderReplaced = true
			}
		}

		// 2. Replace placeholder in headers
		for k, vals := range headers {
			for i, v := range vals {
				if strings.Contains(v, ph) {
					vals[i] = strings.ReplaceAll(v, ph, val)
					placeholderReplaced = true
				}
			}
			headers[k] = vals
		}

		// 3. Replace placeholder in body
		if body != "" && strings.Contains(body, ph) {
			body = strings.ReplaceAll(body, ph, val)
			placeholderReplaced = true
		}
	}

	// 4. Structured injection when no explicit placeholder was replaced
	if !placeholderReplaced {
		switch in.Payload.InjectionMode {
		case store.InjectBearer:
			headers.Set("Authorization", "Bearer "+val)
		case store.InjectBasic:
			enc := base64.StdEncoding.EncodeToString([]byte(in.Payload.Username + ":" + val))
			headers.Set("Authorization", "Basic "+enc)
		case store.InjectHeader:
			name := strings.TrimSpace(in.Payload.HeaderName)
			if name == "" {
				name = "X-API-Key"
			}
			headers.Set(name, val)
		case store.InjectQuery:
			param := strings.TrimSpace(in.Payload.QueryParam)
			if param == "" {
				param = "api_key"
			}
			q := u.Query()
			q.Set(param, val)
			u.RawQuery = q.Encode()
		case store.InjectJSONBody:
			if err := security.ValidateJSONFieldPath(in.Payload.JSONField); err != nil {
				return InjectionResult{}, err
			}
			obj := make(map[string]any)
			if strings.TrimSpace(body) != "" {
				if err := json.Unmarshal([]byte(body), &obj); err != nil {
					return InjectionResult{}, fmt.Errorf("json_body injection requires valid JSON body: %w", err)
				}
			}
			if err := setNestedFieldSafe(obj, in.Payload.JSONField, val); err != nil {
				return InjectionResult{}, err
			}
			marshaled, err := json.Marshal(obj)
			if err != nil {
				return InjectionResult{}, err
			}
			body = string(marshaled)
			if headers.Get("Content-Type") == "" {
				headers.Set("Content-Type", "application/json")
			}
		case store.InjectPlaceholder:
			// Placeholder-only mode does nothing unless placeholder appeared
		}
	}

	return InjectionResult{
		URL:     u,
		Headers: headers,
		Body:    []byte(body),
	}, nil
}

// setNestedFieldSafe safely assigns a dot-path field inside a JSON map, blocking
// forbidden prototype-pollution segments and excessive depth (C-1 defense).
func setNestedFieldSafe(obj map[string]any, dotPath, value string) error {
	if err := security.ValidateJSONFieldPath(dotPath); err != nil {
		return err
	}
	parts := strings.Split(strings.TrimSpace(dotPath), ".")
	cursor := obj
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		next, ok := cursor[part].(map[string]any)
		if !ok || next == nil {
			next = make(map[string]any)
			cursor[part] = next
		}
		cursor = next
	}
	cursor[parts[len(parts)-1]] = value
	return nil
}
