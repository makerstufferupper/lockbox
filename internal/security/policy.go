package security

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// NormalizeOrigin parses an origin or base URL and returns canonical "scheme://host[:nondefault-port]".
func NormalizeOrigin(input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", errors.New("origin cannot be empty")
	}
	if !strings.HasPrefix(strings.ToLower(trimmed), "http://") && !strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q: %w", input, err)
	}
	return canonicalOrigin(u)
}

// ExtractOrigin extracts the canonical origin from a full HTTP/HTTPS URL.
func ExtractOrigin(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	return canonicalOrigin(u)
}

func canonicalOrigin(u *url.URL) (string, error) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported protocol: %s", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("origin missing hostname")
	}
	port := normalizePort(scheme, u.Port())
	if strings.Contains(host, ":") {
		// IPv6 literal
		host = "[" + host + "]"
	}
	if port != "" {
		return fmt.Sprintf("%s://%s:%s", scheme, host, port), nil
	}
	return fmt.Sprintf("%s://%s", scheme, host), nil
}

func normalizePort(scheme, port string) string {
	if port == "" {
		return ""
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return ""
	}
	return port
}

var wildcardOriginRe = regexp.MustCompile(`^(https?)://\*\.([^:/]+)(?::(\d+))?$`)

// OriginMatchesList checks whether targetURLOrOrigin matches any allowed origin (supporting https://*.example.com).
func OriginMatchesList(targetURLOrOrigin string, allowedOrigins []string) bool {
	if len(allowedOrigins) == 0 {
		return false
	}
	targetOrigin, err := ExtractOrigin(targetURLOrOrigin)
	if err != nil {
		return false
	}
	targetURL, err := url.Parse(targetOrigin)
	if err != nil {
		return false
	}
	targetScheme := strings.ToLower(targetURL.Scheme)
	targetHost := strings.ToLower(targetURL.Hostname())
	targetPort := normalizePort(targetScheme, targetURL.Port())

	for _, rawAllowed := range allowedOrigins {
		trimmed := strings.ToLower(strings.TrimSpace(rawAllowed))
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "*") {
			m := wildcardOriginRe.FindStringSubmatch(trimmed)
			if m == nil {
				continue
			}
			scheme, suffix, optPort := m[1], m[2], m[3]
			if scheme != targetScheme {
				continue
			}
			if normalizePort(scheme, optPort) != targetPort {
				continue
			}
			if strings.HasSuffix(targetHost, "."+suffix) && len(targetHost) > len(suffix)+1 {
				return true
			}
			continue
		}
		normAllowed, err := NormalizeOrigin(trimmed)
		if err != nil {
			continue
		}
		if normAllowed == targetOrigin {
			return true
		}
	}
	return false
}

// ExactOriginMatchesList performs strict origin matching with wildcards forbidden (for web_login).
func ExactOriginMatchesList(liveOrigin string, allowedOrigins []string) bool {
	if len(allowedOrigins) == 0 {
		return false
	}
	normLive, err := ExtractOrigin(liveOrigin)
	if err != nil {
		return false
	}
	for _, raw := range allowedOrigins {
		if strings.Contains(raw, "*") {
			continue
		}
		norm, err := NormalizeOrigin(raw)
		if err != nil {
			continue
		}
		if norm == normLive {
			return true
		}
	}
	return false
}

// SanitizeAndValidatePath rejects percent-encoded traversal sequences (%2e, %2f, %5c)
// and normalizes raw path segments using path.Clean (M-1 defense).
func SanitizeAndValidatePath(u *url.URL) (string, error) {
	rawPath := u.EscapedPath()
	lower := strings.ToLower(rawPath)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "\\") {
		return "", errors.New("path contains disallowed encoded traversal characters")
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

// MatchGlobPath matches pathname against wildcard patterns using a linear-time
// two-pointer algorithm (immune to ReDoS, M-1 defense).
func MatchGlobPath(pathname string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, raw := range patterns {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if pat == "*" || pat == "/*" {
			return true
		}
		if globMatchLinear(pat, pathname) {
			return true
		}
	}
	return false
}

func globMatchLinear(pattern, text string) bool {
	p, t := 0, 0
	starIdx, matchIdx := -1, 0
	for t < len(text) {
		if p < len(pattern) && pattern[p] == text[t] {
			p++
			t++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = t
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			t = matchIdx
		} else {
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func MethodMatches(method string, allowedMethods []string) bool {
	if len(allowedMethods) == 0 {
		return true
	}
	upper := strings.ToUpper(strings.TrimSpace(method))
	for _, m := range allowedMethods {
		mu := strings.ToUpper(strings.TrimSpace(m))
		if mu == "*" || mu == upper {
			return true
		}
	}
	return false
}

// ValidateJSONFieldPath blocks prototype-pollution and overly deep dot-paths (C-1 defense).
func ValidateJSONFieldPath(dotPath string) error {
	trimmed := strings.TrimSpace(dotPath)
	if trimmed == "" {
		return errors.New("json_field cannot be empty")
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) > 16 {
		return errors.New("json_field exceeds max nesting depth of 16")
	}
	for _, p := range parts {
		if p == "" {
			return errors.New("json_field contains empty segment")
		}
		switch strings.ToLower(p) {
		case "__proto__", "constructor", "prototype":
			return fmt.Errorf("json_field contains forbidden segment %q", p)
		}
	}
	return nil
}

type PolicyEvaluationInput struct {
	TargetURL     string
	Method        string
	SecretOrigins []string
	SecretPaths   []string
	SecretMethods []string
	GrantPaths    []string
	GrantMethods  []string
}

type PolicyEvaluationResult struct {
	Allowed bool
	Reason  string
}

// EvaluateHTTPPolicy strictly evaluates origin, method, and normalized path (FAIL CLOSED).
func EvaluateHTTPPolicy(in PolicyEvaluationInput) PolicyEvaluationResult {
	parsed, err := url.Parse(strings.TrimSpace(in.TargetURL))
	if err != nil {
		return PolicyEvaluationResult{Allowed: false, Reason: "Invalid target URL"}
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return PolicyEvaluationResult{Allowed: false, Reason: fmt.Sprintf("Disallowed protocol: %s", parsed.Scheme)}
	}
	if !OriginMatchesList(parsed.String(), in.SecretOrigins) {
		origin, _ := ExtractOrigin(parsed.String())
		return PolicyEvaluationResult{
			Allowed: false,
			Reason:  fmt.Sprintf("Target origin %s is not in secret's allowed origins", origin),
		}
	}

	cleanPath, err := SanitizeAndValidatePath(parsed)
	if err != nil {
		return PolicyEvaluationResult{Allowed: false, Reason: fmt.Sprintf("Blocked path: %v", err)}
	}

	if !MethodMatches(in.Method, in.SecretMethods) {
		return PolicyEvaluationResult{
			Allowed: false,
			Reason:  fmt.Sprintf("HTTP method %s is not allowed by secret policy", strings.ToUpper(in.Method)),
		}
	}
	if len(in.GrantMethods) > 0 && !MethodMatches(in.Method, in.GrantMethods) {
		return PolicyEvaluationResult{
			Allowed: false,
			Reason:  fmt.Sprintf("HTTP method %s is not allowed by agent grant", strings.ToUpper(in.Method)),
		}
	}
	if !MatchGlobPath(cleanPath, in.SecretPaths) {
		return PolicyEvaluationResult{
			Allowed: false,
			Reason:  fmt.Sprintf("Path %s is not allowed by secret policy", cleanPath),
		}
	}
	if len(in.GrantPaths) > 0 && !MatchGlobPath(cleanPath, in.GrantPaths) {
		return PolicyEvaluationResult{
			Allowed: false,
			Reason:  fmt.Sprintf("Path %s is not allowed by agent grant", cleanPath),
		}
	}

	return PolicyEvaluationResult{Allowed: true}
}
