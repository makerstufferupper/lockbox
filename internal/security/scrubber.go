package security

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const RedactedMarker = "[REDACTED_BY_LOCKBOX]"

var redactedBytes = []byte(RedactedMarker)

func buildSecretVariants(secrets []string) []string {
	seen := make(map[string]struct{})
	add := func(s string) {
		if len(s) >= 4 {
			seen[s] = struct{}{}
		}
	}

	for _, raw := range secrets {
		if len(raw) < 4 {
			continue
		}
		add(raw)
		if enc := url.QueryEscape(raw); enc != raw {
			add(enc)
		}
		if enc := url.PathEscape(raw); enc != raw {
			add(enc)
		}
		if b64 := base64.StdEncoding.EncodeToString([]byte(raw)); len(b64) >= 6 {
			add(b64)
		}
		if b64u := base64.RawURLEncoding.EncodeToString([]byte(raw)); len(b64u) >= 6 {
			add(b64u)
		}
		if j, err := json.Marshal(raw); err == nil && len(j) > 2 {
			esc := string(j[1 : len(j)-1])
			if esc != raw {
				add(esc)
			}
		}
		if h := html.EscapeString(raw); h != raw {
			add(h)
		}
	}

	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	// Longest first to avoid partial replacements.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// ScrubText removes all encoded variants of secrets from text.
func ScrubText(input string, secrets []string) string {
	if input == "" || len(secrets) == 0 {
		return input
	}
	variants := buildSecretVariants(secrets)
	out := input
	for _, v := range variants {
		if strings.Contains(out, v) {
			out = strings.ReplaceAll(out, v, RedactedMarker)
		}
	}
	return out
}

// ScrubBytes removes all encoded variants of secrets from arbitrary byte slices,
// regardless of Content-Type (H-1 defense).
func ScrubBytes(input []byte, secrets []string) []byte {
	if len(input) == 0 || len(secrets) == 0 {
		return input
	}
	variants := buildSecretVariants(secrets)
	out := input
	for _, v := range variants {
		vb := []byte(v)
		if bytes.Contains(out, vb) {
			out = bytes.ReplaceAll(out, vb, redactedBytes)
		}
	}
	return out
}

// ScrubHTTPHeaders returns a scrubbed flat map of response headers.
func ScrubHTTPHeaders(headers http.Header, secrets []string) map[string]string {
	out := make(map[string]string, len(headers))
	for k, vals := range headers {
		joined := strings.Join(vals, ", ")
		out[strings.ToLower(k)] = ScrubText(joined, secrets)
	}
	return out
}

// DecompressIfNeeded transparently decompresses gzip/deflate bodies (up to maxBytes)
// so the scrubber always inspects plaintext bytes even if an upstream ignored Accept-Encoding: identity (H-1 defense).
func DecompressIfNeeded(body []byte, contentEncoding string, maxBytes int64) ([]byte, bool, error) {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if enc == "" || enc == "identity" {
		return body, false, nil
	}
	var r io.ReadCloser
	var err error
	switch enc {
	case "gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, false, err
		}
	case "deflate":
		r = flate.NewReader(bytes.NewReader(body))
	default:
		return body, false, nil
	}
	defer r.Close()

	limited := io.LimitReader(r, maxBytes+1)
	decoded, err := io.ReadAll(limited)
	if err != nil {
		return body, false, err
	}
	if int64(len(decoded)) > maxBytes {
		decoded = decoded[:maxBytes]
	}
	return decoded, true, nil
}
