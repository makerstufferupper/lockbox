package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/security"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

const maxProxyRequestBodyBytes = 16 * 1024 * 1024

type Options struct {
	Host             string
	Port             int
	Vault            *vault.Service
	CA               *lcrypto.LocalCA
	MaxResponseBytes int64
}

type Server struct {
	opts     Options
	httpSrv  *http.Server
	listener net.Listener
}

func NewServer(opts Options) *Server {
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = 10 * 1024 * 1024
	}
	s := &Server{opts: opts}
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return s
}

func (s *Server) Start() (string, int, error) {
	addr := net.JoinHostPort(s.opts.Host, strconv.Itoa(s.opts.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", 0, err
	}
	s.listener = ln
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	host := s.opts.Host
	if host == "0.0.0.0" || host == "" {
		host = "localhost"
	}
	return fmt.Sprintf("http://%s:%d", host, port), port, nil
}

func (s *Server) Stop(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	// Convenience endpoint for downloading the public Root CA certificate.
	if r.URL.Path == "/_lockbox/ca" && !r.URL.IsAbs() {
		pem := s.opts.CA.CertPEM()
		if pem == "" {
			writeJSONError(w, http.StatusServiceUnavailable, "Vault CA not initialized yet")
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, pem)
		return
	}
	s.handleHTTPRequest(w, r, nil, false, "", 0)
}

func (s *Server) authenticate(r *http.Request) *store.AgentRecord {
	token := parseProxyAuth(r.Header.Get("Proxy-Authorization"))
	if token == "" {
		return nil
	}
	return s.opts.Vault.AuthenticateAgent(token)
}

func parseProxyAuth(header string) string {
	if header == "" {
		return ""
	}
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return ""
	}
	decoded := string(raw)
	idx := strings.IndexByte(decoded, ':')
	if idx == -1 {
		return strings.TrimSpace(decoded)
	}
	user := decoded[:idx]
	pass := decoded[idx+1:]
	if strings.HasPrefix(pass, "lbx_") {
		return pass
	}
	if strings.HasPrefix(user, "lbx_") {
		return user
	}
	if pass != "" {
		return pass
	}
	return user
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	agent := s.authenticate(r)
	if agent == nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="Lockbox"`)
		writeJSONError(w, http.StatusProxyAuthRequired, "Proxy authentication required (valid Lockbox agent token)")
		return
	}
	if !s.opts.Vault.IsUnlocked() || !s.opts.CA.IsUnlocked() {
		writeJSONError(w, http.StatusLocked, "Vault is locked. Unlock Lockbox to use the HTTPS proxy.")
		return
	}

	tunnelHost, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		tunnelHost = r.Host
		portStr = "443"
	}
	tunnelPort, _ := strconv.Atoi(portStr)
	if tunnelPort <= 0 {
		tunnelPort = 443
	}
	if strings.TrimSpace(tunnelHost) == "" {
		writeJSONError(w, http.StatusBadRequest, "Invalid CONNECT target")
		return
	}

	leafCert, err := s.opts.CA.GetOrCreateLeafCert(tunnelHost)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("Failed to sign leaf cert: %v", err))
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "Proxy does not support hijacking")
		return
	}
	rawConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer rawConn.Close()

	if _, err := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	tlsConn := tls.Server(rawConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// Serve HTTP/1.1 requests inside the decrypted TLS tunnel
	br := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		innerReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		rec := newBufferedResponseWriter()
		s.handleHTTPRequest(rec, innerReq, agent, true, tunnelHost, tunnelPort)
		if err := rec.writeTo(tlsConn); err != nil {
			return
		}
		if innerReq.Close || strings.EqualFold(innerReq.Header.Get("Connection"), "close") {
			return
		}
	}
}

func (s *Server) handleHTTPRequest(
	w http.ResponseWriter,
	r *http.Request,
	tunnelAgent *store.AgentRecord,
	isHTTPS bool,
	tunnelHost string,
	tunnelPort int,
) {
	agent := tunnelAgent
	if agent == nil {
		agent = s.authenticate(r)
	}
	if agent == nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="Lockbox"`)
		writeJSONError(w, http.StatusProxyAuthRequired, "Proxy authentication required (valid Lockbox agent token)")
		return
	}

	var targetURL *url.URL
	if isHTTPS {
		// M-2 defense: enforce that inner Host header matches CONNECT tunnel host:port.
		reqHost := r.Host
		if reqHost == "" {
			reqHost = net.JoinHostPort(tunnelHost, strconv.Itoa(tunnelPort))
		}
		if !hostsMatchTunnel(reqHost, tunnelHost, tunnelPort) {
			writeJSONError(w, http.StatusMisdirectedRequest, "Host header does not match CONNECT tunnel target")
			return
		}
		if r.URL.IsAbs() {
			writeJSONError(w, http.StatusBadRequest, "Absolute URLs are not allowed inside HTTPS CONNECT tunnels")
			return
		}
		schemeHost := fmt.Sprintf("https://%s", reqHost)
		var err error
		targetURL, err = url.Parse(schemeHost + r.URL.RequestURI())
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid request URL")
			return
		}
	} else {
		if !r.URL.IsAbs() {
			writeJSONError(w, http.StatusBadRequest, "Invalid proxy request URL")
			return
		}
		uCopy := *r.URL
		targetURL = &uCopy
	}

	method := strings.ToUpper(r.Method)
	if method == "" {
		method = http.MethodGet
	}

	bodyBuf, err := io.ReadAll(io.LimitReader(r.Body, maxProxyRequestBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Failed to read request body")
		return
	}
	if len(bodyBuf) > maxProxyRequestBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "Request body exceeds 16 MiB limit")
		return
	}

	outHeaders := make(http.Header)
	for k, vals := range r.Header {
		switch strings.ToLower(k) {
		case "proxy-authorization", "proxy-connection", "connection", "keep-alive", "transfer-encoding", "host", "te", "upgrade":
			continue
		}
		outHeaders[k] = append([]string(nil), vals...)
	}

	// Collect vault://<slug> placeholders from URL, headers, and body
	decodedHref, _ := url.QueryUnescape(targetURL.String())
	inspectParts := []string{targetURL.String(), decodedHref, string(bodyBuf)}
	for _, vals := range outHeaders {
		inspectParts = append(inspectParts, vals...)
	}
	placeholders := CollectPlaceholders(inspectParts...)

	var (
		scrubValues       []string
		finalURL          = targetURL
		finalHeaders      = outHeaders
		finalBody         = bodyBuf
		matchedSecretSlug string
		matchedSecretID   string
		decisionHeader    = "passthrough"
		allowInsecureTLS  = false
		allowRestrictedIP = false
	)

	if len(placeholders) > 0 {
		for _, slug := range placeholders {
			auth, err := s.opts.Vault.ResolveAPISecretForRequest(*agent, slug, finalURL.String(), method, "proxy_placeholder")
			if err != nil {
				s.writePolicyError(w, *agent, slug, targetURL.String(), err)
				return
			}
			scrubValues = append(scrubValues, auth.ScrubValues...)
			matchedSecretSlug = auth.Metadata.Slug
			matchedSecretID = auth.Metadata.ID
			if auth.Metadata.AllowInsecureTLS {
				allowInsecureTLS = true
			}
			if vault.TargetExplicitlyAllowsRestricted(finalURL.String(), auth.Metadata.AllowedOrigins) {
				allowRestrictedIP = true
			}

			injected, err := ApplyAPIInjection(InjectionRequest{
				URL:         finalURL,
				Headers:     finalHeaders,
				Body:        finalBody,
				Payload:     auth.Payload,
				Placeholder: auth.Metadata.Placeholder,
			})
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			finalURL = injected.URL
			finalHeaders = injected.Headers
			finalBody = injected.Body
		}
		decisionHeader = "brokered"
	} else if s.opts.Vault.IsUnlocked() {
		matches, err := s.opts.Vault.FindMatchingAPISecretsForProxy(*agent, finalURL.String(), method)
		if err != nil {
			s.writePolicyError(w, *agent, "", targetURL.String(), err)
			return
		}
		// Filter out placeholder-only secrets
		var autoMatches []vault.AuthorizedAPISecret
		for _, m := range matches {
			if m.Payload.InjectionMode != store.InjectPlaceholder {
				autoMatches = append(autoMatches, m)
			}
		}
		// M-2 defense: do not silently overwrite Authorization if multiple secrets match
		if len(autoMatches) > 1 {
			writeJSONError(w, http.StatusConflict, "Multiple granted API secrets match this target origin; use an explicit vault://<slug> placeholder")
			return
		}
		if len(autoMatches) == 1 {
			auth := autoMatches[0]
			scrubValues = append(scrubValues, auth.ScrubValues...)
			matchedSecretSlug = auth.Metadata.Slug
			matchedSecretID = auth.Metadata.ID
			allowInsecureTLS = auth.Metadata.AllowInsecureTLS
			if vault.TargetExplicitlyAllowsRestricted(finalURL.String(), auth.Metadata.AllowedOrigins) {
				allowRestrictedIP = true
			}
			injected, err := ApplyAPIInjection(InjectionRequest{
				URL:         finalURL,
				Headers:     finalHeaders,
				Body:        finalBody,
				Payload:     auth.Payload,
				Placeholder: auth.Metadata.Placeholder,
			})
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			finalURL = injected.URL
			finalHeaders = injected.Headers
			finalBody = injected.Body
			decisionHeader = "brokered"
		}
	}

	// H-1 defense: force identity encoding on brokered requests so upstream cannot bypass
	// scrubbing using gzip/br/deflate compression.
	if len(scrubValues) > 0 {
		finalHeaders.Set("Accept-Encoding", "identity")
	}

	// Execute upstream request with SSRF-safe dialer, per-secret TLS verification (H-3),
	// strict timeout, no auto-redirect (prevent credential leak on 3xx), and capped body read (H-6).
	transport := &http.Transport{
		DialContext:           security.SafeDialContext(15*time.Second, allowRestrictedIP),
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: allowInsecureTLS, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     false,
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
	if len(finalBody) > 0 {
		bodyReader = bytes.NewReader(finalBody)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), method, finalURL.String(), bodyReader)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Failed to build upstream request")
		return
	}
	upReq.Header = finalHeaders
	upReq.Host = finalURL.Host
	if len(finalBody) > 0 {
		upReq.ContentLength = int64(len(finalBody))
		upReq.Header.Set("Content-Length", strconv.Itoa(len(finalBody)))
	} else {
		upReq.Header.Del("Content-Length")
	}

	upResp, err := client.Do(upReq)
	if err != nil {
		safeMsg := security.ScrubText(err.Error(), scrubValues)
		status := 502
		s.opts.Vault.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   optStr(matchedSecretID),
			SecretSlug: optStr(matchedSecretSlug),
			Action:     "proxy_inject",
			Target:     fmt.Sprintf("%s %s%s", method, targetURL.Scheme+"://"+targetURL.Host, targetURL.Path),
			Decision:   store.DecisionError,
			StatusCode: &status,
			Detail:     &safeMsg,
		})
		w.Header().Set("X-Lockbox-Decision", "error")
		writeJSONError(w, http.StatusBadGateway, "Upstream error: "+safeMsg)
		return
	}
	defer upResp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(upResp.Body, s.opts.MaxResponseBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "Failed to read upstream response")
		return
	}
	if int64(len(respBody)) > s.opts.MaxResponseBytes {
		respBody = respBody[:s.opts.MaxResponseBytes]
	}

	decompressed := false
	if len(scrubValues) > 0 {
		if ce := upResp.Header.Get("Content-Encoding"); ce != "" {
			if dec, ok, decErr := security.DecompressIfNeeded(respBody, ce, s.opts.MaxResponseBytes); decErr == nil && ok {
				respBody = dec
				decompressed = true
			}
		}
		// H-1 defense: byte-level scrub regardless of Content-Type.
		respBody = security.ScrubBytes(respBody, scrubValues)
	}

	for k, vals := range upResp.Header {
		lk := strings.ToLower(k)
		if lk == "transfer-encoding" || lk == "connection" || lk == "content-length" {
			continue
		}
		if decompressed && lk == "content-encoding" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, security.ScrubText(v, scrubValues))
		}
	}
	w.Header().Set("X-Lockbox-Decision", decisionHeader)
	if matchedSecretSlug != "" {
		w.Header().Set("X-Lockbox-Service", matchedSecretSlug)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))

	if decisionHeader == "brokered" {
		status := upResp.StatusCode
		detail := "Credential injected at proxy boundary"
		s.opts.Vault.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   optStr(matchedSecretID),
			SecretSlug: optStr(matchedSecretSlug),
			Action:     "proxy_inject",
			Target:     fmt.Sprintf("%s %s%s", method, targetURL.Scheme+"://"+targetURL.Host, targetURL.Path),
			Decision:   store.DecisionAllowed,
			StatusCode: &status,
			Detail:     &detail,
		})
	}

	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBody)
}

func (s *Server) writePolicyError(w http.ResponseWriter, agent store.AgentRecord, slug, target string, err error) {
	status := http.StatusForbidden
	if errors.Is(err, vault.ErrVaultLocked) {
		status = http.StatusLocked
		msg := err.Error()
		s.opts.Vault.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretSlug: optStr(slug),
			Action:     "proxy_request",
			Target:     target,
			Decision:   store.DecisionVaultLocked,
			StatusCode: &status,
			Detail:     &msg,
		})
	}
	w.Header().Set("X-Lockbox-Decision", "blocked")
	writeJSONError(w, status, err.Error())
}

func hostsMatchTunnel(reqHost, tunnelHost string, tunnelPort int) bool {
	h, pStr, err := net.SplitHostPort(reqHost)
	if err != nil {
		h = reqHost
		pStr = "443"
	}
	p, _ := strconv.Atoi(pStr)
	if p <= 0 {
		p = 443
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	th := strings.ToLower(strings.Trim(tunnelHost, "[]"))
	return h == th && p == tunnelPort
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// bufferedResponseWriter captures an inner HTTPS response so we can serialize it cleanly
// onto the decrypted TLS tunnel socket.
type bufferedResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (b *bufferedResponseWriter) Header() http.Header { return b.header }
func (b *bufferedResponseWriter) WriteHeader(code int) {
	b.status = code
}
func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	return b.body.Write(p)
}

func (b *bufferedResponseWriter) writeTo(w io.Writer) error {
	resp := &http.Response{
		StatusCode:    b.status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        b.header,
		Body:          io.NopCloser(bytes.NewReader(b.body.Bytes())),
		ContentLength: int64(b.body.Len()),
	}
	return resp.Write(w)
}
