package browser

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
	"github.com/makerstufferupper/lockbox/internal/security"
	"github.com/makerstufferupper/lockbox/internal/store"
	"github.com/makerstufferupper/lockbox/internal/vault"
)

// ErrBrowserDisabled is returned when no optional Chromium CDP sidecar is configured.
var ErrBrowserDisabled = errors.New("browser broker is not enabled (set LOCKBOX_CDP_URL to a Chromium CDP sidecar, e.g. docker compose --profile browser up -d)")

type Options struct {
	Vault               *vault.Service
	CDPURL              string
	RestrictToGrants    bool
	AllowScreenshots    *bool
	MaxSessionsPerAgent int
	IdleSeconds         int
}

type SnapshotElement struct {
	Tag         string  `json:"tag"`
	Type        *string `json:"type"`
	Name        *string `json:"name"`
	ID          *string `json:"id"`
	Role        *string `json:"role"`
	Placeholder *string `json:"placeholder"`
	Text        string  `json:"text"`
	Selector    string  `json:"selector"`
	Value       *string `json:"value"`
}

type Snapshot struct {
	SessionID   string            `json:"sessionId"`
	URL         string            `json:"url"`
	Origin      string            `json:"origin"`
	Title       string            `json:"title"`
	TextPreview string            `json:"textPreview"`
	Elements    []SnapshotElement `json:"elements"`
}

type FillLoginResult struct {
	SessionID      string `json:"sessionId"`
	Origin         string `json:"origin"`
	URL            string `json:"url"`
	Title          string `json:"title"`
	FilledUsername bool   `json:"filledUsername"`
	FilledPassword bool   `json:"filledPassword"`
	FilledTOTP     bool   `json:"filledTotp"`
	Submitted      bool   `json:"submitted"`
}

type ScreenshotResult struct {
	MimeType   string `json:"mimeType"`
	DataBase64 string `json:"dataBase64"`
}

type cdpSession struct {
	id               string
	agentID          string
	browserContextID string
	targetID         string
	cdpSessionID     string
	lastUsedAt       time.Time
	scrubValues      map[string]struct{}
	allowInsecureTLS bool
}

// Broker implements model-blind browser automation against an isolated, optional
// remote Chromium sidecar over Chrome DevTools Protocol (CDP).
// Security: Chromium runs in a separate unprivileged container with zero access to
// lockboxd RAM, SQLite, or Root CA keys (fixes A-3).
type Broker struct {
	opts Options

	mu       sync.Mutex
	conn     *cdpConn
	sessions map[string]*cdpSession
	stopCh   chan struct{}
}

func NewBroker(opts Options) *Broker {
	if opts.MaxSessionsPerAgent <= 0 {
		opts.MaxSessionsPerAgent = 4
	}
	if opts.IdleSeconds <= 0 {
		opts.IdleSeconds = 600
	}
	b := &Broker{
		opts:     opts,
		sessions: make(map[string]*cdpSession),
		stopCh:   make(chan struct{}),
	}
	go b.reapLoop()
	return b
}

func (b *Broker) Enabled() bool {
	return strings.TrimSpace(b.opts.CDPURL) != ""
}

func (b *Broker) Shutdown() {
	close(b.stopCh)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		for _, s := range b.sessions {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = b.conn.call(ctx, "", "Target.disposeBrowserContext", map[string]any{
				"browserContextId": s.browserContextID,
			})
			cancel()
		}
		_ = b.conn.close()
		b.conn = nil
	}
	b.sessions = make(map[string]*cdpSession)
}

func (b *Broker) reapLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.stopCh:
			return
		case <-ticker.C:
			b.reapIdle()
		}
	}
}

func (b *Broker) reapIdle() {
	cutoff := time.Now().Add(-time.Duration(b.opts.IdleSeconds) * time.Second)
	b.mu.Lock()
	var expired []*cdpSession
	for id, s := range b.sessions {
		if s.lastUsedAt.Before(cutoff) {
			expired = append(expired, s)
			delete(b.sessions, id)
		}
	}
	conn := b.conn
	b.mu.Unlock()

	if conn != nil {
		for _, s := range expired {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _ = conn.call(ctx, "", "Target.disposeBrowserContext", map[string]any{
				"browserContextId": s.browserContextID,
			})
			cancel()
		}
	}
}

func (b *Broker) ensureConn(ctx context.Context) (*cdpConn, error) {
	if !b.Enabled() {
		return nil, ErrBrowserDisabled
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil && !b.conn.isClosed() {
		return b.conn, nil
	}
	wsURL, err := discoverBrowserWSURL(ctx, b.opts.CDPURL)
	if err != nil {
		return nil, fmt.Errorf("connect to Chromium CDP sidecar (%s): %w", b.opts.CDPURL, err)
	}
	c, err := dialCDP(ctx, wsURL)
	if err != nil {
		return nil, fmt.Errorf("dial CDP websocket: %w", err)
	}
	b.conn = c
	return c, nil
}

func (b *Broker) getSessionForAgent(agent store.AgentRecord, sessionID string) (*cdpSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sessions[sessionID]
	if !ok || s.agentID != agent.ID {
		return nil, fmt.Errorf("browser session %q not found for agent %q", sessionID, agent.Name)
	}
	s.lastUsedAt = time.Now()
	return s, nil
}

func (b *Broker) Open(ctx context.Context, agent store.AgentRecord, rawURL, sessionID string) (Snapshot, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return Snapshot{}, fmt.Errorf("invalid browser URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return Snapshot{}, fmt.Errorf("unsupported browser URL protocol: %s", parsed.Scheme)
	}

	// SSRF & Grant origin check (A-5 / H-6)
	granted, allowInsecureTLS, err := b.opts.Vault.IsOriginGrantedForAgent(agent, parsed.String())
	if err != nil {
		return Snapshot{}, err
	}
	if b.opts.RestrictToGrants && !granted {
		return Snapshot{}, fmt.Errorf("browser navigation blocked: origin %s is not in any secret granted to agent %q", parsed.Scheme+"://"+parsed.Host, agent.Name)
	}
	if !granted && security.OriginExplicitlyTargetsRestricted(strings.ToLower(parsed.Hostname())) {
		return Snapshot{}, fmt.Errorf("SSRF protection: blocked browser navigation to restricted host %s", parsed.Hostname())
	}

	conn, err := b.ensureConn(ctx)
	if err != nil {
		return Snapshot{}, err
	}

	var sess *cdpSession
	if sessionID != "" {
		b.mu.Lock()
		existing, ok := b.sessions[sessionID]
		b.mu.Unlock()
		if ok {
			if existing.agentID != agent.ID {
				return Snapshot{}, fmt.Errorf("browser session %q not found for agent %q", sessionID, agent.Name)
			}
			sess = existing
		}
	}

	if sess == nil {
		// Enforce max sessions per agent (H-6)
		b.mu.Lock()
		count := 0
		for _, s := range b.sessions {
			if s.agentID == agent.ID {
				count++
			}
		}
		b.mu.Unlock()
		if count >= b.opts.MaxSessionsPerAgent {
			return Snapshot{}, fmt.Errorf("agent %q reached maximum concurrent browser sessions (%d); close an existing session first", agent.Name, b.opts.MaxSessionsPerAgent)
		}

		// Create isolated BrowserContext per session
		bcRes, err := conn.call(ctx, "", "Target.createBrowserContext", map[string]any{
			"disposeOnDetach": true,
		})
		if err != nil {
			return Snapshot{}, fmt.Errorf("create browser context: %w", err)
		}
		var bcOut struct {
			BrowserContextID string `json:"browserContextId"`
		}
		_ = json.Unmarshal(bcRes, &bcOut)

		tRes, err := conn.call(ctx, "", "Target.createTarget", map[string]any{
			"url":              "about:blank",
			"browserContextId": bcOut.BrowserContextID,
			"width":            1280,
			"height":           800,
		})
		if err != nil {
			return Snapshot{}, fmt.Errorf("create target: %w", err)
		}
		var tOut struct {
			TargetID string `json:"targetId"`
		}
		_ = json.Unmarshal(tRes, &tOut)

		aRes, err := conn.call(ctx, "", "Target.attachToTarget", map[string]any{
			"targetId": tOut.TargetID,
			"flatten":  true,
		})
		if err != nil {
			return Snapshot{}, fmt.Errorf("attach target: %w", err)
		}
		var aOut struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(aRes, &aOut)

		_, _ = conn.call(ctx, aOut.SessionID, "Page.enable", nil)
		_, _ = conn.call(ctx, aOut.SessionID, "Runtime.enable", nil)
		_, _ = conn.call(ctx, aOut.SessionID, "Emulation.setDeviceMetricsOverride", map[string]any{
			"width":             1280,
			"height":            800,
			"deviceScaleFactor": 1,
			"mobile":            false,
		})
		// Per-secret TLS verification (H-3): only relax cert checks when secret explicitly opted in!
		if allowInsecureTLS {
			_, _ = conn.call(ctx, aOut.SessionID, "Security.setIgnoreCertificateErrors", map[string]any{
				"ignore": true,
			})
		}

		id := sessionID
		if id == "" {
			var rnd [8]byte
			_, _ = rand.Read(rnd[:])
			id = "sess_" + hex.EncodeToString(rnd[:])
		}
		sess = &cdpSession{
			id:               id,
			agentID:          agent.ID,
			browserContextID: bcOut.BrowserContextID,
			targetID:         tOut.TargetID,
			cdpSessionID:     aOut.SessionID,
			lastUsedAt:       time.Now(),
			scrubValues:      make(map[string]struct{}),
			allowInsecureTLS: allowInsecureTLS,
		}
		b.mu.Lock()
		b.sessions[id] = sess
		b.mu.Unlock()
	} else if allowInsecureTLS && !sess.allowInsecureTLS {
		_, _ = conn.call(ctx, sess.cdpSessionID, "Security.setIgnoreCertificateErrors", map[string]any{
			"ignore": true,
		})
		sess.allowInsecureTLS = true
	}

	navRes, err := conn.call(ctx, sess.cdpSessionID, "Page.navigate", map[string]any{
		"url": parsed.String(),
	})
	if err != nil {
		return Snapshot{}, fmt.Errorf("navigate: %w", err)
	}
	var navOut struct {
		ErrorText string `json:"errorText"`
	}
	_ = json.Unmarshal(navRes, &navOut)
	if navOut.ErrorText != "" {
		return Snapshot{}, fmt.Errorf("navigation failed: %s", navOut.ErrorText)
	}
	b.waitForReady(ctx, conn, sess.cdpSessionID, 8*time.Second)
	return b.Snapshot(ctx, agent, sess.id)
}

func (b *Broker) Snapshot(ctx context.Context, agent store.AgentRecord, sessionID string) (Snapshot, error) {
	sess, err := b.getSessionForAgent(agent, sessionID)
	if err != nil {
		return Snapshot{}, err
	}
	conn, err := b.ensureConn(ctx)
	if err != nil {
		return Snapshot{}, err
	}

	const extractJS = `(() => {
		const url = location.href || "";
		const title = document.title || "";
		const bodyText = (document.body?.innerText || "").slice(0, 6000);
		const nodes = Array.from(document.querySelectorAll("input, button, a[href], select, textarea, [role='button'], [role='textbox']")).slice(0, 120);
		const elements = nodes.map((el, idx) => {
			const tag = el.tagName.toLowerCase();
			const type = el.type ? String(el.type).toLowerCase() : null;
			const id = el.id || null;
			const name = el.getAttribute("name");
			const role = el.getAttribute("role");
			const placeholder = el.getAttribute("placeholder");
			const rawText = (el.innerText || el.getAttribute("aria-label") || el.value || "").trim().slice(0, 120);
			let selector = tag;
			if (id) selector = "#" + CSS.escape(id);
			else if (name) selector = tag + '[name="' + name.replace(/"/g, '\\"') + '"]';
			else if (type) selector = tag + '[type="' + type + '"]';
			else selector = tag + ':nth-of-type(' + (idx + 1) + ')';

			let safeValue = null;
			if (tag === "input" || tag === "textarea" || tag === "select") {
				safeValue = type === "password"
					? (el.value ? "[MASKED_PASSWORD]" : "")
					: String(el.value ?? "").slice(0, 200);
			}
			return {
				tag, type, name, id, role, placeholder,
				text: type === "password" ? "" : rawText,
				selector,
				value: safeValue,
			};
		});
		return { url, title, bodyText, elements };
	})()`

	var extracted struct {
		URL      string            `json:"url"`
		Title    string            `json:"title"`
		BodyText string            `json:"bodyText"`
		Elements []SnapshotElement `json:"elements"`
	}
	if err := b.evalJSON(ctx, conn, sess.cdpSessionID, extractJS, &extracted); err != nil {
		return Snapshot{}, err
	}

	origin := ""
	if strings.HasPrefix(extracted.URL, "http://") || strings.HasPrefix(extracted.URL, "https://") {
		origin, _ = security.ExtractOrigin(extracted.URL)
	}
	scrub := b.scrubSlice(sess)
	for i := range extracted.Elements {
		extracted.Elements[i].Text = security.ScrubText(extracted.Elements[i].Text, scrub)
		if extracted.Elements[i].Value != nil {
			v := security.ScrubText(*extracted.Elements[i].Value, scrub)
			extracted.Elements[i].Value = &v
		}
	}
	if extracted.Elements == nil {
		extracted.Elements = []SnapshotElement{}
	}

	return Snapshot{
		SessionID:   sess.id,
		URL:         security.ScrubText(extracted.URL, scrub),
		Origin:      origin,
		Title:       security.ScrubText(extracted.Title, scrub),
		TextPreview: security.ScrubText(extracted.BodyText, scrub),
		Elements:    extracted.Elements,
	}, nil
}

func (b *Broker) Click(ctx context.Context, agent store.AgentRecord, sessionID, selector string) (Snapshot, error) {
	sess, err := b.getSessionForAgent(agent, sessionID)
	if err != nil {
		return Snapshot{}, err
	}
	conn, err := b.ensureConn(ctx)
	if err != nil {
		return Snapshot{}, err
	}

	selJSON, _ := json.Marshal(selector)
	js := fmt.Sprintf(`(() => {
		const el = document.querySelector(%s);
		if (!el) return { ok: false, error: "Element not found" };
		el.click();
		return { ok: true };
	})()`, string(selJSON))

	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := b.evalJSON(ctx, conn, sess.cdpSessionID, js, &out); err != nil {
		return Snapshot{}, err
	}
	if !out.OK {
		return Snapshot{}, errors.New(out.Error)
	}
	time.Sleep(500 * time.Millisecond)
	b.waitForReady(ctx, conn, sess.cdpSessionID, 3*time.Second)
	return b.Snapshot(ctx, agent, sess.id)
}

func (b *Broker) Type(ctx context.Context, agent store.AgentRecord, sessionID, selector, text string, submit bool) (Snapshot, error) {
	sess, err := b.getSessionForAgent(agent, sessionID)
	if err != nil {
		return Snapshot{}, err
	}
	conn, err := b.ensureConn(ctx)
	if err != nil {
		return Snapshot{}, err
	}

	selJSON, _ := json.Marshal(selector)
	txtJSON, _ := json.Marshal(text)
	js := fmt.Sprintf(`(() => {
		const el = document.querySelector(%s);
		if (!el) return { ok: false, error: "Element not found" };
		el.focus();
		const proto = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value");
		if (proto && proto.set) proto.set.call(el, %s);
		else el.value = %s;
		el.dispatchEvent(new Event("input", { bubbles: true }));
		el.dispatchEvent(new Event("change", { bubbles: true }));
		if (%t) {
			if (el.form && el.form.requestSubmit) el.form.requestSubmit();
			else if (el.form) el.form.submit();
		}
		return { ok: true };
	})()`, string(selJSON), string(txtJSON), string(txtJSON), submit)

	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := b.evalJSON(ctx, conn, sess.cdpSessionID, js, &out); err != nil {
		return Snapshot{}, err
	}
	if !out.OK {
		return Snapshot{}, errors.New(out.Error)
	}
	if submit {
		time.Sleep(500 * time.Millisecond)
		b.waitForReady(ctx, conn, sess.cdpSessionID, 5*time.Second)
	}
	return b.Snapshot(ctx, agent, sess.id)
}

func (b *Broker) Screenshot(ctx context.Context, agent store.AgentRecord, sessionID string) (ScreenshotResult, error) {
	if b.opts.AllowScreenshots != nil && !*b.opts.AllowScreenshots {
		return ScreenshotResult{}, errors.New("browser screenshots are disabled by policy (LOCKBOX_BROWSER_ALLOW_SCREENSHOTS=false)")
	}
	sess, err := b.getSessionForAgent(agent, sessionID)
	if err != nil {
		return ScreenshotResult{}, err
	}
	conn, err := b.ensureConn(ctx)
	if err != nil {
		return ScreenshotResult{}, err
	}
	res, err := conn.call(ctx, sess.cdpSessionID, "Page.captureScreenshot", map[string]any{
		"format": "png",
	})
	if err != nil {
		return ScreenshotResult{}, fmt.Errorf("capture screenshot: %w", err)
	}
	var out struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return ScreenshotResult{}, err
	}
	return ScreenshotResult{MimeType: "image/png", DataBase64: out.Data}, nil
}

// FillLogin performs model-blind, live-origin-bound login injection directly inside Chromium.
func (b *Broker) FillLogin(ctx context.Context, agent store.AgentRecord, sessionID, secretRef string, submit bool) (FillLoginResult, error) {
	sess, err := b.getSessionForAgent(agent, sessionID)
	if err != nil {
		return FillLoginResult{}, err
	}
	conn, err := b.ensureConn(ctx)
	if err != nil {
		return FillLoginResult{}, err
	}

	// 1. Read the live page URL directly from Chromium (cannot be spoofed by agent args).
	var liveInfo struct {
		URL string `json:"url"`
	}
	if err := b.evalJSON(ctx, conn, sess.cdpSessionID, `({ url: location.href })`, &liveInfo); err != nil {
		return FillLoginResult{}, err
	}
	if !strings.HasPrefix(liveInfo.URL, "http://") && !strings.HasPrefix(liveInfo.URL, "https://") {
		return FillLoginResult{}, fmt.Errorf("cannot fill login on non-HTTP page: %s", liveInfo.URL)
	}
	liveOrigin, err := security.ExtractOrigin(liveInfo.URL)
	if err != nil {
		return FillLoginResult{}, err
	}

	// 2. Verify agent grant + strict exact origin match (no wildcards).
	auth, err := b.opts.Vault.ResolveWebLoginForOrigin(agent, secretRef, liveOrigin)
	if err != nil {
		return FillLoginResult{}, err
	}

	b.mu.Lock()
	for _, s := range auth.ScrubValues {
		sess.scrubValues[s] = struct{}{}
	}
	b.mu.Unlock()

	totpCode := ""
	if strings.TrimSpace(auth.Payload.TOTPSecret) != "" {
		res, err := lcrypto.GenerateTOTP(auth.Payload.TOTPSecret, time.Now())
		if err != nil {
			return FillLoginResult{}, fmt.Errorf("generate TOTP: %w", err)
		}
		totpCode = res.Code
		b.mu.Lock()
		sess.scrubValues[totpCode] = struct{}{}
		b.mu.Unlock()
	}

	// 3. Inject credentials via DOM inside Chromium without echoing values in return payload.
	argsJSON, _ := json.Marshal(map[string]any{
		"username":         auth.Payload.Username,
		"password":         auth.Payload.Password,
		"totp":             totpCode,
		"usernameSelector": auth.Payload.UsernameSelector,
		"passwordSelector": auth.Payload.PasswordSelector,
		"totpSelector":     auth.Payload.TOTPSelector,
		"submitSelector":   auth.Payload.SubmitSelector,
		"submit":           submit,
	})

	fillJS := fmt.Sprintf(`((cfg) => {
		const isVisible = (el) => {
			if (!el) return false;
			const st = getComputedStyle(el);
			if (st.display === "none" || st.visibility === "hidden") return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const setVal = (el, val) => {
			el.focus();
			const proto = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value");
			if (proto && proto.set) proto.set.call(el, val);
			else el.value = val;
			el.dispatchEvent(new Event("input", { bubbles: true }));
			el.dispatchEvent(new Event("change", { bubbles: true }));
		};
		const findFirst = (sels) => {
			for (const s of sels) {
				if (!s) continue;
				try {
					const el = document.querySelector(s);
					if (isVisible(el)) return el;
				} catch (_) {}
			}
			return null;
		};

		let filledUsername = false, filledPassword = false, filledTotp = false, submitted = false;
		if (cfg.username) {
			const u = findFirst([cfg.usernameSelector, 'input[autocomplete="username"]', 'input[name="username"]', 'input[name="user"]', 'input[name="email"]', 'input[type="email"]', 'input[id*="user" i]', 'input[id*="login" i]', 'input[type="text"]']);
			if (u) { setVal(u, cfg.username); filledUsername = true; }
		}
		const p = findFirst([cfg.passwordSelector, 'input[type="password"]', 'input[autocomplete="current-password"]', 'input[name="password"]']);
		if (p) { setVal(p, cfg.password); filledPassword = true; }
		if (cfg.totp) {
			const t = findFirst([cfg.totpSelector, 'input[autocomplete="one-time-code"]', 'input[name*="otp" i]', 'input[name*="totp" i]', 'input[name*="2fa" i]', 'input[name*="code" i]', 'input[id*="otp" i]']);
			if (t) { setVal(t, cfg.totp); filledTotp = true; }
		}
		if (!filledUsername && !filledPassword && !filledTotp) {
			return { ok: false, error: "No visible login fields found on current page" };
		}
		if (cfg.submit) {
			const btn = findFirst([cfg.submitSelector, 'button[type="submit"]', 'input[type="submit"]', 'button']);
			if (btn) { btn.click(); submitted = true; }
			else if (p && p.form) {
				if (p.form.requestSubmit) p.form.requestSubmit(); else p.form.submit();
				submitted = true;
			}
		}
		return { ok: true, filledUsername, filledPassword, filledTotp, submitted };
	})(%s)`, string(argsJSON))

	var fillOut struct {
		OK             bool   `json:"ok"`
		Error          string `json:"error"`
		FilledUsername bool   `json:"filledUsername"`
		FilledPassword bool   `json:"filledPassword"`
		FilledTOTP     bool   `json:"filledTotp"`
		Submitted      bool   `json:"submitted"`
	}
	if err := b.evalJSON(ctx, conn, sess.cdpSessionID, fillJS, &fillOut); err != nil {
		safe := security.ScrubText(err.Error(), b.scrubSlice(sess))
		status := 500
		b.opts.Vault.RecordAudit(store.AuditRecord{
			AgentID:    &agent.ID,
			AgentName:  &agent.Name,
			SecretID:   &auth.Metadata.ID,
			SecretSlug: &auth.Metadata.Slug,
			Action:     "browser_fill_login",
			Target:     liveOrigin,
			Decision:   store.DecisionError,
			StatusCode: &status,
			Detail:     &safe,
		})
		return FillLoginResult{}, errors.New(safe)
	}
	if !fillOut.OK {
		return FillLoginResult{}, errors.New(security.ScrubText(fillOut.Error, b.scrubSlice(sess)))
	}

	if fillOut.Submitted {
		time.Sleep(800 * time.Millisecond)
		b.waitForReady(ctx, conn, sess.cdpSessionID, 5*time.Second)
	}

	var post struct {
		URL   string `json:"url"`
		Title string `json:"title"`
	}
	_ = b.evalJSON(ctx, conn, sess.cdpSessionID, `({ url: location.href, title: document.title })`, &post)

	status := 200
	detail := fmt.Sprintf("Filled user=%t pass=%t totp=%t submitted=%t", fillOut.FilledUsername, fillOut.FilledPassword, fillOut.FilledTOTP, fillOut.Submitted)
	b.opts.Vault.RecordAudit(store.AuditRecord{
		AgentID:    &agent.ID,
		AgentName:  &agent.Name,
		SecretID:   &auth.Metadata.ID,
		SecretSlug: &auth.Metadata.Slug,
		Action:     "browser_fill_login",
		Target:     liveOrigin,
		Decision:   store.DecisionAllowed,
		StatusCode: &status,
		Detail:     &detail,
	})

	scrub := b.scrubSlice(sess)
	return FillLoginResult{
		SessionID:      sess.id,
		Origin:         liveOrigin,
		URL:            security.ScrubText(post.URL, scrub),
		Title:          security.ScrubText(post.Title, scrub),
		FilledUsername: fillOut.FilledUsername,
		FilledPassword: fillOut.FilledPassword,
		FilledTOTP:     fillOut.FilledTOTP,
		Submitted:      fillOut.Submitted,
	}, nil
}

func (b *Broker) CloseSession(ctx context.Context, agent store.AgentRecord, sessionID string) bool {
	b.mu.Lock()
	sess, ok := b.sessions[sessionID]
	if !ok || sess.agentID != agent.ID {
		b.mu.Unlock()
		return false
	}
	delete(b.sessions, sessionID)
	conn := b.conn
	b.mu.Unlock()

	if conn != nil {
		_, _ = conn.call(ctx, "", "Target.disposeBrowserContext", map[string]any{
			"browserContextId": sess.browserContextID,
		})
	}
	return true
}

func (b *Broker) scrubSlice(sess *cdpSession) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(sess.scrubValues))
	for v := range sess.scrubValues {
		out = append(out, v)
	}
	return out
}

func (b *Broker) waitForReady(ctx context.Context, conn *cdpConn, cdpSessionID string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		var state string
		if err := b.evalJSON(ctx, conn, cdpSessionID, `document.readyState`, &state); err == nil {
			if state == "complete" || state == "interactive" {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (b *Broker) evalJSON(ctx context.Context, conn *cdpConn, cdpSessionID, expr string, target any) error {
	res, err := conn.call(ctx, cdpSessionID, "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"returnByValue": true,
		"awaitPromise":  true,
	})
	if err != nil {
		return err
	}
	var evalOut struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(res, &evalOut); err != nil {
		return err
	}
	if evalOut.ExceptionDetails != nil {
		return errors.New(evalOut.ExceptionDetails.Text)
	}
	if len(evalOut.Result.Value) == 0 {
		return nil
	}
	return json.Unmarshal(evalOut.Result.Value, target)
}

// ---- Minimal CDP WebSocket JSON-RPC Client ----

func discoverBrowserWSURL(ctx context.Context, cdpBase string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(cdpBase), "/")
	if strings.HasPrefix(trimmed, "ws://") || strings.HasPrefix(trimmed, "wss://") {
		return trimmed, nil
	}
	baseU, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	// Chromium rejects non-IP, non-localhost Host headers (e.g. Docker service name "browser:9222").
	// Resolve DNS hostname to an IP literal so both /json/version and WebSocket Upgrade succeed cleanly.
	if host := baseU.Hostname(); host != "" && host != "localhost" && net.ParseIP(host) == nil {
		if addrs, err := net.DefaultResolver.LookupHost(ctx, host); err == nil && len(addrs) > 0 {
			port := baseU.Port()
			if port == "" {
				if baseU.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
			baseU.Host = net.JoinHostPort(addrs[0], port)
			trimmed = strings.TrimRight(baseU.String(), "/")
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimmed+"/json/version", nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("CDP /json/version returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var meta struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return "", err
	}
	if meta.WebSocketDebuggerURL == "" {
		return "", errors.New("CDP /json/version missing webSocketDebuggerUrl")
	}
	// Rewrite host in case Chromium reports localhost:9222 inside another container
	wsU, err := url.Parse(meta.WebSocketDebuggerURL)
	if err == nil && baseU.Host != "" {
		wsU.Host = baseU.Host
		return wsU.String(), nil
	}
	return meta.WebSocketDebuggerURL, nil
}

type cdpMsg struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    any             `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type cdpConn struct {
	ws      *websocket.Conn
	nextID  atomic.Int64
	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[int64]chan cdpMsg
	closed  atomic.Bool
}

func dialCDP(ctx context.Context, wsURL string) (*cdpConn, error) {
	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(32 * 1024 * 1024)
	c := &cdpConn{
		ws:      ws,
		pending: make(map[int64]chan cdpMsg),
	}
	go c.readLoop()
	return c, nil
}

func (c *cdpConn) isClosed() bool { return c.closed.Load() }

func (c *cdpConn) close() error {
	c.closed.Store(true)
	return c.ws.Close(websocket.StatusNormalClosure, "shutdown")
}

func (c *cdpConn) readLoop() {
	defer func() {
		c.closed.Store(true)
		c.pendMu.Lock()
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		c.pendMu.Unlock()
	}()
	for {
		_, data, err := c.ws.Read(context.Background())
		if err != nil {
			return
		}
		var msg cdpMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		if msg.ID != 0 {
			c.pendMu.Lock()
			ch, ok := c.pending[msg.ID]
			if ok {
				delete(c.pending, msg.ID)
			}
			c.pendMu.Unlock()
			if ok {
				ch <- msg
			}
		}
	}
}

func (c *cdpConn) call(ctx context.Context, sessionID, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	ch := make(chan cdpMsg, 1)
	c.pendMu.Lock()
	c.pending[id] = ch
	c.pendMu.Unlock()

	payload, err := json.Marshal(cdpMsg{
		ID:        id,
		SessionID: sessionID,
		Method:    method,
		Params:    params,
	})
	if err != nil {
		return nil, err
	}

	c.writeMu.Lock()
	err = c.ws.Write(ctx, websocket.MessageText, payload)
	c.writeMu.Unlock()
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("CDP connection closed")
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("CDP %s error (%d): %s", method, resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, ctx.Err()
	}
}
