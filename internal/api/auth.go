package api

import (
	"net/http"
	"strings"
	"sync"
	"time"

	lcrypto "github.com/makerstufferupper/lockbox/internal/crypto"
)

const (
	AdminCookieName = "lockbox_admin_session"
	CSRFHeaderName  = "X-Lockbox-CSRF"
)

type adminSession struct {
	id         string
	createdAt  time.Time
	lastSeenAt time.Time
}

// AdminSessionManager tracks in-memory admin sessions (lba_* tokens).
// Supports both HttpOnly cookies (for the optional Web UI) and Authorization: Bearer lba_*
// (for the Go CLI), while strictly rejecting lbx_* agent tokens on admin routes.
type AdminSessionManager struct {
	mu          sync.Mutex
	sessions    map[string]*adminSession
	ttl         time.Duration
	maxSessions int
}

func NewAdminSessionManager(ttl time.Duration, maxSessions int) *AdminSessionManager {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	if maxSessions <= 0 {
		maxSessions = 32
	}
	return &AdminSessionManager{
		sessions:    make(map[string]*adminSession),
		ttl:         ttl,
		maxSessions: maxSessions,
	}
}

func (m *AdminSessionManager) Create() (string, error) {
	id, err := lcrypto.GenerateAdminSessionToken()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.evictExpiredLocked(now)
	if len(m.sessions) >= m.maxSessions {
		// Evict oldest session
		var oldestID string
		var oldestTime time.Time
		for k, s := range m.sessions {
			if oldestID == "" || s.lastSeenAt.Before(oldestTime) {
				oldestID = k
				oldestTime = s.lastSeenAt
			}
		}
		if oldestID != "" {
			delete(m.sessions, oldestID)
		}
	}
	m.sessions[id] = &adminSession{id: id, createdAt: now, lastSeenAt: now}
	return id, nil
}

func (m *AdminSessionManager) Validate(id string) bool {
	if !strings.HasPrefix(id, "lba_") {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return false
	}
	now := time.Now()
	if now.Sub(s.lastSeenAt) > m.ttl {
		delete(m.sessions, id)
		return false
	}
	s.lastSeenAt = now
	return true
}

func (m *AdminSessionManager) Delete(id string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

func (m *AdminSessionManager) ClearAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions = make(map[string]*adminSession)
}

func (m *AdminSessionManager) evictExpiredLocked(now time.Time) {
	for k, s := range m.sessions {
		if now.Sub(s.lastSeenAt) > m.ttl {
			delete(m.sessions, k)
		}
	}
}

// ExtractAdminToken pulls an admin session token from either Authorization: Bearer lba_* (CLI)
// or the HttpOnly cookie (Web UI). Returns (token, usedCookie, isAgentToken).
func ExtractAdminToken(r *http.Request) (token string, usedCookie bool, isAgentToken bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if strings.HasPrefix(tok, "lbx_") {
			return "", false, true
		}
		if strings.HasPrefix(tok, "lba_") {
			return tok, false, false
		}
	}
	if c, err := r.Cookie(AdminCookieName); err == nil && c.Value != "" {
		return c.Value, true, false
	}
	return "", false, false
}

func SetAdminCookie(w http.ResponseWriter, sessionID string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     AdminCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   12 * 60 * 60,
	})
}

func ClearAdminCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     AdminCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
