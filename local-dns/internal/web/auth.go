package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
)

const (
	sessionCookieName = "localdns_session"
	sessionTTL        = 24 * time.Hour
	maxSessions       = 64
	maxLoginFailures  = 5
	loginLockWindow   = 10 * time.Minute
	maxFailedIPs      = 1024
	minPasswordLen    = 8
	csrfHeaderName    = "X-Requested-With"
	csrfHeaderValue   = "LocalDNS"
)

// dummyBcryptHash is compared when a login username does not match to mitigate timing-based username enumeration.
var dummyBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("localdns-dummy-timing-guard"), bcrypt.DefaultCost)

type sessionEntry struct {
	username  string
	role      string
	expiresAt time.Time
}

type loginFailEntry struct {
	count   int
	resetAt time.Time
}

type authManager struct {
	mu           sync.RWMutex
	sessions     map[string]sessionEntry
	failedLogins map[string]loginFailEntry
}

func newAuthManager() *authManager {
	return &authManager{
		sessions:     make(map[string]sessionEntry),
		failedLogins: make(map[string]loginFailEntry),
	}
}

func (a *authManager) CreateSession(username string) (string, time.Time, error) {
	return a.CreateSessionWithRole(username, "admin")
}

func (a *authManager) CreateSessionWithRole(username, role string) (string, time.Time, error) {
	if role != "admin" && role != "parent" && role != "viewer" {
		role = "viewer"
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, fmt.Errorf("session token rand: %w", err)
	}
	token := hex.EncodeToString(raw[:])
	now := time.Now().UTC()
	exp := now.Add(sessionTTL)

	a.mu.Lock()
	defer a.mu.Unlock()

	for k, v := range a.sessions {
		if now.After(v.expiresAt) {
			delete(a.sessions, k)
		}
	}
	for len(a.sessions) >= maxSessions {
		var oldestKey string
		var oldestExp time.Time
		for k, v := range a.sessions {
			if oldestKey == "" || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(a.sessions, oldestKey)
	}

	a.sessions[token] = sessionEntry{username: username, role: role, expiresAt: exp}
	return token, exp, nil
}

func (a *authManager) ValidateSession(token string) (string, bool) {
	u, _, ok := a.ValidateSessionWithRole(token)
	return u, ok
}

func (a *authManager) ValidateSessionWithRole(token string) (string, string, bool) {
	if len(token) != 64 {
		return "", "", false
	}
	now := time.Now().UTC()

	a.mu.RLock()
	entry, ok := a.sessions[token]
	a.mu.RUnlock()
	if !ok {
		return "", "", false
	}
	if now.After(entry.expiresAt) {
		a.mu.Lock()
		delete(a.sessions, token)
		a.mu.Unlock()
		return "", "", false
	}
	role := entry.role
	if role == "" {
		role = "admin"
	}
	return entry.username, role, true
}

func (a *authManager) DeleteSession(token string) {
	if token == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

func (a *authManager) InvalidateAllSessions() {
	a.mu.Lock()
	a.sessions = make(map[string]sessionEntry)
	a.mu.Unlock()
}

func (a *authManager) IsRateLimited(ip string) (bool, time.Duration) {
	if ip == "" {
		return false, 0
	}
	now := time.Now().UTC()
	a.mu.RLock()
	entry, ok := a.failedLogins[ip]
	a.mu.RUnlock()
	if !ok {
		return false, 0
	}
	if now.After(entry.resetAt) {
		a.mu.Lock()
		if cur, exists := a.failedLogins[ip]; exists && now.After(cur.resetAt) {
			delete(a.failedLogins, ip)
		}
		a.mu.Unlock()
		return false, 0
	}
	if entry.count >= maxLoginFailures {
		return true, time.Until(entry.resetAt)
	}
	return false, 0
}

func (a *authManager) RecordLoginFailure(ip string) {
	if ip == "" {
		return
	}
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()

	entry, ok := a.failedLogins[ip]
	if !ok || now.After(entry.resetAt) {
		if len(a.failedLogins) >= maxFailedIPs {
			for k, v := range a.failedLogins {
				if now.After(v.resetAt) {
					delete(a.failedLogins, k)
				}
			}
			if len(a.failedLogins) >= maxFailedIPs {
				var oldestKey string
				var oldestReset time.Time
				for k, v := range a.failedLogins {
					if oldestKey == "" || v.resetAt.Before(oldestReset) {
						oldestKey = k
						oldestReset = v.resetAt
					}
				}
				if oldestKey != "" {
					delete(a.failedLogins, oldestKey)
				}
			}
		}
		a.failedLogins[ip] = loginFailEntry{count: 1, resetAt: now.Add(loginLockWindow)}
		return
	}
	entry.count++
	a.failedLogins[ip] = entry
}

func (a *authManager) ClearLoginFailures(ip string) {
	if ip == "" {
		return
	}
	a.mu.Lock()
	delete(a.failedLogins, ip)
	a.mu.Unlock()
}

func extractRemoteIP(remoteAddr string) string {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if idx := strings.IndexByte(raw, '%'); idx >= 0 {
		raw = raw[:idx]
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	return raw
}

// isPrivateOrLoopback reports whether remoteAddr belongs to loopback, RFC1918/ULA private LAN, or link-local ranges.
func isPrivateOrLoopback(remoteAddr string) bool {
	ipStr := extractRemoteIP(remoteAddr)
	if ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// effectiveClientIP returns the real client IP for rate-limiting and public-access checks.
// When the direct peer is a private/loopback reverse proxy (e.g. Caddy on OPNsense) sending X-Forwarded-For,
// it extracts the rightmost non-private IP (or leftmost IP if all hops are private).
// For public direct peers, X-Forwarded-For is completely ignored to prevent IP spoofing.
func effectiveClientIP(r *http.Request) string {
	directIP := extractRemoteIP(r.RemoteAddr)
	if !isPrivateOrLoopback(r.RemoteAddr) {
		return directIP
	}
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff == "" {
		return directIP
	}
	parts := strings.Split(xff, ",")
	var firstValid string
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(parts[i])
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
			return addr.String()
		}
		firstValid = addr.String()
	}
	if firstValid != "" {
		return firstValid
	}
	return directIP
}

func isEffectiveClientPrivate(r *http.Request) bool {
	if !isPrivateOrLoopback(r.RemoteAddr) {
		return false
	}
	return isPrivateOrLoopback(effectiveClientIP(r))
}

func isRequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if isPrivateOrLoopback(r.RemoteAddr) {
		xfp := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
		if strings.EqualFold(xfp, "https") {
			return true
		}
	}
	return false
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isRequestHTTPS(r),
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isRequestHTTPS(r),
	})
}

func readSessionCookie(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(c.Value)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security response headers for Admin UI and API.
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if isRequestHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		// Reject raw path-traversal segments before evaluating any route exemptions.
		if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawPath, "..") {
			writeError(w, http.StatusBadRequest, "Ungültiger Pfad")
			return
		}

		// When block_mode == "page", redirect (or directly serve) the block page for foreign HTTP Host headers.
		if s.maybeRedirectBlockedHost(w, r) {
			return
		}

		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if isAPI {
			h.Set("Cache-Control", "no-store")
		}

		// Public token-authenticated endpoints (/dns-query/<token>, /setup/<token> + /setup.js)
		// and HMAC-authenticated Multi-Site Cluster endpoints (/api/cluster/sync, /api/cluster/push, /api/cluster/update)
		// bypass the Admin-UI public-IP guard and Admin session check (they enforce their own cryptographic auth).
		if strings.HasPrefix(r.URL.Path, "/dns-query/") ||
			strings.HasPrefix(r.URL.Path, "/setup/") ||
			r.URL.Path == "/setup.js" ||
			r.URL.Path == "/blocked" ||
			r.URL.Path == "/blocked.webmanifest" ||
			r.URL.Path == "/icon-192.png" ||
			r.URL.Path == "/icon-512.png" ||
			r.URL.Path == "/blockpage-ca.crt" ||
			r.URL.Path == "/health/dns" ||
			r.URL.Path == "/unlock/approve" ||
			r.URL.Path == "/api/unlock/request" ||
			r.URL.Path == "/api/unlock/status" ||
			r.URL.Path == "/api/unlock/pin" ||
			r.URL.Path == "/api/vouchers/redeem" ||
			r.URL.Path == "/api/bank/redeem" ||
			r.URL.Path == "/api/chores/claim" ||
			r.URL.Path == "/api/cluster/sync" ||
			r.URL.Path == "/api/cluster/push" ||
			r.URL.Path == "/api/cluster/update" {
			next.ServeHTTP(w, r)
			return
		}

		// Scoped Bearer API tokens (Home Assistant, Homepage, Dashy, scripts).
		// Bearer tokens are immune to browser cookie CSRF, so they bypass X-Requested-With when valid and authorized.
		if isAPI {
			if tokPresent, tokOK, tokErr := s.validateBearerToken(r); tokPresent {
				if !tokOK {
					status := http.StatusUnauthorized
					if strings.Contains(tokErr, "Berechtigung") {
						status = http.StatusForbidden
					}
					writeError(w, status, tokErr)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
		}

		// CSRF protection on all state-changing API requests.
		if isAPI && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodPatch) {
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
				writeError(w, http.StatusForbidden, "Cross-Site-Anfrage blockiert (CSRF-Schutz)")
				return
			}
			if r.Header.Get(csrfHeaderName) != csrfHeaderValue {
				writeError(w, http.StatusForbidden, "Fehlender Sicherheits-Header (X-Requested-With: LocalDNS)")
				return
			}
		}

		cfg := s.store.Snapshot()
		authActive := cfg.Auth.Enabled && cfg.Auth.PasswordHash != ""
		clientPrivate := isEffectiveClientPrivate(r)

		// Protect unauthenticated Admin UI from public/internet exposure.
		if !authActive && !clientPrivate {
			if isAPI {
				writeError(w, http.StatusForbidden, "Externer Zugriff auf das Admin-Interface ist ohne aktivierten Passwort-Login gesperrt. Bitte im lokalen Netzwerk unter Einstellungen -> Sicherheit ein Passwort festlegen.")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<!DOCTYPE html><html lang='de'><head><meta charset='utf-8'><title>403 Zugriff verweigert</title>" +
				"<style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;margin:0}" +
				".box{background:#151e30;border:1px solid #23304a;border-radius:12px;padding:28px;max-width:520px}" +
				"h1{margin:0 0 10px;font-size:20px;color:#f43f5e}p{color:#8b9bb4;line-height:1.5;margin:8px 0}</style></head><body><div class='box'>" +
				"<h1>403 — Zugriff verweigert</h1>" +
				"<p>Das LocalDNS Admin-Interface ist aus Sicherheitsgründen von außerhalb des lokalen Netzwerks gesperrt, solange kein Passwort-Login aktiviert ist.</p>" +
				"<p>Aktiviere im lokalen Netzwerk unter <strong>Einstellungen → Sicherheit &amp; Login</strong> ein Admin-Passwort.</p></div></body></html>"))
			return
		}

		// Enforce session authentication and role-based authorization on all protected /api/* routes when enabled.
		if authActive && isAPI {
			switch r.URL.Path {
			case "/api/auth/status", "/api/auth/login", "/api/auth/logout":
				// Public auth endpoints
			default:
				_, role, ok := s.auth.ValidateSessionWithRole(readSessionCookie(r))
				if !ok {
					writeError(w, http.StatusUnauthorized, "Anmeldung erforderlich")
					return
				}
				if !isRoleAllowed(role, r.Method, r.URL.Path) {
					writeError(w, http.StatusForbidden, "Unzureichende Berechtigung für diese Rolle")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	enabled := cfg.Auth.Enabled && cfg.Auth.PasswordHash != ""
	authenticated := !enabled
	username := ""
	role := "admin"

	if enabled {
		if u, rl, ok := s.auth.ValidateSessionWithRole(readSessionCookie(r)); ok {
			authenticated = true
			username = u
			role = rl
		}
	} else {
		username = cfg.Auth.Username
		if username == "" {
			username = "admin"
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        enabled,
		"authenticated":  authenticated,
		"username":       username,
		"role":           role,
		"totp_enabled":   cfg.Auth.TOTPEnabled && cfg.Auth.TOTPSecret != "",
		"client_private": isPrivateOrLoopback(r.RemoteAddr),
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	if !cfg.Auth.Enabled || cfg.Auth.PasswordHash == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"enabled":       false,
		})
		return
	}

	clientIP := effectiveClientIP(r)
	if limited, retryAfter := s.auth.IsRateLimited(clientIP); limited {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("Zu viele fehlgeschlagene Anmeldeversuche. Bitte in %d Sekunden erneut versuchen.", secs))
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	expectedUser := cfg.Auth.Username
	if expectedUser == "" {
		expectedUser = "admin"
	}
	gotUser := strings.TrimSpace(body.Username)
	userMatch := subtle.ConstantTimeCompare([]byte(gotUser), []byte(expectedUser)) == 1
	matchedRole := "admin"
	isPrimary := userMatch

	hashToCheck := []byte(cfg.Auth.PasswordHash)
	if !userMatch {
		hashToCheck = dummyBcryptHash
		for _, acct := range cfg.Auth.Users {
			if subtle.ConstantTimeCompare([]byte(gotUser), []byte(acct.Username)) == 1 && acct.PasswordHash != "" {
				userMatch = true
				isPrimary = false
				matchedRole = acct.Role
				if matchedRole == "" {
					matchedRole = "viewer"
				}
				hashToCheck = []byte(acct.PasswordHash)
				break
			}
		}
	}
	passErr := bcrypt.CompareHashAndPassword(hashToCheck, []byte(body.Password))

	if !userMatch || passErr != nil {
		s.auth.RecordLoginFailure(clientIP)
		log.Printf("[auth] Fehlgeschlagener Login-Versuch von %s (Benutzer: %q)", clientIP, gotUser)
		writeError(w, http.StatusUnauthorized, "Ungültiger Benutzername oder falsches Passwort")
		return
	}

	if isPrimary && cfg.Auth.TOTPEnabled && cfg.Auth.TOTPSecret != "" {
		if !verifyTOTP(cfg.Auth.TOTPSecret, body.TOTPCode, time.Now()) {
			s.auth.RecordLoginFailure(clientIP)
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "Ungültiger oder fehlender 2FA-Code (Authenticator-App)",
				"totp_required": true,
			})
			return
		}
	}

	s.auth.ClearLoginFailures(clientIP)
	token, exp, err := s.auth.CreateSessionWithRole(gotUser, matchedRole)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Sitzung konnte nicht erstellt werden")
		return
	}
	setSessionCookie(w, r, token, exp)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"enabled":       true,
		"username":      gotUser,
		"role":          matchedRole,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if tok := readSessionCookie(r); tok != "" {
		s.auth.DeleteSession(tok)
	}
	clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleUpdateAuthPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled         bool   `json:"enabled"`
		Username        string `json:"username"`
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := s.store.Snapshot()
	currentlyEnabled := cfg.Auth.Enabled && cfg.Auth.PasswordHash != ""

	// Verify current password before modifying or disabling an existing login.
	if currentlyEnabled {
		if body.CurrentPassword == "" {
			writeError(w, http.StatusBadRequest, "Bitte das aktuelle Passwort zur Bestätigung eingeben")
			return
		}
		if err := bcrypt.CompareHashAndPassword([]byte(cfg.Auth.PasswordHash), []byte(body.CurrentPassword)); err != nil {
			writeError(w, http.StatusUnauthorized, "Aktuelles Passwort ist falsch")
			return
		}
	}

	username := strings.TrimSpace(body.Username)
	if username == "" {
		username = cfg.Auth.Username
		if username == "" {
			username = "admin"
		}
	}
	if len(username) > 64 {
		writeError(w, http.StatusBadRequest, "Benutzername darf maximal 64 Zeichen lang sein")
		return
	}

	if !body.Enabled {
		if err := s.store.Update(func(c *config.Config) error {
			c.Auth = config.AuthConfig{
				Enabled:      false,
				Username:     username,
				PasswordHash: "",
				TOTPEnabled:  false,
				TOTPSecret:   "",
				APITokens:    c.Auth.APITokens,
			}
			return nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.auth.InvalidateAllSessions()
		clearSessionCookie(w, r)
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":       false,
			"authenticated": true,
			"username":      username,
		})
		return
	}

	newHash := cfg.Auth.PasswordHash
	if body.NewPassword != "" {
		if len(body.NewPassword) < minPasswordLen {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Passwort muss mindestens %d Zeichen lang sein", minPasswordLen))
			return
		}
		if len(body.NewPassword) > 72 {
			writeError(w, http.StatusBadRequest, "Passwort darf maximal 72 Zeichen lang sein")
			return
		}
		hashed, err := bcrypt.GenerateFromPassword([]byte(body.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Passwort-Hash konnte nicht erzeugt werden")
			return
		}
		newHash = string(hashed)
	} else if newHash == "" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Bitte ein neues Passwort mit mindestens %d Zeichen angeben", minPasswordLen))
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Auth = config.AuthConfig{
			Enabled:      true,
			Username:     username,
			PasswordHash: newHash,
			TOTPEnabled:  c.Auth.TOTPEnabled,
			TOTPSecret:   c.Auth.TOTPSecret,
			APITokens:    c.Auth.APITokens,
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Rotate sessions on password/auth update and sign the current admin right in.
	s.auth.InvalidateAllSessions()
	token, exp, err := s.auth.CreateSession(username)
	if err == nil {
		setSessionCookie(w, r, token, exp)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":       true,
		"authenticated": true,
		"username":      username,
	})
}

// canServeAdminOnPublicPort controls whether a non-proxy request arriving on shared HTTP/HTTPS ports (:80/:443)
// may reach the admin UI instead of receiving a neutral 404.
func (s *Server) canServeAdminOnPublicPort(r *http.Request, tlsDomain string) bool {
	if isEffectiveClientPrivate(r) {
		return true
	}
	normTLS := config.NormalizeDomain(tlsDomain)
	if normTLS == "" || strings.HasPrefix(normTLS, "*.") {
		return false
	}
	reqHost := r.Host
	if h, _, err := net.SplitHostPort(reqHost); err == nil {
		reqHost = h
	}
	reqHost = strings.Trim(reqHost, "[]")
	return config.NormalizeDomain(reqHost) == normTLS
}

// sanitizeRedirectURI prevents protocol-relative open redirects (e.g. "//evil.com/foo") in Location headers.
func sanitizeRedirectURI(uri string) string {
	if uri == "" {
		return "/"
	}
	// Strip CR/LF just in case
	uri = strings.ReplaceAll(uri, "\r", "")
	uri = strings.ReplaceAll(uri, "\n", "")
	for strings.HasPrefix(uri, "//") || strings.HasPrefix(uri, "/\\") {
		uri = "/" + strings.TrimLeft(uri, "/\\")
	}
	if !strings.HasPrefix(uri, "/") {
		return "/" + uri
	}
	return uri
}
