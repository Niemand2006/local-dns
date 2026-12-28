package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
)

const (
	ScopeReadStatus     = "read:status"
	ScopeReadQueries    = "read:queries"
	ScopeWritePause     = "write:pause"
	ScopeWriteTempAllow = "write:temp-allow"
)

var validAPITokenScopes = map[string]bool{
	ScopeReadStatus:     true,
	ScopeReadQueries:    true,
	ScopeWritePause:     true,
	ScopeWriteTempAllow: true,
}

func hashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func extractBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if strings.HasPrefix(tok, "ldns_") {
			return tok
		}
	}
	return ""
}

func requiredScopeForRequest(method, path string) string {
	if method == http.MethodGet {
		switch path {
		case "/api/status", "/api/stats/history", "/api/groups", "/api/groups/budgets", "/api/devices", "/api/updater", "/api/cluster":
			return ScopeReadStatus
		case "/api/queries", "/api/clients/stats", "/api/clients/diagnose":
			return ScopeReadQueries
		}
	}
	if method == http.MethodPost {
		switch path {
		case "/api/blocking/pause", "/api/blocking/toggle":
			return ScopeWritePause
		case "/api/temp-allows":
			return ScopeWriteTempAllow
		}
		if strings.HasPrefix(path, "/api/groups/") {
			rest := strings.TrimPrefix(path, "/api/groups/")
			parts := strings.Split(rest, "/")
			if len(parts) == 2 && parts[0] != "" && (parts[1] == "pause" || parts[1] == "focus") {
				return ScopeWritePause
			}
			if len(parts) == 4 && parts[0] != "" && parts[1] == "budgets" && parts[2] != "" && (parts[3] == "bonus" || parts[3] == "reset") {
				return ScopeWritePause
			}
		}
	}
	return ""
}

func hasScope(scopes []string, want string) bool {
	if want == "" {
		return false
	}
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

// validateBearerToken checks an Authorization: Bearer ldns_... token against stored hashes and required scope.
// Returns (matchedTokenPresent, authorized, tokenID, scopes).
func (s *Server) validateBearerToken(r *http.Request) (present bool, ok bool, errMsg string) {
	raw := extractBearerToken(r)
	if raw == "" {
		return false, false, ""
	}
	wantHash := hashAPIToken(raw)
	cfg := s.store.Snapshot()
	var matched *config.APIToken
	for i := range cfg.Auth.APITokens {
		t := cfg.Auth.APITokens[i]
		if subtle.ConstantTimeCompare([]byte(wantHash), []byte(t.TokenHash)) == 1 {
			cp := t
			matched = &cp
			break
		}
	}
	if matched == nil {
		return true, false, "Ungültiger API-Token"
	}
	reqScope := requiredScopeForRequest(r.Method, r.URL.Path)
	if reqScope == "" || !hasScope(matched.Scopes, reqScope) {
		return true, false, fmt.Sprintf("API-Token hat keine Berechtigung für %s %s", r.Method, r.URL.Path)
	}
	// Update last_used_at asynchronously (best effort, throttled to avoid disk churn).
	now := time.Now().UTC()
	if prev, perr := time.Parse(time.RFC3339, matched.LastUsedAt); perr != nil || now.Sub(prev) > time.Minute {
		tokenID := matched.ID
		ts := now.Format(time.RFC3339)
		go func() {
			_ = s.store.Update(func(c *config.Config) error {
				for i := range c.Auth.APITokens {
					if c.Auth.APITokens[i].ID == tokenID {
						c.Auth.APITokens[i].LastUsedAt = ts
						break
					}
				}
				return nil
			})
		}()
	}
	return true, true, ""
}

type apiTokenView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
}

func toAPITokenViews(tokens []config.APIToken) []apiTokenView {
	out := make([]apiTokenView, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, apiTokenView{
			ID:         t.ID,
			Name:       t.Name,
			Prefix:     t.Prefix,
			Scopes:     t.Scopes,
			CreatedAt:  t.CreatedAt,
			LastUsedAt: t.LastUsedAt,
		})
	}
	return out
}

func (s *Server) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens": toAPITokenViews(cfg.Auth.APITokens),
	})
}

func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Bitte einen Namen für den API-Token angeben")
		return
	}
	if len(name) > 64 {
		writeError(w, http.StatusBadRequest, "Name darf maximal 64 Zeichen lang sein")
		return
	}

	seen := make(map[string]bool)
	scopes := make([]string, 0, len(body.Scopes))
	for _, sc := range body.Scopes {
		sc = strings.TrimSpace(sc)
		if validAPITokenScopes[sc] && !seen[sc] {
			seen[sc] = true
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		writeError(w, http.StatusBadRequest, "Bitte mindestens eine gültige Berechtigung (Scope) auswählen")
		return
	}

	var rawBytes [24]byte
	if _, err := rand.Read(rawBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "Token konnte nicht erzeugt werden")
		return
	}
	plaintext := "ldns_" + hex.EncodeToString(rawBytes[:])
	var idBytes [6]byte
	_, _ = rand.Read(idBytes[:])

	entry := config.APIToken{
		ID:        "tok-" + hex.EncodeToString(idBytes[:]),
		Name:      name,
		Prefix:    plaintext[:13] + "…",
		TokenHash: hashAPIToken(plaintext),
		Scopes:    scopes,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}

	if err := s.store.Update(func(c *config.Config) error {
		if len(c.Auth.APITokens) >= 32 {
			return fmt.Errorf("maximal 32 API-Tokens erlaubt")
		}
		c.Auth.APITokens = append(c.Auth.APITokens, entry)
		return nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  plaintext,
		"entry":  apiTokenView{ID: entry.ID, Name: entry.Name, Prefix: entry.Prefix, Scopes: entry.Scopes, CreatedAt: entry.CreatedAt},
		"tokens": toAPITokenViews(cfg.Auth.APITokens),
	})
}

func (s *Server) handleDeleteAPIToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Token-ID fehlt")
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		next := make([]config.APIToken, 0, len(c.Auth.APITokens))
		for _, t := range c.Auth.APITokens {
			if t.ID != id {
				next = append(next, t)
			}
		}
		c.Auth.APITokens = next
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens": toAPITokenViews(cfg.Auth.APITokens),
	})
}
