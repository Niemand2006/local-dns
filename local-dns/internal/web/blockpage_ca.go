package web

import (
	"net/http"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
	"local-dns/internal/tlsmanager"
)

func (s *Server) handleGetBlockpageCA(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	var st tlsmanager.BlockpageCAStatus
	if s.tlsMgr != nil {
		st = s.tlsMgr.BlockpageCAStatus()
	}
	s.tlsMu.Lock()
	httpsRunning := s.httpsRunning
	httpsErr := s.httpsError
	s.tlsMu.Unlock()

	theme := cfg.BlockPageTheme
	if theme != "light" {
		theme = "dark"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        cfg.BlockPageHTTPSCA,
		"block_mode":     cfg.BlockMode,
		"title":          cfg.BlockPageTitle,
		"theme":          theme,
		"has_parent_pin": cfg.BlockPageParentPINHash != "",
		"ca":             st,
		"https_running":  httpsRunning,
		"https_error":    httpsErr,
		"download_url":   "/blockpage-ca.crt",
	})
}

func isValidParentPIN(pin string) bool {
	if len(pin) < 4 || len(pin) > 8 {
		return false
	}
	for _, r := range pin {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func (s *Server) handleSetBlockpageBranding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Title     string `json:"title"`
		Theme     string `json:"theme"`
		ParentPIN string `json:"parent_pin,omitempty"`
		ClearPIN  bool   `json:"clear_pin,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	title := strings.TrimSpace(body.Title)
	if len([]rune(title)) > 80 {
		title = string([]rune(title)[:80])
	}
	theme := strings.ToLower(strings.TrimSpace(body.Theme))
	if theme != "light" {
		theme = "dark"
	}
	rawPIN := strings.TrimSpace(body.ParentPIN)
	var pinHash string
	if rawPIN != "" {
		if !isValidParentPIN(rawPIN) {
			writeError(w, http.StatusBadRequest, "Eltern-PIN muss aus 4 bis 8 Ziffern bestehen")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(rawPIN), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "PIN konnte nicht verschlüsselt werden")
			return
		}
		pinHash = string(h)
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.BlockPageTitle = title
		c.BlockPageTheme = theme
		if body.ClearPIN {
			c.BlockPageParentPINHash = ""
		} else if pinHash != "" {
			c.BlockPageParentPINHash = pinHash
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetBlockpageCA(w, r)
}

func (s *Server) handleSetBlockpageCA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.BlockPageHTTPSCA = body.Enabled
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Enabled && s.tlsMgr != nil {
		if _, err := s.tlsMgr.EnsureBlockpageCA(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	_ = s.ApplyTLS(r.Context())
	s.handleGetBlockpageCA(w, r)
}

func (s *Server) handleRegenerateBlockpageCA(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	if _, err := s.tlsMgr.RegenerateBlockpageCA(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetBlockpageCA(w, r)
}

func (s *Server) handleDownloadBlockpageCA(w http.ResponseWriter, r *http.Request) {
	if !isEffectiveClientPrivate(r) && !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Das Blockpage-CA-Zertifikat kann nur aus dem lokalen Netzwerk oder als angemeldeter Admin heruntergeladen werden.")
		return
	}
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	pemBytes, err := s.tlsMgr.BlockpageCACertPEM()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="localdns-blockpage-ca.crt"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}
