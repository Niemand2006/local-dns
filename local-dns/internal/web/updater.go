package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/updater"
)

// SetUpdater attaches the GitHub Releases update manager.
func (s *Server) SetUpdater(u *updater.Manager) {
	s.updater = u
	s.bindClusterUpdateTrigger()
}

func (s *Server) bindClusterUpdateTrigger() {
	if s.cluster == nil || s.updater == nil {
		return
	}
	u := s.updater
	s.cluster.SetOnUpdateTrigger(func(ctx context.Context, _ string) (string, error) {
		st, err := u.CheckNow(ctx)
		if err != nil {
			return "", err
		}
		if !st.UpdateAvailable {
			return "Bereits aktuell (" + st.CurrentVersion + ")", nil
		}
		if _, err := u.RequestInstall(ctx); err != nil {
			return "", err
		}
		return "Update auf " + st.LatestVersion + " wurde angefordert (local-dns-updater startet neu)", nil
	})
}

func (s *Server) handleGetUpdater(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	uc := snap.Update
	hasToken := uc.GitHubToken != ""
	safeCfg := uc
	safeCfg.GitHubToken = ""

	var st updater.Status
	if s.updater != nil {
		st = s.updater.Status()
	} else {
		st = updater.Status{
			Enabled:     uc.Enabled,
			AutoInstall: uc.AutoInstall,
			GitHubRepo:  uc.GitHubRepo,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":    safeCfg,
		"has_token": hasToken,
		"status":    st,
	})
}

func (s *Server) handleUpdateUpdaterConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.UpdateConfig
		ClearToken bool `json:"clear_token,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().Update
	cand := body.UpdateConfig
	if strings.TrimSpace(cand.GitHubToken) == "" && !body.ClearToken {
		cand.GitHubToken = prev.GitHubToken
	}
	if err := config.ValidateUpdateConfig(&cand); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Update = cand
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.updater != nil {
		s.updater.NotifyConfigChanged()
	}
	s.handleGetUpdater(w, r)
}

func (s *Server) handleCheckUpdaterNow(w http.ResponseWriter, r *http.Request) {
	if s.updater == nil {
		writeError(w, http.StatusInternalServerError, "Updater nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	st, err := s.updater.CheckNow(ctx)
	snap := s.store.Snapshot().Update
	hasToken := snap.GitHubToken != ""
	safeCfg := snap
	safeCfg.GitHubToken = ""

	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":     err.Error(),
			"config":    safeCfg,
			"has_token": hasToken,
			"status":    st,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":    safeCfg,
		"has_token": hasToken,
		"status":    st,
	})
}

func (s *Server) handleInstallUpdateNow(w http.ResponseWriter, r *http.Request) {
	if s.updater == nil {
		writeError(w, http.StatusInternalServerError, "Updater nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	st, err := s.updater.RequestInstall(ctx)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":  st,
		"message": "Update wurde angefordert — local-dns-updater prüft SHA256 und startet LocalDNS in wenigen Sekunden neu.",
	})
}

func (s *Server) handleRollbackUpdate(w http.ResponseWriter, r *http.Request) {
	if s.updater == nil {
		writeError(w, http.StatusInternalServerError, "Updater nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	st, err := s.updater.RequestRollback(ctx)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":  st,
		"message": "1-Klick-Rollback wurde angefordert — local-dns-updater stellt die vorherige Binary wieder her.",
	})
}
