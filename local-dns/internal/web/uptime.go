package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/license"
	"local-dns/internal/uptime"
)

// SetUptime attaches the LAN uptime & Wake-on-LAN monitor.
func (s *Server) SetUptime(m *uptime.Monitor) {
	s.uptimeMgr = m
}

func (s *Server) handleGetUptime(w http.ResponseWriter, r *http.Request) {
	if s.uptimeMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"targets": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"targets": s.uptimeMgr.Status(),
	})
}

func (s *Server) handleUpsertUptime(w http.ResponseWriter, r *http.Request) {
	var body config.UptimeTarget
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Host = strings.TrimSpace(body.Host)
	body.MAC = strings.TrimSpace(body.MAC)
	if body.Host == "" {
		writeError(w, http.StatusBadRequest, "Host/IP darf nicht leer sein")
		return
	}
	if body.Name == "" {
		body.Name = body.Host
	}
	if body.Port <= 0 || body.Port > 65535 {
		body.Port = 80
	}
	prevTargets := s.store.Snapshot().UptimeTargets
	isExisting := false
	if body.ID != "" {
		for _, t := range prevTargets {
			if t.ID == body.ID {
				isExisting = true
				break
			}
		}
	}
	if !isExisting {
		if !s.requireLimit(w, len(prevTargets), license.FreeMaxUptimeTargets, "Uptime-Monitor-Hosts") {
			return
		}
	}
	if body.ID == "" {
		body.ID = fmt.Sprintf("up-%d", time.Now().UnixNano())
	}
	if err := s.store.Update(func(c *config.Config) error {
		for i := range c.UptimeTargets {
			if c.UptimeTargets[i].ID == body.ID {
				c.UptimeTargets[i] = body
				return nil
			}
		}
		c.UptimeTargets = append(c.UptimeTargets, body)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.uptimeMgr != nil {
		s.uptimeMgr.NotifyConfigChanged()
	}
	s.handleGetUptime(w, r)
}

func (s *Server) handleDeleteUptime(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "ID fehlt")
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.UptimeTarget, 0, len(c.UptimeTargets))
		for _, t := range c.UptimeTargets {
			if t.ID != id {
				out = append(out, t)
			}
		}
		c.UptimeTargets = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetUptime(w, r)
}

func (s *Server) handleSendWoL(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MAC string `json:"mac"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := uptime.SendWoL(body.MAC); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": fmt.Sprintf("Wake-on-LAN Paket an %s gesendet", strings.TrimSpace(body.MAC)),
	})
}

// handleWeeklyReportPreview returns the weekly DNS summary without sending anything to Discord/ntfy/Telegram.
func (s *Server) handleWeeklyReportPreview(w http.ResponseWriter, r *http.Request) {
	st := s.querylog.Stats(5)
	var pct float64
	if st.TotalQueries > 0 {
		pct = float64(st.BlockedQueries) * 100 / float64(st.TotalQueries)
	}
	certDays := 0
	if s.tlsMgr != nil {
		certDays = s.tlsMgr.Status().DaysLeft
	}
	topBlocked := make([]string, 0, 3)
	for i, d := range st.TopBlocked {
		if i >= 3 {
			break
		}
		topBlocked = append(topBlocked, fmt.Sprintf("%s (%d)", d.Domain, d.Count))
	}
	summary := fmt.Sprintf("Anfragen: %d | Geblockt: %d (%.1f%%) | Top-Tracker: %s | TLS-Restlaufzeit: %d Tage",
		st.TotalQueries, st.BlockedQueries, pct, strings.Join(topBlocked, ", "), certDays)
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":         summary,
		"total_queries":   st.TotalQueries,
		"blocked_queries": st.BlockedQueries,
		"block_pct":       pct,
		"top_blocked":     topBlocked,
		"cert_days_left":  certDays,
	})
}
