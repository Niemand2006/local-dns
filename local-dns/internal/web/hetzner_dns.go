package web

import (
	"net/http"
	"strings"

	"local-dns/internal/config"
	"local-dns/internal/hetznerdns"
)

// SetHetznerDNSClient overrides the Hetzner DNS client (used by unit tests with mock servers).
func (s *Server) SetHetznerDNSClient(c *hetznerdns.Client) {
	if c != nil {
		s.hetznerDNS = c
	}
}

func resolveHetznerCredentials(cfg config.Config) (mode, token, source string) {
	mode = cfg.HetznerDNS.Mode
	if mode != hetznerdns.ModeLegacy {
		mode = hetznerdns.ModeCloud
	}
	if tok := strings.TrimSpace(cfg.HetznerDNS.Token); tok != "" {
		return mode, tok, "own"
	}
	// Convenient fallback: reuse an already saved Hetzner token from TLS DNS-01 or DynDNS.
	if cfg.TLS.DNSProvider == "hetzner-cloud" && strings.TrimSpace(cfg.TLS.DNSToken) != "" {
		return hetznerdns.ModeCloud, strings.TrimSpace(cfg.TLS.DNSToken), "tls"
	}
	if cfg.TLS.DNSProvider == "hetzner" && strings.TrimSpace(cfg.TLS.DNSToken) != "" {
		return hetznerdns.ModeLegacy, strings.TrimSpace(cfg.TLS.DNSToken), "tls"
	}
	if cfg.DynDNS.Provider == "hetzner-cloud" && strings.TrimSpace(cfg.DynDNS.Token) != "" {
		return hetznerdns.ModeCloud, strings.TrimSpace(cfg.DynDNS.Token), "dyndns"
	}
	return mode, "", ""
}

func (s *Server) handleGetHetznerDNSConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	mode, token, source := resolveHetznerCredentials(cfg)
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":           mode,
		"has_token":      token != "",
		"has_own_token":  strings.TrimSpace(cfg.HetznerDNS.Token) != "",
		"token_source":   source, // "own", "tls", "dyndns", or ""
		"configured_mode": cfg.HetznerDNS.Mode,
	})
}

func (s *Server) handleUpdateHetznerDNSConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode       string `json:"mode"`
		Token      string `json:"token"`
		ClearToken bool   `json:"clear_token,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode != hetznerdns.ModeLegacy {
		mode = hetznerdns.ModeCloud
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.HetznerDNS.Mode = mode
		if body.ClearToken {
			c.HetznerDNS.Token = ""
		} else if tok := strings.TrimSpace(body.Token); tok != "" {
			c.HetznerDNS.Token = tok
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetHetznerDNSConfig(w, r)
}

func (s *Server) handleListHetznerZones(w http.ResponseWriter, r *http.Request) {
	mode, token, source := resolveHetznerCredentials(s.store.Snapshot())
	if token == "" {
		writeError(w, http.StatusBadRequest, "Bitte zuerst ein Hetzner API-Token speichern (oder unter HTTPS DNS-01 / DynDNS konfigurieren)")
		return
	}
	zones, err := s.hetznerDNS.ListZones(r.Context(), mode, token)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if zones == nil {
		zones = []hetznerdns.Zone{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":         mode,
		"token_source": source,
		"zones":        zones,
	})
}

func (s *Server) handleListHetznerRecords(w http.ResponseWriter, r *http.Request) {
	zone := strings.TrimSpace(r.PathValue("zone"))
	if zone == "" {
		writeError(w, http.StatusBadRequest, "Zone fehlt")
		return
	}
	mode, token, _ := resolveHetznerCredentials(s.store.Snapshot())
	if token == "" {
		writeError(w, http.StatusBadRequest, "Kein Hetzner API-Token konfiguriert")
		return
	}
	records, err := s.hetznerDNS.ListRecords(r.Context(), mode, token, zone)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if records == nil {
		records = []hetznerdns.RRSet{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":    mode,
		"zone":    zone,
		"records": records,
	})
}

func (s *Server) handleUpsertHetznerRecord(w http.ResponseWriter, r *http.Request) {
	zone := strings.TrimSpace(r.PathValue("zone"))
	if zone == "" {
		writeError(w, http.StatusBadRequest, "Zone fehlt")
		return
	}
	mode, token, _ := resolveHetznerCredentials(s.store.Snapshot())
	if token == "" {
		writeError(w, http.StatusBadRequest, "Kein Hetzner API-Token konfiguriert")
		return
	}
	var in hetznerdns.UpsertInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.hetznerDNS.UpsertRecord(r.Context(), mode, token, zone, in)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"record": saved,
	})
}

func (s *Server) handleDeleteHetznerRecord(w http.ResponseWriter, r *http.Request) {
	zone := strings.TrimSpace(r.PathValue("zone"))
	if zone == "" {
		writeError(w, http.StatusBadRequest, "Zone fehlt")
		return
	}
	mode, token, _ := resolveHetznerCredentials(s.store.Snapshot())
	if token == "" {
		writeError(w, http.StatusBadRequest, "Kein Hetzner API-Token konfiguriert")
		return
	}
	q := r.URL.Query()
	name := strings.TrimSpace(q.Get("name"))
	rrType := strings.TrimSpace(q.Get("type"))
	recordID := strings.TrimSpace(q.Get("id"))
	if err := s.hetznerDNS.DeleteRecord(r.Context(), mode, token, zone, name, rrType, recordID); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}
