package web

import (
	"context"
	"net/http"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/fritzbox"
)

// SetFritzBox attaches the FRITZ!Box TR-064 host sync & hard-timeout manager.
func (s *Server) SetFritzBox(m *fritzbox.Manager) {
	s.fritzbox = m
}

func (s *Server) enrichFritzBoxStatus(st *fritzbox.Status) {
	if st == nil || s.querylog == nil {
		return
	}
	byIP, byMAC := s.querylog.ClientRecentDomains(30)
	seenByIP, seenByMAC := s.querylog.ClientLastSeen()
	for i := range st.Hosts {
		var doms []string
		if st.Hosts[i].MAC != "" {
			doms = append(doms, byMAC[st.Hosts[i].MAC]...)
		}
		if st.Hosts[i].IP != "" {
			doms = append(doms, byIP[st.Hosts[i].IP]...)
		}
		if hint, ind := devices.GuessDeviceFromDomains(doms); hint != "" {
			st.Hosts[i].DeviceHint = hint
			st.Hosts[i].DeviceHintDomain = ind
		}
		st.Hosts[i].LastSeen = lookupLatestActivity(st.Hosts[i].IP, st.Hosts[i].MAC, seenByIP, seenByMAC)
	}
}

func (s *Server) handleGetFritzBox(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	cfg := snap.FritzBox
	hasPassword := cfg.Password != ""
	safeCfg := cfg
	safeCfg.Password = ""

	var st fritzbox.Status
	if s.fritzbox != nil {
		st = s.fritzbox.Status()
		s.enrichFritzBoxStatus(&st)
	} else {
		st = fritzbox.Status{
			Enabled:            cfg.Enabled,
			Host:               cfg.Host,
			DomainSuffix:       cfg.DomainSuffix,
			HardTimeoutEnabled: cfg.HardTimeoutEnabled,
			Hosts:              []fritzbox.HostInfo{},
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"config":       safeCfg,
		"has_password": hasPassword,
		"status":       st,
		"groups":       snap.Groups,
		"devices":      snap.Devices,
	})
}

func (s *Server) handleUpdateFritzBox(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.FritzBoxConfig
		ClearPassword bool `json:"clear_password,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().FritzBox
	cand := body.FritzBoxConfig
	if cand.Password == "" && !body.ClearPassword {
		cand.Password = prev.Password
	}

	if err := config.ValidateFritzBoxConfig(&cand); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.FritzBox = cand
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.fritzbox != nil {
		s.fritzbox.NotifyConfigChanged()
	}
	s.handleGetFritzBox(w, r)
}

func (s *Server) handleSyncFritzBoxNow(w http.ResponseWriter, r *http.Request) {
	if s.fritzbox == nil {
		writeError(w, http.StatusInternalServerError, "FRITZ!Box-Manager nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	st, err := s.fritzbox.SyncNow(ctx)
	s.enrichFritzBoxStatus(&st)
	snap := s.store.Snapshot()
	cfg := snap.FritzBox
	hasPassword := cfg.Password != ""
	safeCfg := cfg
	safeCfg.Password = ""

	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":        err.Error(),
			"config":       safeCfg,
			"has_password": hasPassword,
			"status":       st,
			"groups":       snap.Groups,
			"devices":      snap.Devices,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":       safeCfg,
		"has_password": hasPassword,
		"status":       st,
		"groups":       snap.Groups,
		"devices":      snap.Devices,
	})
}

func (s *Server) handleFritzBoxWANAccess(w http.ResponseWriter, r *http.Request) {
	if s.fritzbox == nil {
		writeError(w, http.StatusInternalServerError, "FRITZ!Box-Manager nicht initialisiert")
		return
	}
	var body struct {
		IP       string `json:"ip"`
		Disallow bool   `json:"disallow"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.fritzbox.SetWANAccess(ctx, body.IP, body.Disallow); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"ip":       body.IP,
		"disallow": body.Disallow,
	})
}
