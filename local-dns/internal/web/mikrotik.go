package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/mikrotik"
)

func lookupLatestActivity(ip, mac string, seenByIP, seenByMAC map[string]time.Time) string {
	var best time.Time
	if ip != "" {
		if ts, ok := seenByIP[ip]; ok && ts.After(best) {
			best = ts
		}
	}
	if mac != "" {
		if ts, ok := seenByMAC[strings.ToLower(mac)]; ok && ts.After(best) {
			best = ts
		}
	}
	if best.IsZero() {
		return ""
	}
	return best.UTC().Format(time.RFC3339)
}

func (s *Server) clientActivityMap() map[string]string {
	out := make(map[string]string)
	if s.querylog == nil {
		return out
	}
	seenByIP, seenByMAC := s.querylog.ClientLastSeen()
	for ip, ts := range seenByIP {
		if !ts.IsZero() {
			out[ip] = ts.UTC().Format(time.RFC3339)
		}
	}
	for mac, ts := range seenByMAC {
		if !ts.IsZero() {
			out[mac] = ts.UTC().Format(time.RFC3339)
		}
	}
	return out
}

func (s *Server) enrichMikroTikStatus(st *mikrotik.Status) {
	if st == nil || s.querylog == nil {
		return
	}
	byIP, byMAC := s.querylog.ClientRecentDomains(30)
	seenByIP, seenByMAC := s.querylog.ClientLastSeen()
	lookupDomains := func(ip, mac string) []string {
		var doms []string
		if mac != "" {
			doms = append(doms, byMAC[mac]...)
		}
		if ip != "" {
			doms = append(doms, byIP[ip]...)
		}
		return doms
	}
	for i := range st.Leases {
		if hint, ind := devices.GuessDeviceFromDomains(lookupDomains(st.Leases[i].IP, st.Leases[i].MAC)); hint != "" {
			st.Leases[i].DeviceHint = hint
			st.Leases[i].DeviceHintDomain = ind
		}
		st.Leases[i].LastSeen = lookupLatestActivity(st.Leases[i].IP, st.Leases[i].MAC, seenByIP, seenByMAC)
	}
	for i := range st.ARPEntries {
		if hint, ind := devices.GuessDeviceFromDomains(lookupDomains(st.ARPEntries[i].IP, st.ARPEntries[i].MAC)); hint != "" {
			st.ARPEntries[i].DeviceHint = hint
			st.ARPEntries[i].DeviceHintDomain = ind
		}
		st.ARPEntries[i].LastSeen = lookupLatestActivity(st.ARPEntries[i].IP, st.ARPEntries[i].MAC, seenByIP, seenByMAC)
	}
}

func (s *Server) enrichDiscoveredClients(list []devices.DiscoveredClient) []devices.DiscoveredClient {
	if len(list) == 0 || s.querylog == nil {
		return list
	}
	byIP, byMAC := s.querylog.ClientRecentDomains(30)
	seenByIP, seenByMAC := s.querylog.ClientLastSeen()
	for i := range list {
		var doms []string
		if list[i].MAC != "" {
			doms = append(doms, byMAC[list[i].MAC]...)
		}
		if list[i].IP != "" {
			doms = append(doms, byIP[list[i].IP]...)
		}
		if hint, ind := devices.GuessDeviceFromDomains(doms); hint != "" {
			list[i].DeviceHint = hint
			list[i].DeviceHintDomain = ind
		}
		list[i].LastDNSActivity = lookupLatestActivity(list[i].IP, list[i].MAC, seenByIP, seenByMAC)
	}
	return list
}

// SetMikroTik attaches the MikroTik RouterOS v7 DHCP & DNS sync manager.
func (s *Server) SetMikroTik(m *mikrotik.Manager) {
	s.mikrotik = m
}

func (s *Server) handleGetMikroTik(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	cfg := snap.MikroTik
	hasPassword := cfg.Password != ""
	safeCfg := cfg
	safeCfg.Password = ""

	var st mikrotik.Status
	if s.mikrotik != nil {
		st = s.mikrotik.Status()
		s.enrichMikroTikStatus(&st)
	} else {
		st = mikrotik.Status{
			Enabled:       cfg.Enabled,
			URL:           cfg.URL,
			DomainSuffix:  cfg.DomainSuffix,
			Leases:        []mikrotik.LeaseInfo{},
			ARPEntries:    []mikrotik.ARPInfo{},
			Neighbors:     []mikrotik.NeighborInfo{},
			StaticRecords: []mikrotik.StaticRecord{},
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

func (s *Server) handleUpdateMikroTik(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.MikroTikConfig
		ClearPassword bool `json:"clear_password,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().MikroTik
	cand := body.MikroTikConfig
	if cand.Password == "" && !body.ClearPassword {
		cand.Password = prev.Password
	}

	if err := config.ValidateMikroTikConfig(&cand); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.MikroTik = cand
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.mikrotik != nil {
		s.mikrotik.NotifyConfigChanged()
	}
	s.handleGetMikroTik(w, r)
}

func (s *Server) handleSyncMikroTikNow(w http.ResponseWriter, r *http.Request) {
	if s.mikrotik == nil {
		writeError(w, http.StatusInternalServerError, "MikroTik-Manager nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	st, err := s.mikrotik.SyncNow(ctx)
	s.enrichMikroTikStatus(&st)
	snap := s.store.Snapshot()
	cfg := snap.MikroTik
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

func (s *Server) handleWriteMikroTikComment(w http.ResponseWriter, r *http.Request) {
	if s.mikrotik == nil {
		writeError(w, http.StatusInternalServerError, "MikroTik-Manager nicht initialisiert")
		return
	}
	var body struct {
		MAC     string `json:"mac"`
		Comment string `json:"comment"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.mikrotik.WriteLeaseComment(ctx, body.MAC, body.Comment); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"mac":     strings.ToLower(strings.TrimSpace(body.MAC)),
		"comment": strings.TrimSpace(body.Comment),
	})
}

func (s *Server) handleMikroTikWriteBackAll(w http.ResponseWriter, r *http.Request) {
	if s.mikrotik == nil {
		writeError(w, http.StatusInternalServerError, "MikroTik-Manager nicht initialisiert")
		return
	}
	snap := s.store.Snapshot()
	if !snap.MikroTik.Enabled {
		writeError(w, http.StatusBadRequest, "MikroTik-Sync ist nicht aktiviert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	okCount := 0
	var errs []string
	for _, dev := range snap.Devices {
		name := strings.TrimSpace(dev.Name)
		if name == "" || dev.MAC == "" {
			continue
		}
		if err := s.mikrotik.WriteLeaseComment(ctx, dev.MAC, name); err != nil {
			errs = append(errs, fmt.Sprintf("%s (%s): %v", name, dev.MAC, err))
			continue
		}
		okCount++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok_count":    okCount,
		"error_count": len(errs),
		"errors":      errs,
	})
}
