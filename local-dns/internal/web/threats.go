package web

import "net/http"

func (s *Server) handleGetThreats(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	var events any = []any{}
	if s.dns != nil {
		events = s.dns.RecentThreats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":    cfg.ThreatDetectionEnabled,
		"auto_block": cfg.ThreatAutoBlock,
		"events":     events,
	})
}

func (s *Server) handleClearThreats(w http.ResponseWriter, r *http.Request) {
	if s.dns != nil {
		s.dns.ClearThreats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"events": []any{},
	})
}
