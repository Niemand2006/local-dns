package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/querylog"
)

type tempAllowView struct {
	config.TempAllowRule
	GroupName    string `json:"group_name,omitempty"`
	DeviceName   string `json:"device_name,omitempty"`
	RemainingSec int    `json:"remaining_sec"`
}

func (s *Server) buildTempAllowViews(cfg config.Config, now time.Time) []tempAllowView {
	groupNames := make(map[string]string, len(cfg.Groups))
	for _, g := range cfg.Groups {
		groupNames[g.ID] = g.Name
	}
	deviceNames := make(map[string]string, len(cfg.Devices))
	for _, d := range cfg.Devices {
		deviceNames[strings.ToLower(d.MAC)] = d.Name
	}

	out := make([]tempAllowView, 0, len(cfg.TempAllows))
	for _, rule := range cfg.TempAllows {
		exp, ok := rule.ExpiryTime()
		if !ok || !now.Before(exp) {
			continue
		}
		rem := int(exp.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		out = append(out, tempAllowView{
			TempAllowRule: rule,
			GroupName:     groupNames[rule.GroupID],
			DeviceName:    deviceNames[strings.ToLower(rule.DeviceMAC)],
			RemainingSec:  rem,
		})
	}
	return out
}

func (s *Server) handleGetTempAllows(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	now := time.Now().UTC()
	writeJSON(w, http.StatusOK, map[string]any{
		"temp_allows": s.buildTempAllowViews(cfg, now),
	})
}

func (s *Server) handleCreateTempAllow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain          string `json:"domain"`
		GroupID         string `json:"group_id"`
		DeviceMAC       string `json:"device_mac"`
		ClientIP        string `json:"client_ip"`
		DurationMinutes int    `json:"duration_minutes"`
		Note            string `json:"note"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	mins := body.DurationMinutes
	if mins <= 0 {
		mins = 15
	}
	if mins > 7*24*60 {
		mins = 7 * 24 * 60
	}

	var idBytes [6]byte
	_, _ = rand.Read(idBytes[:])
	now := time.Now().UTC()
	rule := config.TempAllowRule{
		ID:        "ta-" + hex.EncodeToString(idBytes[:]),
		Domain:    strings.TrimSpace(body.Domain),
		GroupID:   strings.TrimSpace(body.GroupID),
		DeviceMAC: strings.TrimSpace(body.DeviceMAC),
		ClientIP:  strings.TrimSpace(body.ClientIP),
		Note:      strings.TrimSpace(body.Note),
		ExpiresAt: now.Add(time.Duration(mins) * time.Minute).Format(time.RFC3339),
	}
	if err := config.ValidateTempAllowRule(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		// Prune expired rules and deduplicate same (domain, group_id, device_mac, client_ip) scope.
		active := make([]config.TempAllowRule, 0, len(c.TempAllows)+1)
		for _, existing := range c.TempAllows {
			if !existing.IsActiveAt(now) {
				continue
			}
			if existing.Domain == rule.Domain &&
				strings.EqualFold(existing.GroupID, rule.GroupID) &&
				strings.EqualFold(existing.DeviceMAC, rule.DeviceMAC) &&
				existing.ClientIP == rule.ClientIP {
				continue
			}
			active = append(active, existing)
		}
		if len(active) >= 256 {
			return errors.New("maximal 256 aktive temporäre Freigaben erlaubt")
		}
		active = append(active, rule)
		c.TempAllows = active
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"rule":         rule,
		"temp_allows":  s.buildTempAllowViews(cfg, time.Now().UTC()),
		"cluster_sync": cs,
	})
}

func (s *Server) handleDeleteTempAllow(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Regel-ID fehlt")
		return
	}

	now := time.Now().UTC()
	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.TempAllowRule, 0, len(c.TempAllows))
		for _, existing := range c.TempAllows {
			if existing.ID == id || !existing.IsActiveAt(now) {
				continue
			}
			out = append(out, existing)
		}
		c.TempAllows = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"temp_allows":  s.buildTempAllowViews(cfg, time.Now().UTC()),
		"cluster_sync": cs,
	})
}

func parseQueryFilterFromRequest(r *http.Request) querylog.QueryFilter {
	q := r.URL.Query()
	limit := 200
	if raw := q.Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	search := q.Get("search")
	if search == "" {
		search = q.Get("q")
	}

	var from time.Time
	now := time.Now()
	switch strings.ToLower(strings.TrimSpace(q.Get("range"))) {
	case "15m":
		from = now.Add(-15 * time.Minute)
	case "1h":
		from = now.Add(-1 * time.Hour)
	case "6h":
		from = now.Add(-6 * time.Hour)
	case "24h", "1d":
		from = now.Add(-24 * time.Hour)
	case "7d":
		from = now.Add(-7 * 24 * time.Hour)
	case "30d":
		from = now.Add(-30 * 24 * time.Hour)
	}
	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		if parsed, err := time.Parse(time.RFC3339, rawFrom); err == nil {
			from = parsed
		}
	}
	var to time.Time
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		if parsed, err := time.Parse(time.RFC3339, rawTo); err == nil {
			to = parsed
		}
	}

	return querylog.QueryFilter{
		Search:    search,
		Status:    q.Get("status"),
		Client:    q.Get("client"),
		Group:     q.Get("group"),
		QueryType: q.Get("qtype"),
		From:      from,
		To:        to,
		Limit:     limit,
	}
}

const maxSSEPerIP = 4

func (s *Server) currentSSEStopCh() <-chan struct{} {
	s.sseMu.Lock()
	ch := s.sseStopCh
	s.sseMu.Unlock()
	return ch
}

func (s *Server) resetSSEStreams() {
	s.sseMu.Lock()
	if s.sseStopCh != nil {
		close(s.sseStopCh)
	}
	s.sseStopCh = make(chan struct{})
	s.sseMu.Unlock()
}

// handleQueryStream streams newly recorded DNS queries over Server-Sent Events (SSE).
func (s *Server) handleQueryStream(w http.ResponseWriter, r *http.Request) {
	clientIP := effectiveClientIP(r)
	s.sseMu.Lock()
	if s.ssePerIP == nil {
		s.ssePerIP = make(map[string]int)
	}
	if s.ssePerIP[clientIP] >= maxSSEPerIP {
		s.sseMu.Unlock()
		writeError(w, http.StatusTooManyRequests, "Zu viele gleichzeitige Live-Streams von dieser IP-Adresse")
		return
	}
	s.ssePerIP[clientIP]++
	stopCh := s.sseStopCh
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		if s.ssePerIP[clientIP] > 1 {
			s.ssePerIP[clientIP]--
		} else {
			delete(s.ssePerIP, clientIP)
		}
		s.sseMu.Unlock()
	}()

	ch, cancel, err := s.querylog.Subscribe()
	if err != nil {
		if errors.Is(err, querylog.ErrTooManySubscribers) {
			writeError(w, http.StatusTooManyRequests, err.Error())
			return
		}
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer cancel()

	filter := parseQueryFilterFromRequest(r)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	writeSSE := func(payload string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprint(w, payload); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil {
			return false
		}
		_ = rc.SetWriteDeadline(time.Time{})
		return true
	}

	// Send initial comment so EventSource transitions to OPEN immediately.
	if !writeSSE(": connected\n\n") {
		return
	}

	pingTicker := time.NewTicker(20 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-stopCh:
			return
		case <-pingTicker.C:
			if !writeSSE(": ping\n\n") {
				return
			}
		case entry, ok := <-ch:
			if !ok {
				return
			}
			if !matchesStreamFilter(entry, filter) {
				continue
			}
			raw, err := json.Marshal(entry)
			if err != nil {
				continue
			}
			if !writeSSE("event: query\ndata: " + string(raw) + "\n\n") {
				return
			}
		}
	}
}

func matchesStreamFilter(e querylog.Entry, f querylog.QueryFilter) bool {
	statusLower := strings.ToLower(strings.TrimSpace(f.Status))
	if statusLower == "all" {
		statusLower = ""
	}
	if statusLower != "" {
		if statusLower == "cached" {
			if !e.Cached {
				return false
			}
		} else if e.Status != statusLower {
			return false
		}
	}
	if qtype := strings.ToUpper(strings.TrimSpace(f.QueryType)); qtype != "" && qtype != "ALL" {
		if strings.ToUpper(e.QueryType) != qtype {
			return false
		}
	}
	if client := strings.ToLower(strings.TrimSpace(f.Client)); client != "" {
		if !strings.Contains(strings.ToLower(e.ClientIP), client) &&
			!strings.Contains(strings.ToLower(e.ClientName), client) &&
			!strings.Contains(strings.ToLower(e.ClientMAC), client) {
			return false
		}
	}
	if grp := strings.ToLower(strings.TrimSpace(f.Group)); grp != "" {
		matched := false
		for _, g := range e.Groups {
			if strings.EqualFold(g, grp) || strings.Contains(strings.ToLower(g), grp) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if search := strings.ToLower(strings.TrimSpace(f.Search)); search != "" {
		if !strings.Contains(strings.ToLower(e.Domain), search) &&
			!strings.Contains(strings.ToLower(e.ClientIP), search) &&
			!strings.Contains(strings.ToLower(e.ClientMAC), search) &&
			!strings.Contains(strings.ToLower(e.ClientName), search) &&
			!strings.Contains(strings.ToLower(e.Reason), search) &&
			!strings.Contains(strings.ToLower(e.Answer), search) {
			return false
		}
	}
	return true
}

// handleGetClientStats returns per-device query metrics ("Wer funkt wohin?") for the detail modal.
func (s *Server) handleGetClientStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	client := strings.TrimSpace(q.Get("client"))
	if client == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'client' fehlt")
		return
	}

	var from time.Time
	now := time.Now()
	switch strings.ToLower(strings.TrimSpace(q.Get("range"))) {
	case "1h":
		from = now.Add(-1 * time.Hour)
	case "6h":
		from = now.Add(-6 * time.Hour)
	case "24h", "1d", "":
		from = now.Add(-24 * time.Hour)
	case "7d":
		from = now.Add(-7 * 24 * time.Hour)
	case "30d":
		from = now.Add(-30 * 24 * time.Hour)
	case "all":
		from = time.Time{}
	}

	stats := s.querylog.ClientStats(r.Context(), client, from)
	writeJSON(w, http.StatusOK, stats)
}
