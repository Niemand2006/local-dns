package web

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"local-dns/internal/querylog"
)

type diagnosedDomain struct {
	Domain    string `json:"domain"`
	Count     int    `json:"count"`
	LastSeen  string `json:"last_seen"`
	Reason    string `json:"reason"`
	QueryType string `json:"query_type"`
}

func (s *Server) handleDiagnoseClient(w http.ResponseWriter, r *http.Request) {
	client := strings.TrimSpace(r.URL.Query().Get("client"))
	if client == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'client' (IP, Name oder MAC) fehlt")
		return
	}
	windowSec := 60
	if raw := strings.TrimSpace(r.URL.Query().Get("window_sec")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n < 10 {
				n = 10
			}
			if n > 3600 {
				n = 3600
			}
			windowSec = n
		}
	}

	if s.querylog == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"client":     client,
			"window_sec": windowSec,
			"total":      0,
			"domains":    []diagnosedDomain{},
		})
		return
	}

	from := time.Now().Add(-time.Duration(windowSec) * time.Second)
	qr := s.querylog.Query(r.Context(), querylog.QueryFilter{
		Client: client,
		Status: "blocked",
		From:   from,
		Limit:  500,
	})

	type agg struct {
		domain    string
		count     int
		lastSeen  time.Time
		reason    string
		queryType string
	}
	byDomain := make(map[string]*agg)
	for _, e := range qr.Entries {
		key := strings.ToLower(strings.TrimSuffix(e.Domain, "."))
		if key == "" {
			continue
		}
		a, ok := byDomain[key]
		if !ok {
			byDomain[key] = &agg{
				domain:    e.Domain,
				count:     1,
				lastSeen:  e.Timestamp,
				reason:    e.Reason,
				queryType: e.QueryType,
			}
			continue
		}
		a.count++
		if e.Timestamp.After(a.lastSeen) {
			a.lastSeen = e.Timestamp
			if e.Reason != "" {
				a.reason = e.Reason
			}
			if e.QueryType != "" {
				a.queryType = e.QueryType
			}
		}
	}

	out := make([]diagnosedDomain, 0, len(byDomain))
	for _, a := range byDomain {
		out = append(out, diagnosedDomain{
			Domain:    a.domain,
			Count:     a.count,
			LastSeen:  a.lastSeen.UTC().Format(time.RFC3339),
			Reason:    a.reason,
			QueryType: a.queryType,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastSeen > out[j].LastSeen
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"client":     client,
		"window_sec": windowSec,
		"total":      len(qr.Entries),
		"domains":    out,
	})
}
