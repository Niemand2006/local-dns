package web

import (
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) handleGetCacheEntries(w http.ResponseWriter, r *http.Request) {
	if s.dns == nil {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []any{}})
		return
	}
	filter := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := 150
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	entries := s.dns.CacheEntries(filter, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"stats":   s.dns.CacheStats(),
	})
}

func (s *Server) handleDeleteCacheDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'domain' fehlt")
		return
	}
	if s.dns == nil {
		writeJSON(w, http.StatusOK, map[string]any{"deleted": 0})
		return
	}
	deleted := s.dns.DeleteCacheDomain(domain)
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":  domain,
		"deleted": deleted,
		"stats":   s.dns.CacheStats(),
	})
}
