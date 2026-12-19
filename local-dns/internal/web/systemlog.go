package web

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"local-dns/internal/applog"
)

// SetAppLog attaches the application log ring buffer so the System-Log view can inspect it.
func (s *Server) SetAppLog(buf *applog.Buffer) {
	s.appLog = buf
}

func (s *Server) handleGetSystemLogs(w http.ResponseWriter, r *http.Request) {
	if s.appLog == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"entries": []applog.Entry{},
			"summary": applog.Summary{Categories: []string{}},
		})
		return
	}
	q := r.URL.Query()
	limit := 300
	if raw := q.Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	level := q.Get("level")
	category := q.Get("category")
	search := q.Get("search")

	entries, summary := s.appLog.Recent(limit, level, category, search)
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"summary": summary,
	})
}

func (s *Server) handleDownloadSystemLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	text := ""
	if s.appLog != nil {
		text = s.appLog.ExportText(q.Get("level"), q.Get("category"), q.Get("search"))
	}
	filename := fmt.Sprintf("local-dns-%s.log", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(text))
}

func (s *Server) handleClearSystemLogs(w http.ResponseWriter, r *http.Request) {
	if s.appLog != nil {
		s.appLog.Clear()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cleared": true,
		"entries": []applog.Entry{},
		"summary": applog.Summary{Categories: []string{}},
	})
}
