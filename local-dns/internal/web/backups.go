package web

import (
	"fmt"
	"net/http"
	"strings"

	"local-dns/internal/config"
)

// SetBackupManager attaches the shared automatic backup manager started in main.go.
func (s *Server) SetBackupManager(bm *config.BackupManager) {
	s.backupMgr = bm
}

func (s *Server) ensureBackupManager() *config.BackupManager {
	if s.backupMgr == nil {
		s.backupMgr = config.NewBackupManager(s.store)
	}
	return s.backupMgr
}

func (s *Server) handleGetBackups(w http.ResponseWriter, r *http.Request) {
	bm := s.ensureBackupManager()
	writeJSON(w, http.StatusOK, bm.Status())
}

func (s *Server) handleUpdateBackupConfig(w http.ResponseWriter, r *http.Request) {
	var body config.BackupConfig
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Dir = strings.TrimSpace(body.Dir)
	if err := config.ValidateSafePath(body.Dir); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiger Backup-Ordner: "+err.Error())
		return
	}
	if body.IntervalHours < 1 {
		body.IntervalHours = 24
	}
	if body.IntervalHours > 720 {
		body.IntervalHours = 720
	}
	if body.RetentionCount < 1 {
		body.RetentionCount = 14
	}
	if body.RetentionCount > 90 {
		body.RetentionCount = 90
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Backup = body
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	bm := s.ensureBackupManager()
	bm.NotifyConfigChanged()
	writeJSON(w, http.StatusOK, bm.Status())
}

func (s *Server) handleRunBackupNow(w http.ResponseWriter, r *http.Request) {
	bm := s.ensureBackupManager()
	info, err := bm.CreateNow("Manuelles Backup")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"created": info,
		"status":  bm.Status(),
	})
}

func (s *Server) handleDownloadBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	bm := s.ensureBackupManager()
	data, err := bm.Read(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleRestoreBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	bm := s.ensureBackupManager()
	if err := bm.Restore(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.blocklist != nil {
		s.blocklist.Rebuild()
	}
	if s.devices != nil {
		s.devices.Rebuild()
		s.devices.ResetHostnameCache()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	if s.tlsMgr != nil {
		_ = s.ApplyTLS(r.Context())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"restored": name,
		"status":   bm.Status(),
	})
}

func (s *Server) handleDeleteBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	bm := s.ensureBackupManager()
	if err := bm.Delete(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bm.Status())
}
