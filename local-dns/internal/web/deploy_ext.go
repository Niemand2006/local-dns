package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/mqtt"
)

// SetMQTT attaches the Home Assistant MQTT manager.
func (s *Server) SetMQTT(m *mqtt.Manager) {
	s.mqttMgr = m
}

func (s *Server) handleTestTLSDeployTarget(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Ziel-ID fehlt")
		return
	}
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := s.tlsMgr.TestDeployTarget(ctx, id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"result": res,
			"error":  err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":  res,
		"message": res.Message,
	})
}

func (s *Server) handleGetTLSDeployHistory(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Ziel-ID fehlt")
		return
	}
	for _, t := range s.store.Snapshot().TLS.DeployTargets {
		if t.ID == id {
			writeJSON(w, http.StatusOK, map[string]any{
				"target_id":     t.ID,
				"target_name":   t.Name,
				"retry_count":   t.RetryCount,
				"next_retry_at": t.NextRetryAt,
				"history":       t.History,
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, "Deploy-Ziel nicht gefunden")
}

func (s *Server) handleExportTLSP12(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	var body struct {
		CertID   string `json:"cert_id"`
		Password string `json:"password"`
	}
	if r.Body != nil {
		_ = decodeJSON(w, r, &body)
	}
	p12, bundle, err := s.tlsMgr.ExportP12ForCert(strings.TrimSpace(body.CertID), body.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.ReplaceAll(strings.TrimSpace(bundle.Subject), "*", "wildcard")
	if name == "" {
		name = "localdns"
	}
	w.Header().Set("Content-Type", "application/x-pkcs12")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.p12"`, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(p12)
}

func (s *Server) handleGetMQTT(w http.ResponseWriter, r *http.Request) {
	mc := s.store.Snapshot().MQTT
	hasPassword := mc.Password != ""
	mc.Password = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"config":       mc,
		"has_password": hasPassword,
	})
}

func (s *Server) handleUpdateMQTT(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.MQTTConfig
		ClearPassword bool `json:"clear_password,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	prev := s.store.Snapshot().MQTT
	cand := body.MQTTConfig
	if cand.Password == "" && !body.ClearPassword {
		cand.Password = prev.Password
	}
	if err := config.ValidateMQTTConfig(&cand); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if cand.Enabled {
		if !s.requireFeature(w, "mqtt", "Home Assistant MQTT") {
			return
		}
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.MQTT = cand
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.mqttMgr != nil {
		s.mqttMgr.NotifyConfigChanged()
	}
	s.handleGetMQTT(w, r)
}

func (s *Server) handleTestMQTT(w http.ResponseWriter, r *http.Request) {
	var body config.MQTTConfig
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	prev := s.store.Snapshot().MQTT
	if body.Broker == "" {
		body.Broker = prev.Broker
	}
	if body.Password == "" {
		body.Password = prev.Password
	}
	if err := config.ValidateMQTTConfig(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := mqtt.TestConnection(ctx, body); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "MQTT-Verbindung erfolgreich hergestellt",
	})
}
