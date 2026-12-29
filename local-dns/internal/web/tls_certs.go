package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/license"
	"local-dns/internal/tlsmanager"
)

type safeManagedCert struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Domains       []string `json:"domains"`
	Email         string   `json:"email,omitempty"`
	DNSProvider   string   `json:"dns_provider,omitempty"`
	HasDNSToken   bool     `json:"has_dns_token"`
	DNSWebhookURL string   `json:"dns_webhook_url,omitempty"`
	CertFile      string   `json:"cert_file,omitempty"`
	KeyFile       string   `json:"key_file,omitempty"`
	Staging       bool     `json:"staging"`
	AutoRenew     bool     `json:"auto_renew"`
	IsDefault     bool     `json:"is_default"`

	// Live certificate status merged from tlsmanager
	HasCert   bool     `json:"has_cert"`
	Subject   string   `json:"subject,omitempty"`
	DNSNames  []string `json:"dns_names,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	DaysLeft  int      `json:"days_left,omitempty"`
	LastError string   `json:"last_error,omitempty"`
}

type certOption struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Domains   []string `json:"domains,omitempty"`
	HasCert   bool     `json:"has_cert"`
	DaysLeft  int      `json:"days_left,omitempty"`
	IsDefault bool     `json:"is_default"`
}

func (s *Server) buildSafeManagedCerts() []safeManagedCert {
	cfg := s.store.Snapshot().TLS
	defaultID := ""
	if def := cfg.EffectiveDefaultCert(); def != nil {
		defaultID = def.ID
	}
	statusByID := make(map[string]tlsmanager.ManagedCertStatus, len(cfg.Certificates))
	if s.tlsMgr != nil {
		for _, st := range s.tlsMgr.ListManagedStatus() {
			statusByID[st.ID] = st
		}
	}

	out := make([]safeManagedCert, 0, len(cfg.Certificates))
	for _, mc := range cfg.Certificates {
		st := statusByID[mc.ID]
		out = append(out, safeManagedCert{
			ID:            mc.ID,
			Name:          mc.Name,
			Mode:          mc.Mode,
			Domains:       append([]string(nil), mc.Domains...),
			Email:         mc.Email,
			DNSProvider:   mc.DNSProvider,
			HasDNSToken:   mc.DNSToken != "",
			DNSWebhookURL: mc.DNSWebhookURL,
			CertFile:      mc.CertFile,
			KeyFile:       mc.KeyFile,
			Staging:       mc.Staging,
			AutoRenew:     mc.AutoRenew,
			IsDefault:     mc.ID == defaultID,
			HasCert:       st.HasCert,
			Subject:       st.Subject,
			DNSNames:      st.DNSNames,
			Issuer:        st.Issuer,
			NotAfter:      st.NotAfter,
			DaysLeft:      st.DaysLeft,
			LastError:     st.LastError,
		})
	}
	return out
}

func (s *Server) buildCertOptions() []certOption {
	certs := s.buildSafeManagedCerts()
	out := make([]certOption, 0, len(certs))
	for _, c := range certs {
		out = append(out, certOption{
			ID:        c.ID,
			Name:      c.Name,
			Domains:   c.Domains,
			HasCert:   c.HasCert,
			DaysLeft:  c.DaysLeft,
			IsDefault: c.IsDefault,
		})
	}
	return out
}

func (s *Server) handleGetTLSCertificates(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().TLS
	defaultID := ""
	if def := cfg.EffectiveDefaultCert(); def != nil {
		defaultID = def.ID
	}
	var primary tlsmanager.CertStatus
	if s.tlsMgr != nil {
		primary = s.tlsMgr.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"primary":              primary,
		"default_cert_id":      defaultID,
		"certificates":         s.buildSafeManagedCerts(),
		"global_dns_provider":  cfg.DNSProvider,
		"has_global_dns_token": cfg.DNSToken != "",
		"global_email":         cfg.Email,
	})
}

func (s *Server) handleUpsertTLSCertificate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.ManagedCertificate
		ClearToken bool `json:"clear_token,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	snap := s.store.Snapshot().TLS
	mc := body.ManagedCertificate
	mc.ID = strings.TrimSpace(mc.ID)
	isExisting := false
	if mc.ID != "" {
		for _, existing := range snap.Certificates {
			if existing.ID == mc.ID {
				isExisting = true
				if mc.DNSToken == "" && !body.ClearToken {
					mc.DNSToken = existing.DNSToken
				}
				break
			}
		}
	}

	if err := config.ValidateManagedCertificate(&mc, snap); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if !isExisting {
		if !s.requireLimit(w, len(snap.Certificates), license.FreeMaxCerts, "Multi-Zertifikate") {
			return
		}
	}

	if err := s.store.Update(func(c *config.Config) error {
		if mc.ID == "" {
			mc.ID = makeUniqueManagedCertID(mc.Name, c.TLS.Certificates)
		}
		updated := false
		for i := range c.TLS.Certificates {
			if c.TLS.Certificates[i].ID == mc.ID {
				c.TLS.Certificates[i] = mc
				updated = true
				break
			}
		}
		if !updated {
			c.TLS.Certificates = append(c.TLS.Certificates, mc)
		}
		if c.TLS.DefaultCertID == "" {
			c.TLS.DefaultCertID = mc.ID
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.tlsMgr != nil {
		if mc.Mode == config.TLSModeHTTP01 && snap.Enabled {
			_ = s.ApplyTLS(r.Context())
		} else {
			s.tlsMgr.Reload()
		}
	}

	s.handleGetTLSCertificates(w, r)
}

func (s *Server) handleDeleteTLSCertificate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Zertifikat-ID fehlt")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		next := make([]config.ManagedCertificate, 0, len(c.TLS.Certificates))
		for _, mc := range c.TLS.Certificates {
			if mc.ID != id {
				next = append(next, mc)
			}
		}
		c.TLS.Certificates = next
		if c.TLS.DefaultCertID == id {
			if len(next) > 0 {
				c.TLS.DefaultCertID = next[0].ID
			} else {
				c.TLS.DefaultCertID = ""
			}
		}

		// Clear stale cert references on deploy targets and proxy routes.
		for i := range c.TLS.DeployTargets {
			if c.TLS.DeployTargets[i].CertID == id {
				c.TLS.DeployTargets[i].CertID = ""
			}
		}
		for i := range c.Proxy.Routes {
			if c.Proxy.Routes[i].CertID == id {
				c.Proxy.Routes[i].CertID = ""
			}
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.tlsMgr != nil {
		s.tlsMgr.Reload()
	}

	s.handleGetTLSCertificates(w, r)
}

func (s *Server) handleObtainTLSCertificate(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Zertifikat-ID fehlt")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()

	st, err := s.tlsMgr.ObtainManaged(ctx, id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":        err.Error(),
			"status":       st,
			"certificates": s.buildSafeManagedCerts(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       st,
		"certificates": s.buildSafeManagedCerts(),
	})
}

func (s *Server) handleSetDefaultTLSCertificate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Zertifikat-ID fehlt")
		return
	}
	var found bool
	if err := s.store.Update(func(c *config.Config) error {
		for _, mc := range c.TLS.Certificates {
			if mc.ID == id {
				c.TLS.DefaultCertID = id
				found = true
				break
			}
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Zertifikat nicht gefunden")
		return
	}
	if s.tlsMgr != nil {
		s.tlsMgr.Reload()
	}
	s.handleGetTLSCertificates(w, r)
}

func makeUniqueManagedCertID(name string, existing []config.ManagedCertificate) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" || base == "default" || base == "primary" {
		base = "cert"
	}
	used := make(map[string]struct{}, len(existing))
	for _, item := range existing {
		used[item.ID] = struct{}{}
	}
	if _, ok := used[base]; !ok {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, ok := used[cand]; !ok {
			return cand
		}
	}
}
