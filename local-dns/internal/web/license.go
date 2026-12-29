package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/license"
)

func (s *Server) licenseStatus() license.Status {
	return license.Evaluate(s.store.Snapshot().LicenseKey, time.Now())
}

func (s *Server) requireFeature(w http.ResponseWriter, feature, label string) bool {
	if s.licenseStatus().HasFeature(feature) {
		return true
	}
	writeError(w, http.StatusPaymentRequired, fmt.Sprintf("%s erfordert einen LocalDNS Pro- oder Owner-Lizenzkey (Einstellungen → Lizenz).", label))
	return false
}

func (s *Server) requireLimit(w http.ResponseWriter, currentCount, freeLimit int, label string) bool {
	if s.licenseStatus().WithinLimit(currentCount, freeLimit) {
		return true
	}
	writeError(w, http.StatusPaymentRequired, fmt.Sprintf("%s: Free-Limit (%d) erreicht — für unbegrenzte Einträge ist ein LocalDNS Pro- oder Owner-Lizenzkey erforderlich (Einstellungen → Lizenz).", label, freeLimit))
	return false
}

func (s *Server) handleGetLicense(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	st := license.Evaluate(cfg.LicenseKey, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       st,
		"checkout_url": strings.TrimSpace(cfg.LicenseCheckoutURL),
		"has_key":      strings.TrimSpace(cfg.LicenseKey) != "",
		"key_preview":  license.MaskKey(cfg.LicenseKey),
		"free_limits": map[string]int{
			"certificates":   license.FreeMaxCerts,
			"deploy_targets": license.FreeMaxDeployTargets,
			"groups":         license.FreeMaxGroups,
			"uptime_targets": license.FreeMaxUptimeTargets,
		},
	})
}

func (s *Server) handleSetLicense(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LicenseKey  *string `json:"license_key,omitempty"`
		CheckoutURL *string `json:"checkout_url,omitempty"`
		ClearKey    bool    `json:"clear_key,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if body.LicenseKey != nil && strings.TrimSpace(*body.LicenseKey) != "" {
		trimmed := strings.TrimSpace(*body.LicenseKey)
		st := license.Evaluate(trimmed, time.Now())
		if st.PublicKeyConfigured && !st.Active {
			writeError(w, http.StatusBadRequest, st.Error)
			return
		}
		if err := s.store.Update(func(c *config.Config) error {
			c.LicenseKey = trimmed
			if body.CheckoutURL != nil {
				c.LicenseCheckoutURL = strings.TrimSpace(*body.CheckoutURL)
			}
			return nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.handleGetLicense(w, r)
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		if body.ClearKey {
			c.LicenseKey = ""
		}
		if body.CheckoutURL != nil {
			c.LicenseCheckoutURL = strings.TrimSpace(*body.CheckoutURL)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetLicense(w, r)
}

func (s *Server) handleDeleteLicense(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Update(func(c *config.Config) error {
		c.LicenseKey = ""
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetLicense(w, r)
}
