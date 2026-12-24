package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP standard uses HMAC-SHA1
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
)

func generateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

func computeTOTP(secretB32 string, counter int64) (string, bool) {
	secretB32 = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretB32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	if err != nil || len(key) == 0 {
		return "", false
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), true
}

func verifyTOTP(secretB32, code string, now time.Time) bool {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return false
	}
	step := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		if want, ok := computeTOTP(secretB32, step+delta); ok && want == code {
			return true
		}
	}
	return false
}

func (s *Server) handleGetTOTP(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().Auth
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":    cfg.TOTPEnabled && cfg.TOTPSecret != "",
		"configured": cfg.TOTPSecret != "",
	})
}

func (s *Server) handleSetupTOTP(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().Auth
	if !cfg.Enabled || cfg.PasswordHash == "" {
		writeError(w, http.StatusBadRequest, "Bitte aktiviere zuerst den Passwort-Login, bevor du 2FA (TOTP) einrichtest")
		return
	}
	secret, err := generateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user := cfg.Username
	if user == "" {
		user = "admin"
	}
	otpURL := fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30",
		url.PathEscape("LocalDNS"),
		url.PathEscape(user),
		url.QueryEscape(secret),
		url.QueryEscape("LocalDNS"),
	)
	png, err := qrcode.Encode(otpURL, qrcode.Medium, 220)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_url": otpURL,
		"qr_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

func (s *Server) handleEnableTOTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	secret := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(body.Secret), " ", ""))
	if !verifyTOTP(secret, body.Code, time.Now()) {
		writeError(w, http.StatusBadRequest, "Der 6-stellige Authenticator-Code ist ungültig")
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.Auth.TOTPSecret = secret
		c.Auth.TOTPEnabled = true
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true})
}

func (s *Server) handleDisableTOTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := s.store.Snapshot().Auth
	if cfg.PasswordHash != "" {
		okPass := body.Password != "" && bcrypt.CompareHashAndPassword([]byte(cfg.PasswordHash), []byte(body.Password)) == nil
		okCode := body.Code != "" && verifyTOTP(cfg.TOTPSecret, body.Code, time.Now())
		if !okPass && !okCode {
			writeError(w, http.StatusUnauthorized, "Bitte aktuelles Passwort oder gültigen 2FA-Code zur Bestätigung eingeben")
			return
		}
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.Auth.TOTPEnabled = false
		c.Auth.TOTPSecret = ""
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}
