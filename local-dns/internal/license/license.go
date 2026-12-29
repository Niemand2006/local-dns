// Package license provides offline Ed25519 license key signing and verification.
// No license server or outbound network access is ever required.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	// Prefix identifies the LocalDNS v1 offline license key format.
	Prefix = "LDNS1"

	TierFree     = "free"
	TierPro      = "pro"
	TierBusiness = "business"
	TierOwner    = "owner"

	// Free-tier numeric limits when license enforcement is active.
	FreeMaxCerts         = 1
	FreeMaxDeployTargets = 1
	FreeMaxGroups        = 2
	FreeMaxUptimeTargets = 3

	// GracePeriod allows timed licenses to keep working for 14 days after expiry so DNS never drops abruptly.
	GracePeriod = 14 * 24 * time.Hour
)

// defaultPublicKeyHex can be embedded at build time via:
// -ldflags "-X local-dns/internal/license.defaultPublicKeyHex=<64-hex-chars>"
var defaultPublicKeyHex = "155bc2d5152921a602b0dc0356d1ccbdef7987dc3cb54af20eac56a127c1e3fa"

// Limits holds optional numeric quotas carried inside a license key (-1 = unlimited).
type Limits struct {
	MaxDeployTargets int `json:"max_deploy_targets,omitempty"`
	MaxCertificates  int `json:"max_certificates,omitempty"`
	MaxGroups        int `json:"max_groups,omitempty"`
	MaxClusterPeers  int `json:"max_cluster_peers,omitempty"`
	MaxUptimeTargets int `json:"max_uptime_targets,omitempty"`
	MaxLogDays       int `json:"max_log_days,omitempty"`
}

// Claims is the signed JSON payload inside an LDNS1 offline license key.
type Claims struct {
	ID        string   `json:"id"`
	Tier      string   `json:"tier"`                 // "pro" | "business"
	Email     string   `json:"email,omitempty"`
	IssuedAt  string   `json:"issued_at,omitempty"`  // "YYYY-MM-DD" or RFC3339
	ExpiresAt string   `json:"expires_at,omitempty"` // "" = lifetime, else "YYYY-MM-DD" or RFC3339
	Features  []string `json:"features,omitempty"`
	Limits    Limits   `json:"limits,omitempty"`
}

// Status describes the evaluated license state returned to the Web UI and API.
type Status struct {
	Active              bool     `json:"active"`
	Tier                string   `json:"tier"` // "free", "pro", "business", "owner"
	IsOwner             bool     `json:"is_owner,omitempty"`
	Enforced            bool     `json:"enforced"`
	PublicKeyConfigured bool     `json:"public_key_configured"`
	KeyPresent          bool     `json:"key_present"`
	InGracePeriod       bool     `json:"in_grace_period,omitempty"`
	Expired             bool     `json:"expired,omitempty"`
	LicenseID           string   `json:"license_id,omitempty"`
	Holder              string   `json:"holder,omitempty"`
	IssuedAt            string   `json:"issued_at,omitempty"`
	ExpiresAt           string   `json:"expires_at,omitempty"` // "" = Lifetime
	Features            []string `json:"features,omitempty"`
	Limits              Limits   `json:"limits"`
	Error               string   `json:"error,omitempty"`
}

// ActivePublicKey returns the configured Ed25519 verification key.
// LOCALDNS_LICENSE_PUBKEY overrides defaultPublicKeyHex when set.
func ActivePublicKey() (ed25519.PublicKey, bool) {
	rawHex := strings.TrimSpace(os.Getenv("LOCALDNS_LICENSE_PUBKEY"))
	if rawHex == "" {
		rawHex = strings.TrimSpace(defaultPublicKeyHex)
	}
	if rawHex == "" {
		return nil, false
	}
	b, err := hex.DecodeString(rawHex)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// DefaultTierFeatures returns the recommended default features and limits for a given tier.
func DefaultTierFeatures(tier string) ([]string, Limits) {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case TierOwner:
		return []string{"*"}, Limits{
			MaxDeployTargets: -1,
			MaxCertificates:  -1,
			MaxGroups:        -1,
			MaxClusterPeers:  -1,
			MaxUptimeTargets: -1,
			MaxLogDays:       -1,
		}
	case TierBusiness:
		return []string{
				"multi_cert",
				"cluster_sync",
				"mqtt",
				"group_upstreams",
				"focus_mode",
				"threat_autoblock",
				"offsite_backup",
				"roles",
				"whitelabel",
				"android_pro",
			}, Limits{
				MaxDeployTargets: -1,
				MaxCertificates:  -1,
				MaxGroups:        -1,
				MaxClusterPeers:  -1,
				MaxUptimeTargets: -1,
				MaxLogDays:       365,
			}
	default: // pro
		return []string{
				"multi_cert",
				"cluster_sync",
				"mqtt",
				"group_upstreams",
				"focus_mode",
				"threat_autoblock",
				"offsite_backup",
				"android_pro",
			}, Limits{
				MaxDeployTargets: -1,
				MaxCertificates:  -1,
				MaxGroups:        -1,
				MaxClusterPeers:  3,
				MaxUptimeTargets: -1,
				MaxLogDays:       365,
			}
	}
}

// Sign encodes claims into an LDNS1.<base64url(json)>.<base64url(sig)> license key.
func Sign(claims Claims, priv ed25519.PrivateKey) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("ungültiger Ed25519 Private Key")
	}
	tier := strings.ToLower(strings.TrimSpace(claims.Tier))
	if tier != TierPro && tier != TierBusiness && tier != TierOwner {
		tier = TierPro
	}
	claims.Tier = tier
	claims.ID = strings.TrimSpace(claims.ID)
	claims.Email = strings.TrimSpace(claims.Email)
	claims.IssuedAt = strings.TrimSpace(claims.IssuedAt)
	claims.ExpiresAt = strings.TrimSpace(claims.ExpiresAt)
	if claims.IssuedAt == "" {
		claims.IssuedAt = time.Now().UTC().Format("2006-01-02")
	}

	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	b64Payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := ed25519.Sign(priv, []byte(b64Payload))
	b64Sig := base64.RawURLEncoding.EncodeToString(sig)
	return Prefix + "." + b64Payload + "." + b64Sig, nil
}

func parseExpiry(raw string) (time.Time, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC), true, nil
	}
	return time.Time{}, false, fmt.Errorf("ungültiges Ablaufdatum %q", s)
}

// VerifyWithPublicKey verifies an LDNS1 offline license key against an explicit Ed25519 public key.
func VerifyWithPublicKey(rawKey string, pub ed25519.PublicKey, now time.Time) (Status, error) {
	st := Status{
		Tier:                TierFree,
		Enforced:            true,
		PublicKeyConfigured: len(pub) == ed25519.PublicKeySize,
		KeyPresent:          strings.TrimSpace(rawKey) != "",
	}
	if len(pub) != ed25519.PublicKeySize {
		err := errors.New("ungültiger Ed25519 Public Key")
		st.Error = err.Error()
		return st, err
	}
	cleaned := strings.TrimSpace(rawKey)
	parts := strings.Split(cleaned, ".")
	if len(parts) != 3 || parts[0] != Prefix {
		err := errors.New("ungültiges Lizenzkey-Format (erwartet LDNS1.<payload>.<signatur>)")
		st.Error = err.Error()
		return st, err
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		verr := errors.New("Lizenz-Signatur ist beschädigt")
		st.Error = verr.Error()
		return st, verr
	}
	if !ed25519.Verify(pub, []byte(parts[1]), sig) {
		verr := errors.New("Lizenz-Signatur ist ungültig (Key manipuliert oder falscher Public Key)")
		st.Error = verr.Error()
		return st, verr
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		verr := errors.New("Lizenz-Payload konnte nicht dekodiert werden")
		st.Error = verr.Error()
		return st, verr
	}
	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		verr := errors.New("Lizenz-Payload ist kein gültiges JSON")
		st.Error = verr.Error()
		return st, verr
	}

	tier := strings.ToLower(strings.TrimSpace(claims.Tier))
	if tier != TierPro && tier != TierBusiness && tier != TierOwner {
		tier = TierPro
	}

	st.LicenseID = claims.ID
	st.Holder = claims.Email
	st.IssuedAt = claims.IssuedAt
	st.ExpiresAt = claims.ExpiresAt
	st.Features = append([]string(nil), claims.Features...)
	st.Limits = claims.Limits

	if tier == TierOwner {
		st.IsOwner = true
		st.Active = true
		st.Tier = TierOwner
		st.Limits = Limits{
			MaxDeployTargets: -1,
			MaxCertificates:  -1,
			MaxGroups:        -1,
			MaxClusterPeers:  -1,
			MaxUptimeTargets: -1,
			MaxLogDays:       -1,
		}
		return st, nil
	}

	expTime, hasExp, err := parseExpiry(claims.ExpiresAt)
	if err != nil {
		st.Error = err.Error()
		return st, err
	}
	nowUTC := now.UTC()
	if hasExp && nowUTC.After(expTime) {
		if nowUTC.Sub(expTime) <= GracePeriod {
			st.Active = true
			st.InGracePeriod = true
			st.Tier = tier
			return st, nil
		}
		st.Active = false
		st.Expired = true
		st.Tier = TierFree
		verr := fmt.Errorf("Lizenz ist seit %s abgelaufen", expTime.Format("02.01.2006"))
		st.Error = verr.Error()
		return st, verr
	}

	st.Active = true
	st.Tier = tier
	return st, nil
}

// Evaluate checks rawKey using the currently configured Ed25519 public key.
// Enforcement is active: Pro/Business/Owner features and limits require a valid license key.
func Evaluate(rawKey string, now time.Time) Status {
	pub, hasPub := ActivePublicKey()
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return Status{
			Tier:                TierFree,
			Enforced:            true,
			PublicKeyConfigured: hasPub,
			KeyPresent:          false,
		}
	}
	if !hasPub {
		return Status{
			Tier:                TierFree,
			Enforced:            true,
			PublicKeyConfigured: false,
			KeyPresent:          true,
			Error:               "Kein Public Key konfiguriert (LOCALDNS_LICENSE_PUBKEY oder keygen init)",
		}
	}
	st, _ := VerifyWithPublicKey(trimmed, pub, now)
	st.Enforced = true
	return st
}

// HasFeature reports whether the named feature is unlocked under this license status.
// When Enforced is false, all features return true.
func (s Status) HasFeature(feature string) bool {
	if !s.Enforced {
		return true
	}
	if !s.Active {
		return false
	}
	if s.IsOwner || s.Tier == TierOwner || s.Tier == TierBusiness {
		return true
	}
	want := strings.ToLower(strings.TrimSpace(feature))
	for _, f := range s.Features {
		cur := strings.ToLower(strings.TrimSpace(f))
		if cur == "*" || cur == want {
			return true
		}
	}
	return false
}

// WithinLimit reports whether currentCount is allowed under freeLimit or the active license.
// Active Pro, Business, and Owner licenses bypass Free-tier limits.
func (s Status) WithinLimit(currentCount, freeLimit int) bool {
	if !s.Enforced || freeLimit <= 0 {
		return true
	}
	if s.Active && (s.IsOwner || s.Tier == TierOwner || s.Tier == TierBusiness || s.Tier == TierPro) {
		return true
	}
	return currentCount < freeLimit
}

// MaskKey returns a short non-sensitive preview of a license key for UI display.
func MaskKey(rawKey string) string {
	s := strings.TrimSpace(rawKey)
	if s == "" {
		return ""
	}
	if len(s) <= 18 {
		return s[:6] + "…"
	}
	return s[:14] + "…" + s[len(s)-6:]
}
