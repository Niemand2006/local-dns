package tlsmanager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local-dns/internal/config"
)

func TestRateLimitExactSetAndRetryAfter(t *testing.T) {
	dir := t.TempDir()
	domains := []string{"*.niemands-seite.de"}

	// Staging should never be blocked.
	for i := 0; i < 6; i++ {
		if err := CheckRateLimit(dir, domains, true); err != nil {
			t.Fatalf("staging should bypass rate limit: %v", err)
		}
	}

	// Record 5 production issuances -> 6th check must fail locally.
	for i := 0; i < 5; i++ {
		RecordIssuance(dir, domains, false)
	}
	if err := CheckRateLimit(dir, domains, false); err == nil || !strings.Contains(err.Error(), "5/5") {
		t.Fatalf("expected local 5/5 rate limit block, got %v", err)
	}

	// Parse a real Let's Encrypt 429 retry-after timestamp.
	dir2 := t.TempDir()
	RecordRateLimitError(dir2, domains, "429 rateLimited: retry after 2099-12-25 13:02:04 UTC: see docs")
	if err := CheckRateLimit(dir2, domains, false); err == nil || !strings.Contains(err.Error(), "Rate-Limit aktiv") {
		t.Fatalf("expected Retry-After block, got %v", err)
	}

	// 429 without explicit retry-after timestamp sets 6h fallback cooldown.
	dir3 := t.TempDir()
	RecordRateLimitError(dir3, domains, "ACME Order fehlgeschlagen: 429 urn:ietf:params:acme:error:rateLimited")
	if err := CheckRateLimit(dir3, domains, false); err == nil || !strings.Contains(err.Error(), "Rate-Limit aktiv") {
		t.Fatalf("expected fallback 6h cooldown block for 429 without timestamp, got %v", err)
	}

	// Legacy per-managed-cert log under managed/cert-old/cert-issuance-log.json must be merged into root CheckRateLimit.
	dir4 := t.TempDir()
	legacyDir := filepath.Join(dir4, "managed", "cert-old")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	RecordRateLimitError(legacyDir, domains, "429 rateLimited: retry after 2099-12-29 17:50:39 UTC")
	if err := CheckRateLimit(dir4, domains, false); err == nil || !strings.Contains(err.Error(), "Rate-Limit aktiv") {
		t.Fatalf("expected root CheckRateLimit to merge legacy managed/* log, got %v", err)
	}

	// Manager.RateLimitStatus() must surface the merged root limit.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.TLS.CertDir = dir4
		return nil
	})
	mgr := New(store)
	items := mgr.RateLimitStatus()
	if len(items) != 1 || !items[0].Blocked || items[0].Key != "*.niemands-seite.de" {
		t.Fatalf("expected RateLimitStatus to show blocked *.niemands-seite.de, got %+v", items)
	}
}
