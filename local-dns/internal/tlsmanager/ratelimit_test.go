package tlsmanager

import (
	"strings"
	"testing"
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
}
