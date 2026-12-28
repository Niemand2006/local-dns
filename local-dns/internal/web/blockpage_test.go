package web

import (
	"fmt"
	"testing"
	"time"
)

func TestUnlockTokenSignVerifyAndSingleUse(t *testing.T) {
	now := time.Now()
	nonce := fmt.Sprintf("test-nonce-%d", now.UnixNano())
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:    nonce,
		Domain:   "example.com",
		ClientIP: "192.168.12.50",
		Minutes:  15,
		Exp:      now.Add(10 * time.Minute).Unix(),
	})
	p, err := verifyAndConsumeUnlockToken(tok, now)
	if err != nil {
		t.Fatalf("expected valid token, got %v", err)
	}
	if p.Domain != "example.com" || p.Minutes != 15 {
		t.Fatalf("unexpected payload: %+v", p)
	}
	if _, err := verifyAndConsumeUnlockToken(tok, now); err == nil {
		t.Fatalf("expected replay (second use) to be rejected")
	}
	expired := signUnlockToken(unlockTokenPayload{
		Nonce: "test-nonce-expired",
		Exp:   now.Add(-time.Minute).Unix(),
	})
	if _, err := verifyAndConsumeUnlockToken(expired, now); err == nil {
		t.Fatalf("expected expired token to be rejected")
	}
}
