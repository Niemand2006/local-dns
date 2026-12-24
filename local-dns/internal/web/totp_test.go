package web

import (
	"testing"
	"time"
)

func TestTOTPGenerateAndVerify(t *testing.T) {
	secret, err := generateTOTPSecret()
	if err != nil {
		t.Fatalf("generateTOTPSecret failed: %v", err)
	}
	now := time.Now()
	code, ok := computeTOTP(secret, now.Unix()/30)
	if !ok || len(code) != 6 {
		t.Fatalf("unexpected TOTP code: %q ok=%v", code, ok)
	}
	if !verifyTOTP(secret, code, now) {
		t.Fatalf("expected valid TOTP code %q to verify", code)
	}
	if verifyTOTP(secret, "000000", now) && code != "000000" {
		t.Fatalf("expected wrong TOTP code to fail")
	}
}
