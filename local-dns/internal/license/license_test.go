package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func mustKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignAndVerifyLifetimePro(t *testing.T) {
	pub, priv := mustKeypair(t)
	features, limits := DefaultTierFeatures(TierPro)
	key, err := Sign(Claims{
		ID:       "LIC-2026-0001",
		Tier:     TierPro,
		Email:    "user@example.de",
		Features: features,
		Limits:   limits,
	}, priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if !strings.HasPrefix(key, "LDNS1.") {
		t.Fatalf("expected LDNS1. prefix, got %q", key)
	}

	st, err := VerifyWithPublicKey(key, pub, time.Now())
	if err != nil {
		t.Fatalf("VerifyWithPublicKey failed: %v", err)
	}
	if !st.Active || st.Tier != TierPro || st.ExpiresAt != "" || st.Holder != "user@example.de" {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestTimedLicenseAndGracePeriod(t *testing.T) {
	pub, priv := mustKeypair(t)
	key, err := Sign(Claims{
		ID:        "LIC-BIZ-1",
		Tier:      TierBusiness,
		ExpiresAt: "2026-06-30",
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	// Before expiry
	st, err := VerifyWithPublicKey(key, pub, time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC))
	if err != nil || !st.Active || st.InGracePeriod || st.Tier != TierBusiness {
		t.Fatalf("expected active business key before expiry, got %+v err=%v", st, err)
	}

	// Within 14-day grace period
	st, err = VerifyWithPublicKey(key, pub, time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC))
	if err != nil || !st.Active || !st.InGracePeriod || st.Tier != TierBusiness {
		t.Fatalf("expected active grace-period status, got %+v err=%v", st, err)
	}

	// Past 14-day grace period
	st, err = VerifyWithPublicKey(key, pub, time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC))
	if err == nil || st.Active || !st.Expired || st.Tier != TierFree {
		t.Fatalf("expected expired free status past grace period, got %+v err=%v", st, err)
	}
}

func TestRejectTamperedWrongKeyAndMalformed(t *testing.T) {
	pub, priv := mustKeypair(t)
	otherPub, _ := mustKeypair(t)
	key, err := Sign(Claims{ID: "LIC-T", Tier: TierPro}, priv)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper 1 char inside payload
	parts := strings.Split(key, ".")
	b := []byte(parts[1])
	if b[len(b)-1] == 'A' {
		b[len(b)-1] = 'B'
	} else {
		b[len(b)-1] = 'A'
	}
	tampered := parts[0] + "." + string(b) + "." + parts[2]
	if _, err := VerifyWithPublicKey(tampered, pub, time.Now()); err == nil {
		t.Fatal("expected tampered key to fail verification")
	}

	// Wrong public key
	if _, err := VerifyWithPublicKey(key, otherPub, time.Now()); err == nil {
		t.Fatal("expected wrong public key to fail verification")
	}

	// Malformed inputs
	for _, bad := range []string{"", "INVALID", "LDNS2.a.b", "LDNS1.onlytwo"} {
		if _, err := VerifyWithPublicKey(bad, pub, time.Now()); err == nil {
			t.Fatalf("expected malformed key %q to fail", bad)
		}
	}
}

func TestEvaluateEnforcedDefault(t *testing.T) {
	t.Setenv("LOCALDNS_LICENSE_PUBKEY", "")
	st := Evaluate("", time.Now())
	if !st.Enforced {
		t.Fatal("expected Enforced=true by default")
	}
	if !st.PublicKeyConfigured {
		t.Fatal("expected embedded defaultPublicKeyHex to be configured")
	}
	if st.HasFeature("cluster_sync") || st.HasFeature("anything") {
		t.Fatal("expected HasFeature to return false in Free mode when Enforced=true")
	}
	if !st.WithinLimit(0, FreeMaxCerts) {
		t.Fatal("expected WithinLimit(0, 1) to be true in Free mode")
	}
	if st.WithinLimit(1, FreeMaxCerts) {
		t.Fatal("expected WithinLimit(1, 1) to be false in Free mode")
	}

	pub, priv := mustKeypair(t)
	features, limits := DefaultTierFeatures(TierPro)
	key, err := Sign(Claims{
		ID:       "LIC-PRO-CHECK",
		Tier:     TierPro,
		Features: features,
		Limits:   limits,
	}, priv)
	if err != nil {
		t.Fatalf("Sign pro failed: %v", err)
	}
	proSt, err := VerifyWithPublicKey(key, pub, time.Now())
	if err != nil {
		t.Fatalf("VerifyWithPublicKey pro failed: %v", err)
	}
	if !proSt.WithinLimit(10, 1) {
		t.Fatal("expected active Pro status to bypass Free limits")
	}
	if !proSt.HasFeature("threat_autoblock") {
		t.Fatal("expected Pro tier default features to include threat_autoblock")
	}
}

func TestOwnerKeyFullAccessWhenEnforced(t *testing.T) {
	pub, priv := mustKeypair(t)
	features, limits := DefaultTierFeatures(TierOwner)
	key, err := Sign(Claims{
		ID:        "OWNER-001",
		Tier:      TierOwner,
		Email:     "owner@example.de",
		ExpiresAt: "2020-01-01", // owner keys remain valid lifetime
		Features:  features,
		Limits:    limits,
	}, priv)
	if err != nil {
		t.Fatalf("Sign owner failed: %v", err)
	}
	st, err := VerifyWithPublicKey(key, pub, time.Now())
	if err != nil {
		t.Fatalf("VerifyWithPublicKey owner failed: %v", err)
	}
	if !st.Active || !st.IsOwner || st.Tier != TierOwner || st.Limits.MaxClusterPeers != -1 {
		t.Fatalf("unexpected owner status: %+v", st)
	}
	st.Enforced = true
	if !st.HasFeature("future_pro_feature") || !st.WithinLimit(9999, 1) {
		t.Fatalf("expected owner to bypass all enforced features and limits")
	}
	if _, err := VerifyWithPublicKey(key+"tamper", pub, time.Now()); err == nil {
		t.Fatal("expected tampered owner key to fail verification")
	}
}
