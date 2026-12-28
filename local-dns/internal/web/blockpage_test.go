package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"local-dns/internal/config"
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

func TestBlockPageRedirectAndAdminHosts(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	_ = store.Update(func(c *config.Config) error {
		c.BlockMode = config.BlockModePage
		c.BlockPageIP = "192.168.12.3"
		c.BlockPageURL = "http://192.168.12.3:8080"
		c.TLS.Certificates = []config.ManagedCertificate{{
			ID:      "c1",
			Domains: []string{"dns.example.de"},
		}}
		return nil
	})

	// 1. Foreign HTTP Host redirects 302 to BlockPageURL/blocked?domain=...
	req := httptest.NewRequest(http.MethodGet, "http://ads.blocked.test/some/page", nil)
	req.Host = "ads.blocked.test"
	req.RemoteAddr = "192.168.12.50:12345"
	rec := httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect for foreign host, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if loc != "http://192.168.12.3:8080/blocked?domain=ads.blocked.test" {
		t.Fatalf("unexpected redirect location: %q", loc)
	}

	// 2. Without BlockPageURL, serves block page directly with inline-script CSP.
	_ = store.Update(func(c *config.Config) error {
		c.BlockPageURL = ""
		return nil
	})
	recDirect := httptest.NewRecorder()
	srv.handler.ServeHTTP(recDirect, req)
	if recDirect.Code != http.StatusOK {
		t.Fatalf("expected 200 direct block page, got %d", recDirect.Code)
	}
	if !strings.Contains(recDirect.Header().Get("Content-Security-Policy"), "'unsafe-inline'") {
		t.Fatalf("expected CSP allowing inline script, got %q", recDirect.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(recDirect.Body.String(), "ads.blocked.test") {
		t.Fatalf("expected blocked domain in response body")
	}

	// 3. Self/Admin hosts must NOT redirect.
	for _, host := range []string{"localhost:8080", "192.168.12.3:8080", "dns.example.de"} {
		cfg := store.Snapshot()
		if !isSelfAdminHost(host, cfg) {
			t.Fatalf("expected %q recognized as self/admin host", host)
		}
	}
}

func TestBlockPageBudgetBonusUnlockFlow(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	_ = store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{{
			ID:   "kids",
			Name: "Kinder",
			TimeBudgets: []config.GroupTimeBudget{{
				ID:           "tb-yt",
				Name:         "YouTube",
				Services:     []string{"youtube"},
				DailyMinutes: 30,
				Enabled:      true,
			}},
		}}
		return nil
	})

	// Request +15m budget bonus
	body := bytes.NewBufferString(`{"kind":"budget_bonus","domain":"youtube.com","group_id":"kids","budget_id":"tb-yt","minutes":15}`)
	req := httptest.NewRequest(http.MethodPost, "/api/unlock/request", body)
	req.RemoteAddr = "192.168.12.99:54321"
	rec := httptest.NewRecorder()
	srv.handleRequestUnlock(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unlock request failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["kind"] != "budget_bonus" {
		t.Fatalf("expected kind=budget_bonus, got %v", resp["kind"])
	}

	// Directly approve a signed budget_bonus token and verify BonusMinutes increased by 15.
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:      fmt.Sprintf("budget-nonce-%d", time.Now().UnixNano()),
		Kind:       "budget_bonus",
		Domain:     "youtube.com",
		ClientIP:   "192.168.12.99",
		GroupID:    "kids",
		BudgetID:   "tb-yt",
		BudgetName: "YouTube",
		Minutes:    15,
		Exp:        time.Now().Add(5 * time.Minute).Unix(),
	})
	appReq := httptest.NewRequest(http.MethodGet, "/unlock/approve?token="+url.QueryEscape(tok), nil)
	appRec := httptest.NewRecorder()
	srv.handleApproveUnlock(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve budget bonus failed: %d %s", appRec.Code, appRec.Body.String())
	}
	snap := store.Snapshot()
	if snap.Groups[0].TimeBudgets[0].BonusMinutes != 15 {
		t.Fatalf("expected BonusMinutes=15, got %d", snap.Groups[0].TimeBudgets[0].BonusMinutes)
	}
}
