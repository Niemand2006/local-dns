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
	"local-dns/internal/devices"
	"local-dns/internal/querylog"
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

func TestBlockPageSelfServicePortalAndPrivacy(t *testing.T) {
	srv, store, ql := newTestFeatureServer(t)
	if err := store.Update(func(c *config.Config) error {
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
		c.Devices = []config.Device{{
			MAC:      "aa:bb:cc:dd:ee:10",
			Name:     "Kinder-iPad",
			GroupIDs: []string{"kids"},
			LastIP:   "192.168.12.77",
		}}
		return nil
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	srv.devices.Rebuild()
	srv.devices.MergeExternalHosts([]devices.ExternalHost{
		{IP: "192.168.12.77", MAC: "aa:bb:cc:dd:ee:10", Hostname: "Kinder-iPad"},
	})

	now := time.Now().UTC()
	ql.Record(querylog.Entry{
		Timestamp: now.Add(-30 * time.Second),
		ClientIP:  "192.168.12.77",
		ClientMAC: "aa:bb:cc:dd:ee:10",
		Domain:    "www.youtube.com",
		QueryType: "A",
		Status:    querylog.StatusBlocked,
		Reason:    "Tageskontingent aufgebraucht",
	})
	ql.Record(querylog.Entry{
		Timestamp: now.Add(-10 * time.Minute), // older than 5m window
		ClientIP:  "192.168.12.77",
		ClientMAC: "aa:bb:cc:dd:ee:10",
		Domain:    "stale-entry.example",
		QueryType: "A",
		Status:    querylog.StatusBlocked,
		Reason:    "Old Block",
	})
	ql.Record(querylog.Entry{
		Timestamp: now.Add(-20 * time.Second), // different device
		ClientIP:  "192.168.12.88",
		ClientMAC: "aa:bb:cc:dd:ee:20",
		Domain:    "other-client.example",
		QueryType: "A",
		Status:    querylog.StatusBlocked,
		Reason:    "Other Block",
	})

	// 1. Private LAN client gets full self-service portal scoped strictly to its own device.
	reqLAN := httptest.NewRequest(http.MethodGet, "http://192.168.12.3:8080/blocked", nil)
	reqLAN.RemoteAddr = "192.168.12.77:55555"
	recLAN := httptest.NewRecorder()
	srv.handler.ServeHTTP(recLAN, reqLAN)
	if recLAN.Code != http.StatusOK {
		t.Fatalf("LAN portal status=%d body=%s", recLAN.Code, recLAN.Body.String())
	}
	bodyLAN := recLAN.Body.String()
	for _, want := range []string{"Geräte-Portal", "Kinder-iPad", "YouTube", "+15 Min. anfragen", "www.youtube.com", "Andere Domain anfragen"} {
		if !strings.Contains(bodyLAN, want) {
			t.Fatalf("expected LAN portal to contain %q", want)
		}
	}
	for _, forbid := range []string{"stale-entry.example", "other-client.example"} {
		if strings.Contains(bodyLAN, forbid) {
			t.Fatalf("LAN portal must NOT contain %q", forbid)
		}
	}

	// 2. Public IP client must NOT receive any LAN device info, budgets, or blocked query log entries.
	reqPub := httptest.NewRequest(http.MethodGet, "https://dns.example.de/blocked", nil)
	reqPub.RemoteAddr = "203.0.113.42:12345"
	recPub := httptest.NewRecorder()
	srv.handler.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusOK {
		t.Fatalf("public portal status=%d", recPub.Code)
	}
	bodyPub := recPub.Body.String()
	for _, leak := range []string{"Kinder-iPad", "www.youtube.com", "other-client.example", "Tageskontingente heute"} {
		if strings.Contains(bodyPub, leak) {
			t.Fatalf("public portal leaked LAN data: %q", leak)
		}
	}
}
