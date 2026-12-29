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
	// Preview GET (e.g. Discord bot prefetch) must NOT consume token or grant bonus.
	getReq := httptest.NewRequest(http.MethodGet, "/unlock/approve?token="+url.QueryEscape(tok), nil)
	getRec := httptest.NewRecorder()
	srv.handleApproveUnlockPage(getRec, getReq)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "Jetzt genehmigen") {
		t.Fatalf("expected GET confirmation page, got %d %s", getRec.Code, getRec.Body.String())
	}
	if store.Snapshot().Groups[0].TimeBudgets[0].BonusMinutes != 0 {
		t.Fatalf("GET preview must NOT grant bonus minutes")
	}

	// POST consumes token and grants +15 bonus minutes.
	appReq := httptest.NewRequest(http.MethodPost, "/unlock/approve", strings.NewReader("token="+url.QueryEscape(tok)))
	appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appRec := httptest.NewRecorder()
	srv.handleApproveUnlock(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve budget bonus failed: %d %s", appRec.Code, appRec.Body.String())
	}
	snap := store.Snapshot()
	if snap.Groups[0].TimeBudgets[0].BonusMinutes != 15 {
		t.Fatalf("expected BonusMinutes=15, got %d", snap.Groups[0].TimeBudgets[0].BonusMinutes)
	}

	// Second POST must be rejected (single-use).
	appReq2 := httptest.NewRequest(http.MethodPost, "/unlock/approve", strings.NewReader("token="+url.QueryEscape(tok)))
	appReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appRec2 := httptest.NewRecorder()
	srv.handleApproveUnlock(appRec2, appReq2)
	if appRec2.Code != http.StatusBadRequest {
		t.Fatalf("expected replay POST rejected with 400, got %d", appRec2.Code)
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

func TestBlockPageDeviceSelectorServiceAllowAndDuration(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	handyMAC := "aa:bb:cc:dd:ee:01"
	tvMAC := "aa:bb:cc:dd:ee:02"
	livingMAC := "aa:bb:cc:dd:ee:03"
	parentMAC := "aa:bb:cc:dd:ee:04"

	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{
			{ID: "kids", Name: "Kinder", BlockedServices: []string{"youtube"}},
			{ID: "living", Name: "Wohnzimmer", BlockedServices: []string{"netflix"}, AllowPortalRequests: true},
			{ID: "parents", Name: "Eltern", BlockedServices: []string{"tiktok"}, AllowPortalRequests: false},
		}
		c.Devices = []config.Device{
			{MAC: handyMAC, Name: "Kinder-Handy", GroupIDs: []string{"kids"}, LastIP: "192.168.12.10"},
			{MAC: tvMAC, Name: "Fernseher", GroupIDs: []string{"kids"}, LastIP: "192.168.12.20"},
			{MAC: livingMAC, Name: "Wohnzimmer-TV", GroupIDs: []string{"living"}, LastIP: "192.168.12.30"},
			{MAC: parentMAC, Name: "Eltern-PC", GroupIDs: []string{"parents"}, LastIP: "192.168.12.40"},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	srv.devices.Rebuild()
	srv.devices.MergeExternalHosts([]devices.ExternalHost{
		{IP: "192.168.12.10", MAC: handyMAC, Hostname: "Kinder-Handy"},
		{IP: "192.168.12.20", MAC: tvMAC, Hostname: "Fernseher"},
		{IP: "192.168.12.30", MAC: livingMAC, Hostname: "Wohnzimmer-TV"},
		{IP: "192.168.12.40", MAC: parentMAC, Hostname: "Eltern-PC"},
	})

	// 1. Portal lists Fernseher (same group) and Wohnzimmer-TV (AllowPortalRequests=true), NOT Eltern-PC.
	req := httptest.NewRequest(http.MethodGet, "http://192.168.12.3:8080/blocked?device="+url.QueryEscape(tvMAC), nil)
	req.RemoteAddr = "192.168.12.10:55555"
	rec := httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("portal status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Für welches Gerät?", "Fernseher", "Wohnzimmer-TV", "YouTube", "15 Min.", "30 Min.", "60 Min.", "2 Std."} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected portal to contain %q", want)
		}
	}
	if strings.Contains(body, "Eltern-PC") {
		t.Fatalf("portal must NOT expose Eltern-PC")
	}

	// 2. Spoofed request targeting Eltern-PC must be rejected with 403 Forbidden.
	badBody := fmt.Sprintf(`{"kind":"service_allow","service_id":"tiktok","target_mac":"%s","minutes":30}`, parentMAC)
	badReq := httptest.NewRequest(http.MethodPost, "/api/unlock/request", bytes.NewBufferString(badBody))
	badReq.RemoteAddr = "192.168.12.10:55555"
	badRec := httptest.NewRecorder()
	srv.handleRequestUnlock(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed target_mac, got %d body=%s", badRec.Code, badRec.Body.String())
	}

	// 3. Request YouTube for Fernseher for 60 minutes.
	okBody := fmt.Sprintf(`{"kind":"service_allow","service_id":"youtube","target_mac":"%s","minutes":60}`, tvMAC)
	okReq := httptest.NewRequest(http.MethodPost, "/api/unlock/request", bytes.NewBufferString(okBody))
	okReq.RemoteAddr = "192.168.12.10:55555"
	okRec := httptest.NewRecorder()
	srv.handleRequestUnlock(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowed service request, got %d body=%s", okRec.Code, okRec.Body.String())
	}

	// 4. Approve signed service_allow token and verify ALL YouTube domains are temp-allowed for tvMAC for ~60m.
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:       fmt.Sprintf("svc-nonce-%d", time.Now().UnixNano()),
		Kind:        "service_allow",
		ClientIP:    "192.168.12.10",
		TargetMAC:   tvMAC,
		TargetName:  "Fernseher",
		ServiceID:   "youtube",
		ServiceName: "YouTube",
		Minutes:     60,
		Exp:         time.Now().Add(5 * time.Minute).Unix(),
	})
	// Multiple GET previews (e.g. Discord/Telegram link preview bots) must NOT consume the token or add rules.
	for i := 0; i < 2; i++ {
		previewReq := httptest.NewRequest(http.MethodGet, "/unlock/approve?token="+url.QueryEscape(tok), nil)
		previewRec := httptest.NewRecorder()
		srv.handleApproveUnlockPage(previewRec, previewReq)
		if previewRec.Code != http.StatusOK || !strings.Contains(previewRec.Body.String(), "Jetzt genehmigen") || !strings.Contains(previewRec.Body.String(), "Fernseher") {
			t.Fatalf("GET preview #%d failed: %d %s", i+1, previewRec.Code, previewRec.Body.String())
		}
		if len(store.Snapshot().TempAllows) != 0 {
			t.Fatalf("GET preview must NOT create temp allow rules")
		}
	}

	// Approve via POST and verify ALL YouTube domains are temp-allowed for tvMAC for ~60m.
	appReq := httptest.NewRequest(http.MethodPost, "/unlock/approve", strings.NewReader("token="+url.QueryEscape(tok)))
	appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appRec := httptest.NewRecorder()
	srv.handleApproveUnlock(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve service_allow failed: %d body=%s", appRec.Code, appRec.Body.String())
	}

	svc, _ := devices.ServiceByID("youtube")
	snap := store.Snapshot()
	foundDoms := make(map[string]bool)
	now := time.Now().UTC()
	for _, r := range snap.TempAllows {
		if !strings.EqualFold(r.DeviceMAC, tvMAC) {
			continue
		}
		exp, ok := r.ExpiryTime()
		if !ok {
			t.Fatalf("invalid expiry on temp allow: %+v", r)
		}
		rem := exp.Sub(now)
		if rem < 58*time.Minute || rem > 61*time.Minute {
			t.Fatalf("expected ~60m expiry for %s, got %v", r.Domain, rem)
		}
		foundDoms[r.Domain] = true
	}
	for _, dom := range svc.Domains {
		if !foundDoms[config.NormalizeDomain(dom)] {
			t.Fatalf("missing temp allow for YouTube domain %q on Fernseher MAC (got %v)", dom, foundDoms)
		}
	}
}

func TestBlockPageAdminDirectUnlockAndAuthGuard(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	tvMAC := "aa:bb:cc:dd:ee:02"
	parentMAC := "aa:bb:cc:dd:ee:04"

	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{
			{
				ID:              "kids",
				Name:            "Kinder",
				BlockedServices: []string{"youtube"},
				TimeBudgets: []config.GroupTimeBudget{{
					ID:           "tb-yt",
					Name:         "YouTube",
					Services:     []string{"youtube"},
					DailyMinutes: 30,
					Enabled:      true,
				}},
			},
			{ID: "parents", Name: "Eltern", BlockedServices: []string{"tiktok"}, AllowPortalRequests: false},
		}
		c.Devices = []config.Device{
			{MAC: tvMAC, Name: "Fernseher", GroupIDs: []string{"kids"}, LastIP: "192.168.12.20"},
			{MAC: parentMAC, Name: "Eltern-PC", GroupIDs: []string{"parents"}, LastIP: "192.168.12.40"},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	srv.devices.Rebuild()

	// 1. Without auth enabled, POST /api/unlock/direct must be forbidden (403).
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/unlock/direct", bytes.NewBufferString(`{"kind":"service_allow","service_id":"youtube","target_mac":"`+tvMAC+`","minutes":60}`))
	reqNoAuth.RemoteAddr = "192.168.12.99:12345"
	reqNoAuth.Header.Set("X-Requested-With", "LocalDNS")
	recNoAuth := httptest.NewRecorder()
	srv.handler.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when auth disabled, got %d body=%s", recNoAuth.Code, recNoAuth.Body.String())
	}

	// Enable password auth.
	_ = store.Update(func(c *config.Config) error {
		c.Auth.Enabled = true
		c.Auth.Username = "admin"
		c.Auth.PasswordHash = "$2a$10$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		return nil
	})

	// 2. Unauthenticated LAN client with auth enabled gets 401.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/unlock/direct", bytes.NewBufferString(`{"kind":"service_allow","service_id":"youtube","target_mac":"`+tvMAC+`","minutes":60}`))
	reqUnauth.RemoteAddr = "192.168.12.99:12345"
	reqUnauth.Header.Set("X-Requested-With", "LocalDNS")
	recUnauth := httptest.NewRecorder()
	srv.handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when unauthenticated, got %d body=%s", recUnauth.Code, recUnauth.Body.String())
	}

	// 3. Authenticated admin (even from public IP) sees ALL devices including Eltern-PC and Admin-Modus badge.
	sessToken, _, err := srv.auth.CreateSession("admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	adminCookie := &http.Cookie{Name: sessionCookieName, Value: sessToken}

	portalReq := httptest.NewRequest(http.MethodGet, "https://dns.example.de/blocked?device="+url.QueryEscape(tvMAC), nil)
	portalReq.RemoteAddr = "203.0.113.55:44444"
	portalReq.AddCookie(adminCookie)
	portalRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(portalRec, portalReq)
	if portalRec.Code != http.StatusOK {
		t.Fatalf("admin portal status=%d body=%s", portalRec.Code, portalRec.Body.String())
	}
	body := portalRec.Body.String()
	for _, want := range []string{"Admin-Modus", "Fernseher", "Eltern-PC", "direkt", "YouTube"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected admin portal to contain %q", want)
		}
	}

	// 4. Admin direct-unlock for service_allow (YouTube 60m on Fernseher).
	svcReq := httptest.NewRequest(http.MethodPost, "/api/unlock/direct", bytes.NewBufferString(`{"kind":"service_allow","service_id":"youtube","target_mac":"`+tvMAC+`","minutes":60}`))
	svcReq.RemoteAddr = "203.0.113.55:44444"
	svcReq.Header.Set("X-Requested-With", "LocalDNS")
	svcReq.AddCookie(adminCookie)
	svcRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(svcRec, svcReq)
	if svcRec.Code != http.StatusOK {
		t.Fatalf("admin direct service_allow failed: %d body=%s", svcRec.Code, svcRec.Body.String())
	}
	if len(store.Snapshot().TempAllows) == 0 {
		t.Fatalf("expected YouTube TempAllow rules created by admin direct unlock")
	}

	// 5. Admin direct-unlock for budget_bonus (+30m).
	bReq := httptest.NewRequest(http.MethodPost, "/api/unlock/direct", bytes.NewBufferString(`{"kind":"budget_bonus","group_id":"kids","budget_id":"tb-yt","minutes":30}`))
	bReq.RemoteAddr = "203.0.113.55:44444"
	bReq.Header.Set("X-Requested-With", "LocalDNS")
	bReq.AddCookie(adminCookie)
	bRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("admin direct budget_bonus failed: %d body=%s", bRec.Code, bRec.Body.String())
	}
	if store.Snapshot().Groups[0].TimeBudgets[0].BonusMinutes != 30 {
		t.Fatalf("expected BonusMinutes=30, got %d", store.Snapshot().Groups[0].TimeBudgets[0].BonusMinutes)
	}
}

func TestBlockPagePortalV2LiveStatusReasonBrandingAndPWA(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Branding update reflects on /blocked and /blocked.webmanifest.
	recBrand := doLANJSON(t, srv, http.MethodPut, "/api/blockpage/branding", `{"title":"Familien-WLAN Portal","theme":"light"}`)
	if recBrand.Code != http.StatusOK {
		t.Fatalf("PUT /api/blockpage/branding expected 200, got %d: %s", recBrand.Code, recBrand.Body.String())
	}

	reqManifest := httptest.NewRequest(http.MethodGet, "/blocked.webmanifest", nil)
	reqManifest.RemoteAddr = "192.168.178.30:12345"
	recManifest := httptest.NewRecorder()
	srv.handler.ServeHTTP(recManifest, reqManifest)
	if recManifest.Code != http.StatusOK {
		t.Fatalf("GET /blocked.webmanifest expected 200, got %d", recManifest.Code)
	}
	var mf map[string]any
	if err := json.Unmarshal(recManifest.Body.Bytes(), &mf); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if mf["name"] != "Familien-WLAN Portal" || mf["start_url"] != "/blocked" {
		t.Fatalf("unexpected manifest: %+v", mf)
	}

	reqPage := httptest.NewRequest(http.MethodGet, "/blocked", nil)
	reqPage.RemoteAddr = "192.168.178.30:12345"
	recPage := httptest.NewRecorder()
	srv.handler.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("GET /blocked expected 200, got %d", recPage.Code)
	}
	pageBody := recPage.Body.String()
	for _, want := range []string{"Familien-WLAN Portal", `data-theme="light"`, `/blocked.webmanifest`, "Hausaufgaben"} {
		if !strings.Contains(pageBody, want) {
			t.Fatalf("expected /blocked to contain %q", want)
		}
	}

	// 2. Request with reason returns request_id, status is pending, then approved after POST /unlock/approve.
	recReq := httptest.NewRequest(http.MethodPost, "/api/unlock/request",
		bytes.NewBufferString(`{"kind":"domain_allow","domain":"schule.de","minutes":15,"reason":"Hausaufgaben"}`))
	recReq.RemoteAddr = "192.168.178.30:12345"
	recReq.Header.Set("Content-Type", "application/json")
	wReq := httptest.NewRecorder()
	srv.handler.ServeHTTP(wReq, recReq)
	if wReq.Code != http.StatusOK {
		t.Fatalf("POST /api/unlock/request expected 200, got %d: %s", wReq.Code, wReq.Body.String())
	}
	var reqResp struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(wReq.Body.Bytes(), &reqResp); err != nil || reqResp.RequestID == "" {
		t.Fatalf("expected non-empty request_id, got body=%s", wReq.Body.String())
	}

	stReq := httptest.NewRequest(http.MethodGet, "/api/unlock/status?id="+url.QueryEscape(reqResp.RequestID), nil)
	stReq.RemoteAddr = "192.168.178.30:12345"
	stRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"pending"`) {
		t.Fatalf("expected pending status, got %d: %s", stRec.Code, stRec.Body.String())
	}

	// Approve matching token with same nonce and verify status flips to approved.
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:    reqResp.RequestID,
		Kind:     "domain_allow",
		Domain:   "schule.de",
		ClientIP: "192.168.178.30",
		Reason:   "Hausaufgaben",
		Minutes:  15,
		Exp:      time.Now().Add(5 * time.Minute).Unix(),
	})
	previewReq := httptest.NewRequest(http.MethodGet, "/unlock/approve?token="+url.QueryEscape(tok), nil)
	previewRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(previewRec, previewReq)
	if previewRec.Code != http.StatusOK || !strings.Contains(previewRec.Body.String(), "Hausaufgaben") {
		t.Fatalf("expected approve preview page to show reason, got %d: %s", previewRec.Code, previewRec.Body.String())
	}

	appForm := url.Values{"token": {tok}}
	appReq := httptest.NewRequest(http.MethodPost, "/unlock/approve", strings.NewReader(appForm.Encode()))
	appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("POST /unlock/approve expected 200, got %d: %s", appRec.Code, appRec.Body.String())
	}

	stReq2 := httptest.NewRequest(http.MethodGet, "/api/unlock/status?id="+url.QueryEscape(reqResp.RequestID), nil)
	stReq2.RemoteAddr = "192.168.178.30:12345"
	stRec2 := httptest.NewRecorder()
	srv.handler.ServeHTTP(stRec2, stReq2)
	var stResp struct {
		Status       string `json:"status"`
		AllowedUntil int64  `json:"allowed_until"`
	}
	if err := json.Unmarshal(stRec2.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.Status != "approved" || stResp.AllowedUntil <= 0 {
		t.Fatalf("expected approved status with allowed_until > 0, got %+v", stResp)
	}
}
