package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/devices"
)

func TestParentPortalViewAndFirstDeciderWins(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. GET /parent renders dedicated mobile-friendly parent view.
	pReq := httptest.NewRequest(http.MethodGet, "/parent", nil)
	pReq.RemoteAddr = "192.168.178.10:12345"
	pRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK || !strings.Contains(pRec.Body.String(), "Eltern-Ansicht") {
		t.Fatalf("GET /parent failed: %d", pRec.Code)
	}

	// 2. Create request, approve via dashboard API, then open approval link -> friendly "Bereits erledigt".
	req := httptest.NewRequest(http.MethodPost, "/api/unlock/request",
		bytes.NewBufferString(`{"kind":"domain_allow","domain":"fun.de","minutes":15}`))
	req.RemoteAddr = "192.168.178.40:12345"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, req)
	var rResp struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rResp)

	decRec := doLANJSON(t, srv, http.MethodPost, "/api/unlock/pending/"+rResp.RequestID+"/decide", `{"action":"approve"}`)
	if decRec.Code != http.StatusOK {
		t.Fatalf("decide failed: %d %s", decRec.Code, decRec.Body.String())
	}

	// Second decision via API returns 409 with friendly "Bereits erledigt".
	decRec2 := doLANJSON(t, srv, http.MethodPost, "/api/unlock/pending/"+rResp.RequestID+"/decide", `{"action":"deny"}`)
	if decRec2.Code != http.StatusConflict || !strings.Contains(decRec2.Body.String(), "Bereits erledigt") {
		t.Fatalf("expected 409 Bereits erledigt, got %d: %s", decRec2.Code, decRec2.Body.String())
	}

	// Opening the old HMAC approve link also shows friendly "Bereits erledigt".
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:    rResp.RequestID,
		Kind:     "domain_allow",
		Domain:   "fun.de",
		ClientIP: "192.168.178.40",
		Minutes:  15,
		Exp:      time.Now().Add(5 * time.Minute).Unix(),
	})
	getReq := httptest.NewRequest(http.MethodGet, "/unlock/approve?token="+url.QueryEscape(tok), nil)
	getRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "Bereits erledigt") {
		t.Fatalf("expected friendly already-decided HTML, got %d: %s", getRec.Code, getRec.Body.String())
	}
}

func TestScheduleOverrideAndDeviceProfiles(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Apply Smart-TV device profile creates group and binds MAC.
	profList := doLANJSON(t, srv, http.MethodGet, "/api/device-profiles", "")
	if profList.Code != http.StatusOK || !strings.Contains(profList.Body.String(), "smart_tv") {
		t.Fatalf("list profiles failed: %d %s", profList.Code, profList.Body.String())
	}
	appRec := doLANJSON(t, srv, http.MethodPost, "/api/devices/apply-profile", `{"profile_id":"smart_tv","mac":"aa:bb:cc:dd:ee:77"}`)
	if appRec.Code != http.StatusOK {
		t.Fatalf("apply smart_tv profile failed: %d %s", appRec.Code, appRec.Body.String())
	}

	// 2. Schedule override sets ScheduleOverrideUntil and relaxes an inactive daytime window.
	if err := store.Update(func(c *config.Config) error {
		c.Groups = append(c.Groups, config.Group{
			ID:              "bedtime-grp",
			Name:            "Schlafenszeit-Test",
			BlockedServices: []string{"tiktok"},
			Schedule: &config.GroupSchedule{
				Enabled:   true,
				StartTime: "03:00",
				EndTime:   "03:01",
			},
		})
		c.Devices = append(c.Devices, config.Device{
			MAC:      "aa:bb:cc:dd:ee:88",
			Name:     "Test-Handy",
			GroupIDs: []string{"bedtime-grp"},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv.devices.Rebuild()
	srv.devices.MergeExternalHosts([]devices.ExternalHost{
		{IP: "192.168.178.88", MAC: "aa:bb:cc:dd:ee:88", Hostname: "Test-Handy"},
	})

	ovRec := doLANJSON(t, srv, http.MethodPost, "/api/groups/bedtime-grp/schedule-override", `{"minutes":60}`)
	if ovRec.Code != http.StatusOK || !strings.Contains(ovRec.Body.String(), "schedule_override_until") {
		t.Fatalf("schedule override failed: %d %s", ovRec.Code, ovRec.Body.String())
	}
	dec, _ := srv.devices.CheckForIPAt("192.168.178.88", "tiktok.com", time.Now())
	if !dec.Blocked {
		t.Fatal("expected schedule override to force group evaluation outside the 03:00-03:01 window")
	}
}

func TestPrintableQRVouchersAndHealthWatchdog(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Create a voucher and verify GET /vouchers/print renders SVG QR + code.
	vRec := doLANJSON(t, srv, http.MethodPost, "/api/vouchers", `{"code":"BONUS-7777","kind":"domain_allow","domain":"schule.de","minutes":30}`)
	if vRec.Code != http.StatusCreated {
		t.Fatalf("create voucher failed: %d %s", vRec.Code, vRec.Body.String())
	}
	pReq := httptest.NewRequest(http.MethodGet, "/vouchers/print", nil)
	pReq.RemoteAddr = "192.168.178.10:12345"
	pRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK || !strings.Contains(pRec.Body.String(), "BONUS-7777") || !strings.Contains(pRec.Body.String(), "<svg") {
		t.Fatalf("GET /vouchers/print failed: %d", pRec.Code)
	}

	// 2. GET /blocked?voucher=BONUS-7777 pre-fills the voucher input and shows its duration.
	bReq := httptest.NewRequest(http.MethodGet, "/blocked?voucher=BONUS-7777", nil)
	bReq.RemoteAddr = "192.168.178.10:12345"
	bRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(bRec, bReq)
	bBody := bRec.Body.String()
	if bRec.Code != http.StatusOK || !strings.Contains(bBody, `value="BONUS-7777"`) ||
		!strings.Contains(bBody, `data-voucher-minutes="30"`) || !strings.Contains(bBody, `+30 Min. einlösen`) {
		t.Fatalf("expected /blocked?voucher=BONUS-7777 to pre-fill code and show 30m duration, got %d", bRec.Code)
	}

	// 3. GET /api/health/watchdog returns structured checks and overall status.
	hRec := doLANJSON(t, srv, http.MethodGet, "/api/health/watchdog", "")
	if hRec.Code != http.StatusOK {
		t.Fatalf("watchdog failed: %d %s", hRec.Code, hRec.Body.String())
	}
	var wd struct {
		Status     string `json:"status"`
		TotalCount int    `json:"total_count"`
	}
	_ = json.Unmarshal(hRec.Body.Bytes(), &wd)
	if wd.Status == "" || wd.TotalCount < 4 {
		t.Fatalf("unexpected watchdog payload: %+v", wd)
	}
}
