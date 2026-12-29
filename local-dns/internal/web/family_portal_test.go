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

func TestFamilyPortalDenyReplyAndPendingDashboard(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Child submits unlock request with reason.
	recReq := httptest.NewRequest(http.MethodPost, "/api/unlock/request",
		bytes.NewBufferString(`{"kind":"domain_allow","domain":"tiktok.com","minutes":15,"reason":"Kurz schauen"}`))
	recReq.RemoteAddr = "192.168.178.40:12345"
	recReq.Header.Set("Content-Type", "application/json")
	wReq := httptest.NewRecorder()
	srv.handler.ServeHTTP(wReq, recReq)
	if wReq.Code != http.StatusOK {
		t.Fatalf("request failed: %d %s", wReq.Code, wReq.Body.String())
	}
	var reqResp struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(wReq.Body.Bytes(), &reqResp)
	if reqResp.RequestID == "" {
		t.Fatal("missing request_id")
	}

	// 2. Admin sees it in GET /api/unlock/pending.
	pendRec := doLANJSON(t, srv, http.MethodGet, "/api/unlock/pending", "")
	if pendRec.Code != http.StatusOK || !strings.Contains(pendRec.Body.String(), reqResp.RequestID) {
		t.Fatalf("expected pending list to include %q, got %d: %s", reqResp.RequestID, pendRec.Code, pendRec.Body.String())
	}

	// 3. Admin denies with reply via dashboard API.
	decRec := doLANJSON(t, srv, http.MethodPost, "/api/unlock/pending/"+reqResp.RequestID+"/decide", `{"action":"deny","reply":"Erst Hausaufgaben fertig"}`)
	if decRec.Code != http.StatusOK {
		t.Fatalf("decide deny failed: %d %s", decRec.Code, decRec.Body.String())
	}

	// 4. Child live poll receives status="denied" and parent reply.
	stReq := httptest.NewRequest(http.MethodGet, "/api/unlock/status?id="+url.QueryEscape(reqResp.RequestID), nil)
	stReq.RemoteAddr = "192.168.178.40:12345"
	stRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(stRec, stReq)
	var stResp struct {
		Status string `json:"status"`
		Reply  string `json:"reply"`
	}
	_ = json.Unmarshal(stRec.Body.Bytes(), &stResp)
	if stResp.Status != "denied" || stResp.Reply != "Erst Hausaufgaben fertig" {
		t.Fatalf("unexpected denied status: %+v", stResp)
	}
}

func TestFamilyPortalParentPIN(t *testing.T) {
	srv, _ := newTestServer(t)

	// Set 4-digit Parent PIN via branding API.
	recSet := doLANJSON(t, srv, http.MethodPut, "/api/blockpage/branding", `{"title":"Kinder-WLAN","theme":"dark","parent_pin":"4821"}`)
	if recSet.Code != http.StatusOK || !strings.Contains(recSet.Body.String(), `"has_parent_pin":true`) {
		t.Fatalf("set PIN failed: %d %s", recSet.Code, recSet.Body.String())
	}

	// Wrong PIN -> 401.
	badReq := httptest.NewRequest(http.MethodPost, "/api/unlock/pin", bytes.NewBufferString(`{"pin":"0000","kind":"domain_allow","domain":"test.de","minutes":15}`))
	badReq.RemoteAddr = "192.168.178.41:12345"
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong PIN, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// Valid PIN -> 200 immediate unlock.
	okReq := httptest.NewRequest(http.MethodPost, "/api/unlock/pin", bytes.NewBufferString(`{"pin":"4821","kind":"domain_allow","domain":"test.de","minutes":15}`))
	okReq.RemoteAddr = "192.168.178.41:12345"
	okReq.Header.Set("Content-Type", "application/json")
	okRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), `"ok":true`) {
		t.Fatalf("expected 200 for valid PIN, got %d: %s", okRec.Code, okRec.Body.String())
	}
}

func TestFamilyPortalVouchersAndGroupTimeout(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Voucher create -> redeem -> double-redeem rejected.
	vRec := doLANJSON(t, srv, http.MethodPost, "/api/vouchers", `{"code":"BONUS-9999","kind":"domain_allow","domain":"video.de","minutes":30}`)
	if vRec.Code != http.StatusCreated {
		t.Fatalf("create voucher failed: %d %s", vRec.Code, vRec.Body.String())
	}
	redReq := httptest.NewRequest(http.MethodPost, "/api/vouchers/redeem", bytes.NewBufferString(`{"code":"bonus-9999"}`))
	redReq.RemoteAddr = "192.168.178.42:12345"
	redReq.Header.Set("Content-Type", "application/json")
	redRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(redRec, redReq)
	if redRec.Code != http.StatusOK {
		t.Fatalf("redeem voucher failed: %d %s", redRec.Code, redRec.Body.String())
	}
	redRec2 := httptest.NewRecorder()
	redReq2 := httptest.NewRequest(http.MethodPost, "/api/vouchers/redeem", bytes.NewBufferString(`{"code":"BONUS-9999"}`))
	redReq2.RemoteAddr = "192.168.178.42:12345"
	redReq2.Header.Set("Content-Type", "application/json")
	srv.handler.ServeHTTP(redRec2, redReq2)
	if redRec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on double redeem, got %d: %s", redRec2.Code, redRec2.Body.String())
	}

	// 2. Group timeout blocks DNS queries and shows banner + schedule on /blocked.
	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{{
			ID:   "kids-test",
			Name: "Kinder",
			Schedule: &config.GroupSchedule{
				Enabled:   true,
				StartTime: "20:00",
				EndTime:   "07:00",
			},
		}}
		c.Devices = []config.Device{{
			MAC:      "aa:bb:cc:dd:ee:99",
			Name:     "Tochter-Handy",
			GroupIDs: []string{"kids-test"},
			LastIP:   "192.168.178.99",
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv.devices.Rebuild()
	srv.devices.MergeExternalHosts([]devices.ExternalHost{
		{IP: "192.168.178.99", MAC: "aa:bb:cc:dd:ee:99", Hostname: "Tochter-Handy"},
	})

	toRec := doLANJSON(t, srv, http.MethodPost, "/api/groups/kids-test/timeout", `{"minutes":30,"reason":"Essenszeit"}`)
	if toRec.Code != http.StatusOK {
		t.Fatalf("set timeout failed: %d %s", toRec.Code, toRec.Body.String())
	}
	dec, _ := srv.devices.CheckForIPAt("192.168.178.99", "wikipedia.org", time.Now())
	if !dec.Blocked || !strings.Contains(dec.Reason, "Essenszeit") {
		t.Fatalf("expected timeout to block wikipedia.org with Essenszeit, got %+v", dec)
	}

	pageReq := httptest.NewRequest(http.MethodGet, "/blocked", nil)
	pageReq.RemoteAddr = "192.168.178.99:12345"
	pageRec := httptest.NewRecorder()
	srv.handler.ServeHTTP(pageRec, pageReq)
	body := pageRec.Body.String()
	for _, want := range []string{"Essenszeit", "Zeitplan", "20:00", "07:00", "Zeit-Gutschein"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /blocked to contain %q", want)
		}
	}

	// Ensure clearing timeout unblocks again.
	clrRec := doLANJSON(t, srv, http.MethodPost, "/api/groups/kids-test/timeout", `{"minutes":0}`)
	if clrRec.Code != http.StatusOK {
		t.Fatalf("clear timeout failed: %d", clrRec.Code)
	}
	if dec2, _ := srv.devices.CheckForIPAt("192.168.178.99", "wikipedia.org", time.Now()); dec2.Blocked {
		t.Fatal("expected clearing timeout to unblock wikipedia.org")
	}
}
