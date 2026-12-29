package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"local-dns/internal/querylog"
)

func TestAppRecorderAndRuleDebuggerAndHeatmap(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Seed a blocked query in the last 10 seconds for App-Recorder & Heatmap.
	srv.querylog.Record(querylog.Entry{
		Timestamp:  time.Now().UTC().Add(-5 * time.Second),
		ClientIP:   "192.168.178.60",
		ClientName: "Kinder-Tablet",
		Domain:     "app-cdn.example.de",
		Status:     querylog.StatusBlocked,
		Reason:     "OISD Big",
	})

	rec := doLANJSON(t, srv, http.MethodGet, "/api/recorder/blocked?client=192.168.178.60&seconds=60", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "app-cdn.example.de") {
		t.Fatalf("recorder blocked failed: %d %s", rec.Code, rec.Body.String())
	}

	wlRec := doLANJSON(t, srv, http.MethodPost, "/api/recorder/whitelist", `{"domains":["app-cdn.example.de"],"scope":"global"}`)
	if wlRec.Code != http.StatusOK {
		t.Fatalf("recorder whitelist failed: %d %s", wlRec.Code, wlRec.Body.String())
	}
	if len(store.Snapshot().Whitelist) != 1 || store.Snapshot().Whitelist[0] != "app-cdn.example.de" {
		t.Fatalf("expected app-cdn.example.de in global whitelist, got %+v", store.Snapshot().Whitelist)
	}

	// 2. Rule Debugger highlights the winning global whitelist rule.
	dbgRec := doLANJSON(t, srv, http.MethodGet, "/api/debug/rule?domain=app-cdn.example.de&client=192.168.178.60", "")
	if dbgRec.Code != http.StatusOK || !strings.Contains(dbgRec.Body.String(), "Globale Whitelist") {
		t.Fatalf("rule debugger failed: %d %s", dbgRec.Code, dbgRec.Body.String())
	}

	// 3. Activity Heatmap returns 7x24 matrix with 1 recorded query.
	hmRec := doLANJSON(t, srv, http.MethodGet, "/api/stats/heatmap?client=192.168.178.60", "")
	if hmRec.Code != http.StatusOK {
		t.Fatalf("heatmap failed: %d %s", hmRec.Code, hmRec.Body.String())
	}
	var hm struct {
		TotalQueries   int `json:"total_queries"`
		BlockedQueries int `json:"blocked_queries"`
	}
	_ = json.Unmarshal(hmRec.Body.Bytes(), &hm)
	if hm.TotalQueries != 1 || hm.BlockedQueries != 1 {
		t.Fatalf("unexpected heatmap totals: %+v", hm)
	}
}

func TestUserRolesRBAC(t *testing.T) {
	srv, _ := newTestServer(t)

	// Enable primary admin login.
	rAdmin := doLANJSON(t, srv, http.MethodPut, "/api/auth/password", `{"enabled":true,"username":"admin","new_password":"AdminPassword123"}`)
	if rAdmin.Code != http.StatusOK {
		t.Fatalf("enable auth failed: %d %s", rAdmin.Code, rAdmin.Body.String())
	}
	adminCookie := rAdmin.Result().Cookies()[0]

	addUser := func(body string) {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/users", bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:44444"
		req.Header.Set("X-Requested-With", "LocalDNS")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("add user failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	addUser(`{"username":"mama","role":"parent","password":"ParentPassword123"}`)
	addUser(`{"username":"gast","role":"viewer","password":"ViewerPassword123"}`)

	loginAs := func(user, pass string) *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"`+user+`","password":"`+pass+`"}`))
		req.RemoteAddr = "127.0.0.1:44444"
		req.Header.Set("X-Requested-With", "LocalDNS")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", user, rec.Code, rec.Body.String())
		}
		return rec.Result().Cookies()[0]
	}

	parentCookie := loginAs("mama", "ParentPassword123")
	viewerCookie := loginAs("gast", "ViewerPassword123")

	check := func(c *http.Cookie, method, path, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:44444"
		req.Header.Set("X-Requested-With", "LocalDNS")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s expected %d, got %d: %s", method, path, want, rec.Code, rec.Body.String())
		}
	}

	// Parent can read, manage holiday mode/groups/vouchers, but NOT update system settings or users.
	check(parentCookie, http.MethodGet, "/api/status", "", http.StatusOK)
	check(parentCookie, http.MethodPut, "/api/holiday-mode", `{"hours":24}`, http.StatusOK)
	check(parentCookie, http.MethodPut, "/api/settings", `{"upstreams":["1.1.1.1:53"],"block_mode":"null"}`, http.StatusForbidden)
	check(parentCookie, http.MethodPost, "/api/auth/users", `{"username":"evil","role":"admin","password":"Password123"}`, http.StatusForbidden)

	// Viewer can read, but cannot write anything.
	check(viewerCookie, http.MethodGet, "/api/status", "", http.StatusOK)
	check(viewerCookie, http.MethodPut, "/api/holiday-mode", `{"hours":24}`, http.StatusForbidden)
	check(viewerCookie, http.MethodPost, "/api/vouchers", `{"kind":"domain_allow","domain":"a.de","minutes":15}`, http.StatusForbidden)
}
