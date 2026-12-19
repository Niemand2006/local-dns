package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"local-dns/internal/blocklist"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/dnsserver"
	"local-dns/internal/notify"
	"local-dns/internal/proxy"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
)

func TestGroupDeviceMembershipEndpoints(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	bl := blocklist.NewManager(store)
	devMgr := devices.NewManager(store)
	devMgr.Rebuild()
	ql := querylog.New(50)
	dnsSrv := dnsserver.New(":0", store, bl, devMgr, ql)
	notifier := notify.New(store)
	tlsMgr := tlsmanager.New(store)
	proxyRouter := proxy.New(store, notifier)

	srv, err := New(":0", store, bl, devMgr, dnsSrv, tlsMgr, proxyRouter, notifier, ql)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}

	lanReq := func(method, target string, body *bytes.Buffer) *http.Request {
		var r *http.Request
		if body != nil {
			r = httptest.NewRequest(method, target, body)
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("X-Requested-With", "LocalDNS")
		return r
	}

	// 1. Add a new device directly to default group "kinder"
	req := lanReq(http.MethodPost, "/api/groups/kinder/devices",
		bytes.NewBufferString(`{"mac":"AA-BB-CC-11-22-33","name":"Kinder Tablet"}`))
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on add device to group, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify group policy immediately blocks TikTok for that MAC
	if dec := devMgr.CheckForMAC("aa:bb:cc:11:22:33", "www.tiktok.com"); !dec.Blocked {
		t.Fatalf("expected tiktok.com to be blocked for newly added group member")
	}

	// 2. Edit group name & description
	reqEdit := lanReq(http.MethodPut, "/api/groups/kinder",
		bytes.NewBufferString(`{"name":"Kinderzimmer","description":"Aktualisiert","blocked_services":["tiktok"],"custom_blocked":[],"bypass_blocklists":false}`))
	recEdit := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recEdit, reqEdit)
	if recEdit.Code != http.StatusOK {
		t.Fatalf("expected 200 on edit group, got %d: %s", recEdit.Code, recEdit.Body.String())
	}

	// 3. Remove device from group
	reqDel := lanReq(http.MethodDelete, "/api/groups/kinder/devices/aa:bb:cc:11:22:33", nil)
	recDel := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on remove device from group, got %d: %s", recDel.Code, recDel.Body.String())
	}

	// Verify TikTok is no longer blocked for that MAC
	if dec := devMgr.CheckForMAC("aa:bb:cc:11:22:33", "www.tiktok.com"); dec.Blocked {
		t.Fatalf("expected tiktok.com to be allowed after removing device from group")
	}

	// 4. Add regex rule and verify backup export/import roundtrip
	reqRx := lanReq(http.MethodPost, "/api/regex-blacklist",
		bytes.NewBufferString(`{"pattern":"^ads[0-9]+\\."}`))
	recRx := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recRx, reqRx)
	if recRx.Code != http.StatusOK {
		t.Fatalf("expected 200 on add regex, got %d: %s", recRx.Code, recRx.Body.String())
	}

	reqExp := lanReq(http.MethodGet, "/api/backup/export", nil)
	recExp := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusOK || recExp.Body.Len() == 0 {
		t.Fatalf("expected valid backup export, got %d", recExp.Code)
	}

	reqImp := lanReq(http.MethodPost, "/api/backup/import", bytes.NewBuffer(recExp.Body.Bytes()))
	recImp := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusOK {
		t.Fatalf("expected 200 on backup import, got %d: %s", recImp.Code, recImp.Body.String())
	}

	// 5. Verify HTTP -> HTTPS redirect handler
	redir := makeHTTPSRedirectHandler(":443", "dns.example.org")
	reqRedir := httptest.NewRequest(http.MethodGet, "http://dns.example.org/test?x=1", nil)
	recRedir := httptest.NewRecorder()
	redir.ServeHTTP(recRedir, reqRedir)
	if recRedir.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301 redirect, got %d", recRedir.Code)
	}
	if loc := recRedir.Header().Get("Location"); loc != "https://dns.example.org/test?x=1" {
		t.Fatalf("unexpected redirect location: %q", loc)
	}

	// 6. Verify IP-Schutz endpoints remain available while legacy reverse-proxy route API is removed
	reqGuard := lanReq(http.MethodGet, "/api/proxy/guard", nil)
	recGuard := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recGuard, reqGuard)
	if recGuard.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/proxy/guard, got %d: %s", recGuard.Code, recGuard.Body.String())
	}

	reqIPBlock := lanReq(http.MethodGet, "/api/proxy/ipblock", nil)
	recIPBlock := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recIPBlock, reqIPBlock)
	if recIPBlock.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/proxy/ipblock, got %d: %s", recIPBlock.Code, recIPBlock.Body.String())
	}

	reqLegacyProxy := lanReq(http.MethodPost, "/api/proxy/routes",
		bytes.NewBufferString(`{"domain":"ha.home.arpa","target":"http://192.168.1.50:8123"}`))
	recLegacyProxy := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recLegacyProxy, reqLegacyProxy)
	if recLegacyProxy.Code != http.StatusNotFound && recLegacyProxy.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected removed /api/proxy/routes to return 404/405, got %d", recLegacyProxy.Code)
	}
}
