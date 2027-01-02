package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"local-dns/internal/dnsserver"
	"local-dns/internal/querylog"
)

func TestHealthDNSEndpointAndAccessControl(t *testing.T) {
	srv, store := newTestServer(t)
	ql := querylog.New(50)
	dnsSrv := dnsserver.New("127.0.0.1:0", store, nil, srv.devices, ql)
	if err := dnsSrv.Start(); err != nil {
		t.Fatalf("start dns server: %v", err)
	}
	defer func() { _ = dnsSrv.Shutdown(context.Background()) }()
	srv.dns = dnsSrv

	// 1. GET /health/dns from loopback -> 200 OK JSON and zero query-log noise.
	req := httptest.NewRequest(http.MethodGet, "/health/dns?fresh=1", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("GET /health/dns expected 200 ok, got %d: %s", rec.Code, rec.Body.String())
	}
	if entries := ql.Recent(20, "", ""); len(entries) != 0 {
		t.Fatalf("expected health probe omitted from querylog, got %+v", entries)
	}

	// 2. HEAD /health/dns from private LAN and WireGuard/CGNAT 100.64.0.0/10 -> 200 OK empty body.
	for _, addr := range []string{"192.168.178.1:4444", "100.64.0.12:4444"} {
		hReq := httptest.NewRequest(http.MethodHead, "/health/dns", nil)
		hReq.RemoteAddr = addr
		hRec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(hRec, hReq)
		if hRec.Code != http.StatusOK || hRec.Body.Len() != 0 {
			t.Fatalf("HEAD /health/dns from %s expected 200 empty, got %d len=%d", addr, hRec.Code, hRec.Body.Len())
		}
	}

	// 3. Public IP -> 403 Forbidden.
	pubReq := httptest.NewRequest(http.MethodGet, "/health/dns", nil)
	pubReq.RemoteAddr = "203.0.113.50:4444"
	pubRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusForbidden {
		t.Fatalf("GET /health/dns from public IP expected 403, got %d", pubRec.Code)
	}

	// 4. DNS server down -> 503 Service Unavailable with status=error.
	_ = dnsSrv.Shutdown(context.Background())
	srv.dns = nil
	downReq := httptest.NewRequest(http.MethodGet, "/health/dns?fresh=1", nil)
	downReq.RemoteAddr = "127.0.0.1:50001"
	downRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(downRec, downReq)
	if downRec.Code != http.StatusServiceUnavailable || !strings.Contains(downRec.Body.String(), `"status":"error"`) {
		t.Fatalf("GET /health/dns when DNS down expected 503 error, got %d: %s", downRec.Code, downRec.Body.String())
	}
}
