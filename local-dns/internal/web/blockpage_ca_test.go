package web

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"local-dns/internal/config"
)

func TestBlockpageCAAPIAndDownloadGuard(t *testing.T) {
	srv, store := newTestServer(t)

	// Enable block_mode=page and set an ephemeral HTTPS port so ApplyTLS succeeds without admin privileges.
	if err := store.Update(func(c *config.Config) error {
		c.BlockMode = config.BlockModePage
		c.TLS.HTTPSAddr = "127.0.0.1:0"
		c.TLS.HTTPAddr = "127.0.0.1:0"
		c.TLS.CertDir = t.TempDir()
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Enable Blockpage-CA via API.
	rec := doLANJSON(t, srv, http.MethodPut, "/api/blockpage/ca", `{"enabled":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/blockpage/ca expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Enabled bool `json:"enabled"`
		CA      struct {
			Exists            bool   `json:"exists"`
			FingerprintSHA256 string `json:"fingerprint_sha256"`
		} `json:"ca"`
		HTTPSRunning bool `json:"https_running"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Enabled || !resp.CA.Exists || resp.CA.FingerprintSHA256 == "" || !resp.HTTPSRunning {
		t.Fatalf("unexpected blockpage CA response: %+v", resp)
	}
	t.Cleanup(func() {
		srv.tlsMu.Lock()
		srv.stopTLSServersLocked()
		srv.tlsMu.Unlock()
	})

	// 2. Public unauthenticated client cannot download .crt.
	reqPub := httptest.NewRequest(http.MethodGet, "/blockpage-ca.crt", nil)
	reqPub.RemoteAddr = "203.0.113.55:12345"
	recPub := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public /blockpage-ca.crt, got %d", recPub.Code)
	}

	// 3. LAN client downloads valid public X.509 CA PEM.
	reqLAN := httptest.NewRequest(http.MethodGet, "/blockpage-ca.crt", nil)
	reqLAN.RemoteAddr = "192.168.178.20:12345"
	recLAN := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recLAN, reqLAN)
	if recLAN.Code != http.StatusOK {
		t.Fatalf("expected 200 for LAN /blockpage-ca.crt, got %d: %s", recLAN.Code, recLAN.Body.String())
	}
	if strings.Contains(recLAN.Body.String(), "PRIVATE KEY") {
		t.Fatal("download must never expose private key")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(recLAN.Body.Bytes()) {
		t.Fatal("downloaded PEM is not a valid certificate")
	}

	// 4. Regenerate changes fingerprint.
	recReg := doLANJSON(t, srv, http.MethodPost, "/api/blockpage/ca/regenerate", "")
	if recReg.Code != http.StatusOK {
		t.Fatalf("POST /api/blockpage/ca/regenerate expected 200, got %d: %s", recReg.Code, recReg.Body.String())
	}
	var resp2 struct {
		CA struct {
			FingerprintSHA256 string `json:"fingerprint_sha256"`
		} `json:"ca"`
	}
	_ = json.Unmarshal(recReg.Body.Bytes(), &resp2)
	if resp2.CA.FingerprintSHA256 == "" || resp2.CA.FingerprintSHA256 == resp.CA.FingerprintSHA256 {
		t.Fatalf("expected regenerated CA fingerprint to differ (old=%q, new=%q)", resp.CA.FingerprintSHA256, resp2.CA.FingerprintSHA256)
	}

	// 5. Foreign Host header in block_mode=page renders the block page.
	reqBlocked := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBlocked.Host = "blocked.example.com"
	reqBlocked.RemoteAddr = "192.168.178.20:12345"
	recBlocked := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recBlocked, reqBlocked)
	if !strings.Contains(recBlocked.Body.String(), "blocked.example.com") {
		t.Fatalf("expected blockpage for blocked.example.com, got status=%d body=%q", recBlocked.Code, recBlocked.Body.String())
	}
}

func TestFilteredHTTPSErrorLogger(t *testing.T) {
	var buf bytes.Buffer
	dst := log.New(&buf, "", 0)
	filtered := newFilteredHTTPSErrorLogger(dst)

	filtered.Print("http: TLS handshake error from 192.168.12.104:56460: remote error: tls: unknown certificate")
	filtered.Print("http: TLS handshake error from 192.168.12.104:56461: EOF")
	if buf.Len() != 0 {
		t.Fatalf("expected benign TLS handshake errors to be suppressed, got %q", buf.String())
	}

	filtered.Print("http: Accept error: too many open files")
	if !strings.Contains(buf.String(), "too many open files") {
		t.Fatalf("expected genuine server error to be forwarded, got %q", buf.String())
	}
}
