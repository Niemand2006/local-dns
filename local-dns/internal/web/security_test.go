package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local-dns/internal/applog"
	"local-dns/internal/blocklist"
	"local-dns/internal/cluster"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/dnsserver"
	"local-dns/internal/hetznerdns"
	"local-dns/internal/license"
	"local-dns/internal/mikrotik"
	"local-dns/internal/notify"
	"local-dns/internal/proxy"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
)

func newTestServer(t *testing.T) (*Server, *config.Store) {
	t.Helper()
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test license keypair: %v", err)
	}
	t.Setenv("LOCALDNS_LICENSE_PUBKEY", hex.EncodeToString(pub))
	features, limits := license.DefaultTierFeatures(license.TierOwner)
	ownerKey, err := license.Sign(license.Claims{
		ID:       "TEST-OWNER",
		Tier:     license.TierOwner,
		Email:    "test-owner@local",
		Features: features,
		Limits:   limits,
	}, priv)
	if err != nil {
		t.Fatalf("sign test owner license: %v", err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.LicenseKey = ownerKey
		return nil
	}); err != nil {
		t.Fatalf("store test owner license: %v", err)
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
	return srv, store
}

func TestSecurityHeadersCSRFAndPublicGuard(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Public IP without auth enabled must receive 403 Forbidden (both UI and API)
	reqPub := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqPub.RemoteAddr = "203.0.113.42:54321"
	recPub := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public IP without auth, got %d", recPub.Code)
	}

	// Verify security headers are present
	if recPub.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing X-Content-Type-Options header")
	}
	if recPub.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing X-Frame-Options header")
	}
	if !strings.Contains(recPub.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("unexpected CSP header: %q", recPub.Header().Get("Content-Security-Policy"))
	}
	if recPub.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("expected Cache-Control: no-store on /api/*, got %q", recPub.Header().Get("Cache-Control"))
	}

	// 2. Private LAN IP without X-Requested-With header on POST must be rejected (CSRF)
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/cache/clear", nil)
	reqNoCSRF.RemoteAddr = "192.168.178.25:55555"
	recNoCSRF := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when X-Requested-With header is missing, got %d", recNoCSRF.Code)
	}

	// 3. Cross-site Sec-Fetch-Site must be rejected even if header is present
	reqCross := httptest.NewRequest(http.MethodPost, "/api/cache/clear", nil)
	reqCross.RemoteAddr = "192.168.178.25:55555"
	reqCross.Header.Set("X-Requested-With", "LocalDNS")
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	recCross := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site request, got %d", recCross.Code)
	}

	// 4. Valid LAN request with CSRF header succeeds
	reqOK := httptest.NewRequest(http.MethodPost, "/api/cache/clear", nil)
	reqOK.RemoteAddr = "192.168.178.25:55555"
	reqOK.Header.Set("X-Requested-With", "LocalDNS")
	recOK := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid LAN CSRF request, got %d: %s", recOK.Code, recOK.Body.String())
	}
}

func TestAuthLoginSessionBruteForceAndLogout(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Enable password auth from LAN
	reqSet := httptest.NewRequest(http.MethodPut, "/api/auth/password",
		bytes.NewBufferString(`{"enabled":true,"username":"admin","new_password":"SuperSecretPassword123"}`))
	reqSet.RemoteAddr = "127.0.0.1:44444"
	reqSet.Header.Set("X-Requested-With", "LocalDNS")
	recSet := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recSet, reqSet)
	if recSet.Code != http.StatusOK {
		t.Fatalf("expected 200 enabling auth, got %d: %s", recSet.Code, recSet.Body.String())
	}

	// 2. Unauthenticated request to /api/status must now fail with 401 (even from loopback)
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqUnauth.RemoteAddr = "127.0.0.1:44444"
	recUnauth := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session cookie, got %d", recUnauth.Code)
	}

	// 3. GET /api/auth/status must NOT leak username when unauthenticated
	reqAuthSt := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	reqAuthSt.RemoteAddr = "203.0.113.55:12345"
	recAuthSt := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recAuthSt, reqAuthSt)
	if recAuthSt.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/status, got %d", recAuthSt.Code)
	}
	var stBody map[string]any
	_ = json.Unmarshal(recAuthSt.Body.Bytes(), &stBody)
	if stBody["username"] != "" {
		t.Errorf("expected empty username when unauthenticated, got %v", stBody["username"])
	}

	// 4. Brute-force protection: 5 wrong passwords from attacker IP -> 6th returns 429
	attackerIP := "198.51.100.77:55555"
	for i := 0; i < maxLoginFailures; i++ {
		reqFail := httptest.NewRequest(http.MethodPost, "/api/auth/login",
			bytes.NewBufferString(`{"username":"admin","password":"wrong-password"}`))
		reqFail.RemoteAddr = attackerIP
		reqFail.Header.Set("X-Requested-With", "LocalDNS")
		recFail := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(recFail, reqFail)
		if recFail.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, recFail.Code)
		}
	}
	reqLocked := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"admin","password":"SuperSecretPassword123"}`))
	reqLocked.RemoteAddr = attackerIP
	reqLocked.Header.Set("X-Requested-With", "LocalDNS")
	recLocked := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recLocked, reqLocked)
	if recLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after %d failures, got %d", maxLoginFailures, recLocked.Code)
	}

	// 5. Valid login from clean IP returns HttpOnly SameSite=Strict session cookie
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"admin","password":"SuperSecretPassword123"}`))
	reqLogin.RemoteAddr = "203.0.113.88:33333"
	reqLogin.Header.Set("X-Requested-With", "LocalDNS")
	recLogin := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d: %s", recLogin.Code, recLogin.Body.String())
	}
	cookies := recLogin.Result().Cookies()
	var sessCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", sessCookie)
	}

	// 6. Authenticated request with session cookie succeeds
	reqAuthed := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqAuthed.RemoteAddr = "203.0.113.88:33333"
	reqAuthed.AddCookie(sessCookie)
	recAuthed := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recAuthed, reqAuthed)
	if recAuthed.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid session cookie, got %d", recAuthed.Code)
	}

	// 7. Logout invalidates the session
	reqOut := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	reqOut.RemoteAddr = "203.0.113.88:33333"
	reqOut.Header.Set("X-Requested-With", "LocalDNS")
	reqOut.AddCookie(sessCookie)
	recOut := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recOut, reqOut)
	if recOut.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", recOut.Code)
	}

	reqAfter := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqAfter.RemoteAddr = "203.0.113.88:33333"
	reqAfter.AddCookie(sessCookie)
	recAfter := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recAfter, reqAfter)
	if recAfter.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", recAfter.Code)
	}
}

func TestOpenRedirectAndPathTraversalBlocked(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Open redirect sanitization on HTTPS redirect handler
	redir := makeHTTPSRedirectHandler(":443", "dns.example.org")
	reqEvil := httptest.NewRequest(http.MethodGet, "http://evil.attacker.tld//evil.com/phish", nil)
	reqEvil.RemoteAddr = "203.0.113.10:12345"
	recEvil := httptest.NewRecorder()
	redir.ServeHTTP(recEvil, reqEvil)
	loc := recEvil.Header().Get("Location")
	if loc != "https://dns.example.org/evil.com/phish" {
		t.Fatalf("expected sanitized canonical redirect, got %q", loc)
	}

	// 2. Public port admin isolation
	reqPubHost := httptest.NewRequest(http.MethodGet, "https://random-scanner.tld/", nil)
	reqPubHost.RemoteAddr = "203.0.113.10:12345"
	if srv.canServeAdminOnPublicPort(reqPubHost, "dns.example.org") {
		t.Errorf("expected unknown public host NOT to reach admin UI on public port")
	}
	reqValidHost := httptest.NewRequest(http.MethodGet, "https://dns.example.org/", nil)
	reqValidHost.RemoteAddr = "203.0.113.10:12345"
	if !srv.canServeAdminOnPublicPort(reqValidHost, "dns.example.org") {
		t.Errorf("expected configured TLS domain to be allowed on public port")
	}

	// 3. Path traversal rejection on Backup Import and TLS config
	badBackup := []byte(`{"cache_dir":"../../etc/cron.d","tls":{"cert_dir":"../../../tmp"}}`)
	if err := store.ImportJSON(badBackup); err == nil {
		t.Fatalf("expected path traversal in ImportJSON to be rejected")
	}
	if err := config.ValidateSafePath("../secret.key"); err == nil {
		t.Fatalf("expected ValidateSafePath to reject '..' traversal")
	}
}

func TestTLSDeployTargetAPIRedactionAndLifecycle(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Add a FRITZ!Box deploy target
	reqAdd := httptest.NewRequest(http.MethodPost, "/api/tls/deploy/targets",
		bytes.NewBufferString(`{"type":"fritzbox","name":"FRITZ!Box 7590","url":"https://fritz.box/","username":"admin","password":"TopSecretFritzPassword","insecure_skip_verify":true,"auto_deploy":true}`))
	reqAdd.RemoteAddr = "127.0.0.1:54321"
	reqAdd.Header.Set("X-Requested-With", "LocalDNS")
	recAdd := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recAdd, reqAdd)
	if recAdd.Code != http.StatusOK {
		t.Fatalf("expected 200 creating deploy target, got %d: %s", recAdd.Code, recAdd.Body.String())
	}
	if strings.Contains(recAdd.Body.String(), "TopSecretFritzPassword") {
		t.Fatalf("API response leaked deploy target password!")
	}

	// 2. Verify GET /api/tls does not leak deploy targets or passwords either
	reqTLS := httptest.NewRequest(http.MethodGet, "/api/tls", nil)
	reqTLS.RemoteAddr = "127.0.0.1:54321"
	recTLS := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recTLS, reqTLS)
	if strings.Contains(recTLS.Body.String(), "TopSecretFritzPassword") {
		t.Fatalf("GET /api/tls leaked deploy target password!")
	}

	// 3. Edit without providing password must preserve stored password
	reqEdit := httptest.NewRequest(http.MethodPost, "/api/tls/deploy/targets",
		bytes.NewBufferString(`{"id":"fritz-box-7590","type":"fritzbox","name":"FRITZ!Box Wohnzimmer","url":"https://fritz.box","username":"admin","password":"","insecure_skip_verify":true,"auto_deploy":false}`))
	reqEdit.RemoteAddr = "127.0.0.1:54321"
	reqEdit.Header.Set("X-Requested-With", "LocalDNS")
	recEdit := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recEdit, reqEdit)
	if recEdit.Code != http.StatusOK {
		t.Fatalf("expected 200 editing deploy target without retyping password, got %d: %s", recEdit.Code, recEdit.Body.String())
	}
	targets := store.Snapshot().TLS.DeployTargets
	if len(targets) != 1 || targets[0].Password != "TopSecretFritzPassword" || targets[0].Name != "FRITZ!Box Wohnzimmer" {
		t.Fatalf("unexpected persisted deploy targets after edit: %+v", targets)
	}

	// 4. Delete target
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/tls/deploy/targets/fritz-box-7590", nil)
	reqDel.RemoteAddr = "127.0.0.1:54321"
	reqDel.Header.Set("X-Requested-With", "LocalDNS")
	recDel := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK || len(store.Snapshot().TLS.DeployTargets) != 0 {
		t.Fatalf("expected target deleted, got %d, remaining=%d", recDel.Code, len(store.Snapshot().TLS.DeployTargets))
	}
}

func freeTCPPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestDynamicPortRebindAndSystemRestart(t *testing.T) {
	// 1. Validate NormalizeListenAddr
	if got, err := config.NormalizeListenAddr("9090"); err != nil || got != ":9090" {
		t.Fatalf("expected :9090, got %q err=%v", got, err)
	}
	if _, err := config.NormalizeListenAddr("99999"); err == nil {
		t.Fatalf("expected out-of-range port to fail")
	}

	srv, store := newTestServer(t)
	defer srv.Shutdown(context.Background())
	defer srv.dns.Shutdown(context.Background())

	// 2. Colliding web_addr and https_addr must be rejected
	reqBad := httptest.NewRequest(http.MethodPut, "/api/settings/ports",
		bytes.NewBufferString(`{"dns_addr":"127.0.0.1:15353","web_addr":":8443","http_addr":":8081","https_addr":":8443"}`))
	reqBad.RemoteAddr = "127.0.0.1:54321"
	reqBad.Header.Set("X-Requested-With", "LocalDNS")
	recBad := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on colliding web/https ports, got %d", recBad.Code)
	}

	// 3. Live-rebind both DNS and Web server to fresh local ports via PUT /api/settings/ports
	newDNS := freeTCPPort(t)
	newWeb := freeTCPPort(t)
	payload, _ := json.Marshal(map[string]string{
		"dns_addr":   newDNS,
		"web_addr":   newWeb,
		"http_addr":  ":18080",
		"https_addr": ":18443",
	})
	reqPorts := httptest.NewRequest(http.MethodPut, "/api/settings/ports", bytes.NewReader(payload))
	reqPorts.RemoteAddr = "127.0.0.1:54321"
	reqPorts.Header.Set("X-Requested-With", "LocalDNS")
	recPorts := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recPorts, reqPorts)
	if recPorts.Code != http.StatusOK {
		t.Fatalf("expected 200 on live port rebind, got %d: %s", recPorts.Code, recPorts.Body.String())
	}

	snap := store.Snapshot()
	if snap.DNSAddr != newDNS || snap.WebAddr != newWeb || snap.TLS.HTTPAddr != ":18080" || snap.TLS.HTTPSAddr != ":18443" {
		t.Fatalf("ports not persisted properly: dns=%s web=%s http=%s https=%s", snap.DNSAddr, snap.WebAddr, snap.TLS.HTTPAddr, snap.TLS.HTTPSAddr)
	}

	// Verify the newly bound HTTP admin server actually responds on newWeb!
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + newWeb + "/api/auth/status")
	if err != nil {
		t.Fatalf("new web listener %s not reachable: %v", newWeb, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from rebound web server, got %d", resp.StatusCode)
	}

	// 4. Verify POST /api/system/restart triggers registered systemd restart callback
	var restarted atomic.Bool
	srv.SetRestartFunc(func() { restarted.Store(true) })
	reqRst := httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	reqRst.RemoteAddr = "127.0.0.1:54321"
	reqRst.Header.Set("X-Requested-With", "LocalDNS")
	recRst := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recRst, reqRst)
	if recRst.Code != http.StatusOK {
		t.Fatalf("expected 200 on system restart, got %d", recRst.Code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !restarted.Load() {
		time.Sleep(25 * time.Millisecond)
	}
	if !restarted.Load() {
		t.Fatalf("expected restart callback to fire")
	}
}

func TestRemoteDNSQRSetupAndDynDNS(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Configure Remote DNS base domain
	setReq := httptest.NewRequest(http.MethodPut, "/api/remote-dns/settings", strings.NewReader(`{
		"doh_enabled": true,
		"dot_enabled": false,
		"dot_addr": ":853",
		"base_domain": "home.example.de"
	}`))
	setReq.RemoteAddr = "127.0.0.1:50000"
	setReq.Header.Set("X-Requested-With", "LocalDNS")
	setRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(setRec, setReq)
	if setRec.Code != http.StatusOK {
		t.Fatalf("remote settings failed: %d %s", setRec.Code, setRec.Body.String())
	}

	// 2. Create remote Android client
	addReq := httptest.NewRequest(http.MethodPost, "/api/remote-dns/clients", strings.NewReader(`{
		"name": "Christians Pixel",
		"notes": "Android 15"
	}`))
	addReq.RemoteAddr = "127.0.0.1:50000"
	addReq.Header.Set("X-Requested-With", "LocalDNS")
	addRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(addRec, addReq)
	if addRec.Code != http.StatusOK {
		t.Fatalf("add remote client failed: %d %s", addRec.Code, addRec.Body.String())
	}
	var addBody struct {
		Client config.RemoteDNSClient `json:"client"`
	}
	if err := json.Unmarshal(addRec.Body.Bytes(), &addBody); err != nil {
		t.Fatalf("decode client: %v", err)
	}
	if addBody.Client.ID == "" || len(addBody.Client.Token) != 20 {
		t.Fatalf("unexpected created client: %+v", addBody.Client)
	}

	// 3. Fetch locally generated SVG QR codes (simulating access behind Caddy/OPNsense HTTPS proxy)
	qrReq := httptest.NewRequest(http.MethodGet, "/api/remote-dns/clients/"+addBody.Client.ID+"/qr", nil)
	qrReq.Host = "dns.home.example.de"
	qrReq.RemoteAddr = "192.168.10.1:50000"
	qrReq.Header.Set("X-Forwarded-Proto", "https")
	qrRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(qrRec, qrReq)
	if qrRec.Code != http.StatusOK {
		t.Fatalf("qr endpoint failed: %d %s", qrRec.Code, qrRec.Body.String())
	}
	var qrBody struct {
		DoTHost       string `json:"dot_host"`
		SetupURL      string `json:"setup_url"`
		IOSProfileURL string `json:"ios_profile_url"`
		QRAndroidSVG  string `json:"qr_android_svg"`
		QRSetupSVG    string `json:"qr_setup_svg"`
		QRIOSSVG      string `json:"qr_ios_svg"`
	}
	if err := json.Unmarshal(qrRec.Body.Bytes(), &qrBody); err != nil {
		t.Fatalf("decode qr: %v", err)
	}
	if !strings.HasPrefix(qrBody.SetupURL, "https://dns.home.example.de/setup/") {
		t.Fatalf("expected https:// setup URL behind reverse proxy, got %q", qrBody.SetupURL)
	}
	if !strings.HasPrefix(qrBody.IOSProfileURL, "https://dns.home.example.de/setup/") {
		t.Fatalf("expected https:// iOS profile URL behind reverse proxy, got %q", qrBody.IOSProfileURL)
	}
	wantHost := addBody.Client.Token + ".home.example.de"
	if qrBody.DoTHost != wantHost {
		t.Fatalf("expected dot_host %q, got %q", wantHost, qrBody.DoTHost)
	}
	if !strings.Contains(qrBody.QRAndroidSVG, "<svg") || !strings.Contains(qrBody.QRSetupSVG, "<svg") || !strings.Contains(qrBody.QRIOSSVG, "<svg") {
		t.Fatalf("expected valid SVG QR codes")
	}

	// 4. Public mobile setup page must work from a public IP without admin login
	idx := strings.Index(qrBody.SetupURL, "/setup/")
	if idx < 0 {
		t.Fatalf("missing /setup/ in setup_url: %q", qrBody.SetupURL)
	}
	setupPath := qrBody.SetupURL[idx:]
	pubSetupReq := httptest.NewRequest(http.MethodGet, setupPath, nil)
	pubSetupReq.RemoteAddr = "203.0.113.55:44444"
	pubSetupRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(pubSetupRec, pubSetupReq)
	if pubSetupRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on public setup page, got %d", pubSetupRec.Code)
	}
	if !strings.Contains(pubSetupRec.Body.String(), wantHost) || !strings.Contains(pubSetupRec.Body.String(), `/setup.js`) {
		t.Fatalf("setup page missing expected Android hostname or setup.js")
	}

	// 5. Public Apple .mobileconfig download via setup token
	mcReq := httptest.NewRequest(http.MethodGet, setupPath+"/profile.mobileconfig", nil)
	mcReq.RemoteAddr = "203.0.113.55:44445"
	mcRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(mcRec, mcReq)
	if mcRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on mobileconfig download, got %d", mcRec.Code)
	}
	if !strings.Contains(mcRec.Body.String(), "com.apple.dnsSettings.managed") || !strings.Contains(mcRec.Body.String(), "/dns-query/"+addBody.Client.Token) {
		t.Fatalf("mobileconfig missing expected DoH settings")
	}

	// 6. DynDNS API saves secret token and redacts it on GET
	dynPut := httptest.NewRequest(http.MethodPut, "/api/dyndns", strings.NewReader(`{
		"enabled": true,
		"provider": "ipv64",
		"domain": "home.ipv64.net",
		"token": "super-secret-dyndns-key",
		"interval_minutes": 5,
		"update_ipv4": true
	}`))
	dynPut.RemoteAddr = "127.0.0.1:50000"
	dynPut.Header.Set("X-Requested-With", "LocalDNS")
	dynRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(dynRec, dynPut)
	if dynRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/dyndns failed: %d %s", dynRec.Code, dynRec.Body.String())
	}
	if strings.Contains(dynRec.Body.String(), "super-secret-dyndns-key") {
		t.Fatalf("DynDNS token leaked in API response!")
	}
	var dynResp struct {
		HasToken bool `json:"has_token"`
	}
	_ = json.Unmarshal(dynRec.Body.Bytes(), &dynResp)
	if !dynResp.HasToken {
		t.Fatalf("expected has_token=true")
	}
}

func TestClusterAPIAndHMACPublicAccess(t *testing.T) {
	srv, store := newTestServer(t)
	cm := cluster.New(store, srv.tlsMgr, srv.notifier)
	srv.SetCluster(cm)

	// 1. Generate 256-bit Cluster secret via Admin API
	genReq := httptest.NewRequest(http.MethodPost, "/api/cluster/secret", nil)
	genReq.RemoteAddr = "127.0.0.1:50000"
	genReq.Header.Set("X-Requested-With", "LocalDNS")
	genRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(genRec, genReq)
	if genRec.Code != http.StatusOK {
		t.Fatalf("generate secret failed: %d %s", genRec.Code, genRec.Body.String())
	}
	var genBody struct {
		Secret string `json:"shared_secret"`
	}
	_ = json.Unmarshal(genRec.Body.Bytes(), &genBody)
	if len(genBody.Secret) != 64 {
		t.Fatalf("expected 64-char hex secret, got len=%d", len(genBody.Secret))
	}

	// 2. Enable Primary role via PUT /api/cluster and verify secret is redacted in response
	putReq := httptest.NewRequest(http.MethodPut, "/api/cluster", strings.NewReader(`{
		"role": "primary",
		"node_name": "Site-A",
		"site_label": "192.168.178.0/24"
	}`))
	putReq.RemoteAddr = "127.0.0.1:50000"
	putReq.Header.Set("X-Requested-With", "LocalDNS")
	putRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/cluster failed: %d %s", putRec.Code, putRec.Body.String())
	}
	if strings.Contains(putRec.Body.String(), genBody.Secret) {
		t.Fatalf("Cluster secret leaked in PUT /api/cluster response!")
	}

	// 3. Public IP calling /api/cluster/sync WITHOUT valid HMAC gets 401 (bypasses Admin LAN-only 403, enforces HMAC)
	pubReq := httptest.NewRequest(http.MethodGet, "/api/cluster/sync", nil)
	pubReq.RemoteAddr = "203.0.113.88:44321"
	pubRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for unsigned cluster sync from public IP, got %d", pubRec.Code)
	}

	// 4. Public IP calling POST /api/cluster/update WITHOUT valid HMAC is also rejected (403 on primary or 401 on secondary)
	updReq := httptest.NewRequest(http.MethodPost, "/api/cluster/update", strings.NewReader(`{"version":"v1.34.0"}`))
	updReq.RemoteAddr = "203.0.113.88:44322"
	updRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(updRec, updReq)
	if updRec.Code != http.StatusForbidden && updRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401/403 for unsigned cluster update from public IP, got %d", updRec.Code)
	}
}

func TestDiagnosticsStatsCSVAndGuardEndpoints(t *testing.T) {
	srv, store := newTestServer(t)
	_ = store.Update(func(c *config.Config) error {
		c.LocalRecords = []config.LocalRecord{{Domain: "box.lan", Type: "A", Value: "192.168.1.9", TTL: 60}}
		return nil
	})

	// 1. Diagnose-Center DNS lookup (dig-style)
	diagReq := httptest.NewRequest(http.MethodPost, "/api/diagnostics/dns", strings.NewReader(`{"domain":"box.lan","type":"A","mode":"local"}`))
	diagReq.RemoteAddr = "127.0.0.1:50001"
	diagReq.Header.Set("X-Requested-With", "LocalDNS")
	diagRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK || !strings.Contains(diagRec.Body.String(), "192.168.1.9") {
		t.Fatalf("diagnostic DNS failed: %d %s", diagRec.Code, diagRec.Body.String())
	}

	// 2. 7-Day History & CSV export
	histReq := httptest.NewRequest(http.MethodGet, "/api/stats/history?days=7&scope=local", nil)
	histReq.RemoteAddr = "127.0.0.1:50001"
	histRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(histRec, histReq)
	if histRec.Code != http.StatusOK || !strings.Contains(histRec.Body.String(), `"days":7`) {
		t.Fatalf("stats history failed: %d %s", histRec.Code, histRec.Body.String())
	}

	csvReq := httptest.NewRequest(http.MethodGet, "/api/stats/export.csv?days=7", nil)
	csvReq.RemoteAddr = "127.0.0.1:50001"
	csvRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != http.StatusOK || !strings.Contains(csvRec.Header().Get("Content-Type"), "text/csv") || !strings.Contains(csvRec.Body.String(), "Datum;Gesamt;") {
		t.Fatalf("stats CSV export failed: %d %s", csvRec.Code, csvRec.Body.String())
	}

	// 3. IP-Schutz / Guard settings update (Rate-Limit, Auto-Ban, GeoIP)
	gReq := httptest.NewRequest(http.MethodPut, "/api/proxy/guard/settings", strings.NewReader(`{"rate_limit_enabled":true,"rate_limit_rpm":120,"auto_ban_enabled":true,"auto_ban_threshold":10,"auto_ban_window_sec":300,"auto_ban_duration_min":60,"geoip_enabled":false,"geoip_mode":"allow","geoip_countries":["DE","AT"]}`))
	gReq.RemoteAddr = "127.0.0.1:50001"
	gReq.Header.Set("X-Requested-With", "LocalDNS")
	gRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusOK || !store.Snapshot().Proxy.RateLimitEnabled || store.Snapshot().Proxy.RateLimitRPM != 120 {
		t.Fatalf("guard settings update failed: %d %s", gRec.Code, gRec.Body.String())
	}
}

func TestHetznerDNSAPIRedactionFallbackAndCRUD(t *testing.T) {
	srv, store := newTestServer(t)

	// Mock Hetzner Cloud API
	mockHC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hc-live-token" {
			http.Error(w, `{"error":{"message":"bad token"}}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/zones" {
			_, _ = w.Write([]byte(`{"zones":[{"id":1,"name":"example.com","ttl":3600,"record_count":2}]}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/zones/example.com/rrsets" {
			_, _ = w.Write([]byte(`{"rrsets":[{"id":"dns/A","name":"dns","type":"A","ttl":300,"records":[{"value":"203.0.113.5"}]}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHC.Close()

	hcClient := hetznerdns.NewClient()
	hcClient.SetBaseURLs(mockHC.URL, "")
	srv.SetHetznerDNSClient(hcClient)

	// 1. Auto-fallback: if Hetzner Cloud token is stored in TLS DNS-01, Hetzner DNS config picks it up without leaking it
	_ = store.Update(func(c *config.Config) error {
		c.TLS.DNSProvider = "hetzner-cloud"
		c.TLS.DNSToken = "hc-live-token"
		return nil
	})
	cfgReq := httptest.NewRequest(http.MethodGet, "/api/hetzner-dns/config", nil)
	cfgReq.RemoteAddr = "127.0.0.1:50002"
	cfgRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK || strings.Contains(cfgRec.Body.String(), "hc-live-token") || !strings.Contains(cfgRec.Body.String(), `"token_source":"tls"`) {
		t.Fatalf("unexpected Hetzner DNS config response: %d %s", cfgRec.Code, cfgRec.Body.String())
	}

	// 2. List zones & records through Web API
	zReq := httptest.NewRequest(http.MethodGet, "/api/hetzner-dns/zones", nil)
	zReq.RemoteAddr = "127.0.0.1:50002"
	zRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(zRec, zReq)
	if zRec.Code != http.StatusOK || !strings.Contains(zRec.Body.String(), "example.com") {
		t.Fatalf("zones API failed: %d %s", zRec.Code, zRec.Body.String())
	}

	rReq := httptest.NewRequest(http.MethodGet, "/api/hetzner-dns/zones/example.com/records", nil)
	rReq.RemoteAddr = "127.0.0.1:50002"
	rRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rRec, rReq)
	if rRec.Code != http.StatusOK || !strings.Contains(rRec.Body.String(), "203.0.113.5") {
		t.Fatalf("records API failed: %d %s", rRec.Code, rRec.Body.String())
	}
}

func TestManagedCertificatesAPIRedactionAndBinding(t *testing.T) {
	srv, store := newTestServer(t)

	// Configure global DNS-01 provider + token so managed certs can inherit it.
	_ = store.Update(func(c *config.Config) error {
		c.TLS.DNSProvider = "hetzner-cloud"
		c.TLS.DNSToken = "global-secret-token"
		return nil
	})

	// 1. Create a managed DNS-01 wildcard cert with its own secret token
	createBody := `{"name":"Android DoT","mode":"dns01","domains":["*.dns.example.com","dns.example.com"],"dns_provider":"hetzner-cloud","dns_token":"per-cert-secret-xyz","auto_renew":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/tls/certificates", strings.NewReader(createBody))
	req.RemoteAddr = "127.0.0.1:50003"
	req.Header.Set("X-Requested-With", "LocalDNS")
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/tls/certificates failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "per-cert-secret-xyz") || strings.Contains(rec.Body.String(), "global-secret-token") {
		t.Fatalf("managed cert response leaked secret token: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_dns_token":true`) || !strings.Contains(rec.Body.String(), `"id":"android-dot"`) {
		t.Fatalf("unexpected managed cert response: %s", rec.Body.String())
	}

	// 2. GET /api/tls must not leak managed cert tokens either
	tlsReq := httptest.NewRequest(http.MethodGet, "/api/tls", nil)
	tlsReq.RemoteAddr = "127.0.0.1:50003"
	tlsRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(tlsRec, tlsReq)
	if tlsRec.Code != http.StatusOK || strings.Contains(tlsRec.Body.String(), "per-cert-secret-xyz") {
		t.Fatalf("GET /api/tls leaked secret or failed: %d %s", tlsRec.Code, tlsRec.Body.String())
	}

	// 3. Bind deploy target to "android-dot"
	depBody := `{"name":"OPNsense","type":"webhook","url":"https://192.168.1.1/hook","cert_id":"android-dot","auto_deploy":true}`
	depReq := httptest.NewRequest(http.MethodPost, "/api/tls/deploy/targets", strings.NewReader(depBody))
	depReq.RemoteAddr = "127.0.0.1:50003"
	depReq.Header.Set("X-Requested-With", "LocalDNS")
	depRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(depRec, depReq)
	if depRec.Code != http.StatusOK || !strings.Contains(depRec.Body.String(), `"cert_id":"android-dot"`) {
		t.Fatalf("deploy target cert binding failed: %d %s", depRec.Code, depRec.Body.String())
	}

	// 3b. Create a second cert and promote it to default via POST /api/tls/certificates/{id}/default
	create2 := `{"name":"Main Wildcard","mode":"dns01","domains":["*.example.com"],"auto_renew":true}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/tls/certificates", strings.NewReader(create2))
	req2.RemoteAddr = "127.0.0.1:50003"
	req2.Header.Set("X-Requested-With", "LocalDNS")
	rec2 := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST second cert failed: %d %s", rec2.Code, rec2.Body.String())
	}
	defReq := httptest.NewRequest(http.MethodPost, "/api/tls/certificates/main-wildcard/default", nil)
	defReq.RemoteAddr = "127.0.0.1:50003"
	defReq.Header.Set("X-Requested-With", "LocalDNS")
	defRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(defRec, defReq)
	if defRec.Code != http.StatusOK || store.Snapshot().TLS.DefaultCertID != "main-wildcard" {
		t.Fatalf("set default cert failed: %d default=%q %s", defRec.Code, store.Snapshot().TLS.DefaultCertID, defRec.Body.String())
	}

	// 3c. Section-scoped PUT /api/tls ("https" must not erase ACME token; "acme" must not change HTTPS toggle)
	acmeReq := httptest.NewRequest(http.MethodPut, "/api/tls", strings.NewReader(`{"section":"acme","dns_provider":"hetzner-cloud","email":"ops@example.org","cert_dir":"certs"}`))
	acmeReq.RemoteAddr = "127.0.0.1:50003"
	acmeReq.Header.Set("X-Requested-With", "LocalDNS")
	acmeRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(acmeRec, acmeReq)
	if acmeRec.Code != http.StatusOK || store.Snapshot().TLS.DNSToken != "global-secret-token" || store.Snapshot().TLS.Email != "ops@example.org" {
		t.Fatalf("section=acme update failed: %d %+v", acmeRec.Code, store.Snapshot().TLS)
	}
	httpsReq := httptest.NewRequest(http.MethodPut, "/api/tls", strings.NewReader(`{"section":"https","enabled":false,"redirect_http":true,"default_cert_id":"main-wildcard","domain":"dns.example.com"}`))
	httpsReq.RemoteAddr = "127.0.0.1:50003"
	httpsReq.Header.Set("X-Requested-With", "LocalDNS")
	httpsRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(httpsRec, httpsReq)
	if httpsRec.Code != http.StatusOK || store.Snapshot().TLS.DNSToken != "global-secret-token" || store.Snapshot().TLS.Email != "ops@example.org" || store.Snapshot().TLS.Domain != "dns.example.com" {
		t.Fatalf("section=https update erased ACME fields or failed: %d %+v", httpsRec.Code, store.Snapshot().TLS)
	}

	// 4. Deleting the managed cert must clean up dangling cert_id references on deploy targets
	delReq := httptest.NewRequest(http.MethodDelete, "/api/tls/certificates/android-dot", nil)
	delReq.RemoteAddr = "127.0.0.1:50003"
	delReq.Header.Set("X-Requested-With", "LocalDNS")
	delRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/tls/certificates/android-dot failed: %d %s", delRec.Code, delRec.Body.String())
	}
	snap := store.Snapshot()
	if len(snap.TLS.Certificates) != 1 || snap.TLS.DefaultCertID != "main-wildcard" || snap.TLS.DeployTargets[0].CertID != "" {
		t.Fatalf("expected stale cert_id references to be cleared on delete: %+v", snap.TLS)
	}
}

func TestSystemLogAPIFilterDownloadAndClear(t *testing.T) {
	srv, _ := newTestServer(t)
	buf := applog.New(100)
	srv.SetAppLog(buf)

	_, _ = buf.Write([]byte("2026/12/08 11:30:00 [tls] Zertifikat aktiv\n"))
	_, _ = buf.Write([]byte("2026/12/08 11:30:01 [proxy] Fehler beim Verbinden mit Bearer secret-xyz\n"))

	// 1. GET /api/logs filtered by error
	req := httptest.NewRequest(http.MethodGet, "/api/logs?level=error&category=proxy", nil)
	req.RemoteAddr = "127.0.0.1:50004"
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-xyz") || !strings.Contains(rec.Body.String(), `"errors":1`) {
		t.Fatalf("unexpected /api/logs payload: %s", rec.Body.String())
	}

	// 2. GET /api/logs/download returns plain text attachment
	dlReq := httptest.NewRequest(http.MethodGet, "/api/logs/download", nil)
	dlReq.RemoteAddr = "127.0.0.1:50004"
	dlRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || !strings.Contains(dlRec.Header().Get("Content-Disposition"), "attachment;") || strings.Contains(dlRec.Body.String(), "secret-xyz") {
		t.Fatalf("GET /api/logs/download unexpected: %d %q %s", dlRec.Code, dlRec.Header().Get("Content-Disposition"), dlRec.Body.String())
	}

	// 3. POST /api/logs/clear clears buffer
	clrReq := httptest.NewRequest(http.MethodPost, "/api/logs/clear", nil)
	clrReq.RemoteAddr = "127.0.0.1:50004"
	clrReq.Header.Set("X-Requested-With", "LocalDNS")
	clrRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(clrRec, clrReq)
	if clrRec.Code != http.StatusOK || buf.Summary().Total != 0 {
		t.Fatalf("POST /api/logs/clear failed: %d total=%d", clrRec.Code, buf.Summary().Total)
	}
}

func TestMikroTikAPIRedactionAndSync(t *testing.T) {
	srv, store := newTestServer(t)
	mtMgr := mikrotik.New(store)
	srv.SetMikroTik(mtMgr)

	mockMT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "localdns" || p != "super-secret-mt" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/rest/ip/dhcp-server/lease" {
			_, _ = w.Write([]byte(`[{"address":"192.168.88.42","mac-address":"11:22:33:44:55:66","host-name":"proxmox","status":"bound","dynamic":"false","disabled":"false"}]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockMT.Close()

	// 1. PUT /api/mikrotik saves config & redacts password
	putBody := `{"enabled":true,"url":"` + mockMT.URL + `","username":"localdns","password":"super-secret-mt","domain_suffix":"lan","interval_seconds":30,"sync_dhcp_leases":true,"include_bound_only":true,"register_dns":true}`
	req := httptest.NewRequest(http.MethodPut, "/api/mikrotik", strings.NewReader(putBody))
	req.RemoteAddr = "127.0.0.1:50005"
	req.Header.Set("X-Requested-With", "LocalDNS")
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "super-secret-mt") || !strings.Contains(rec.Body.String(), `"has_password":true`) {
		t.Fatalf("PUT /api/mikrotik unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// 2. POST /api/mikrotik/sync pulls leases and returns redacted payload
	syncReq := httptest.NewRequest(http.MethodPost, "/api/mikrotik/sync", nil)
	syncReq.RemoteAddr = "127.0.0.1:50005"
	syncReq.Header.Set("X-Requested-With", "LocalDNS")
	syncRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(syncRec, syncReq)
	if syncRec.Code != http.StatusOK || strings.Contains(syncRec.Body.String(), "super-secret-mt") || !strings.Contains(syncRec.Body.String(), `"fqdn":"proxmox.lan"`) {
		t.Fatalf("POST /api/mikrotik/sync unexpected: %d %s", syncRec.Code, syncRec.Body.String())
	}
}

func TestV125APIFeatures(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Split-Horizon Local Records: same domain+type with different scopes coexist and delete independently
	for _, body := range []string{
		`{"domain":"app.example.org","type":"A","value":"192.168.10.5","scope":"lan","ttl":60}`,
		`{"domain":"app.example.org","type":"A","value":"198.51.100.5","scope":"remote","ttl":60}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/local-records", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:50006"
		req.Header.Set("X-Requested-With", "LocalDNS")
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/local-records failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	if len(store.Snapshot().LocalRecords) != 2 {
		t.Fatalf("expected 2 split-horizon local records, got %+v", store.Snapshot().LocalRecords)
	}

	delLAN := httptest.NewRequest(http.MethodDelete, "/api/local-records?domain=app.example.org&type=A&scope=lan", nil)
	delLAN.RemoteAddr = "127.0.0.1:50006"
	delLAN.Header.Set("X-Requested-With", "LocalDNS")
	delRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(delRec, delLAN)
	if delRec.Code != http.StatusOK || len(store.Snapshot().LocalRecords) != 1 || store.Snapshot().LocalRecords[0].Scope != "remote" {
		t.Fatalf("expected only remote local record to remain after deleting lan scope, got %d %+v", delRec.Code, store.Snapshot().LocalRecords)
	}

	// 2. Temporary Allows CRUD
	taReq := httptest.NewRequest(http.MethodPost, "/api/temp-allows", strings.NewReader(`{"domain":"shop.example.de","duration_minutes":15,"note":"Test"}`))
	taReq.RemoteAddr = "127.0.0.1:50006"
	taReq.Header.Set("X-Requested-With", "LocalDNS")
	taRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(taRec, taReq)
	if taRec.Code != http.StatusOK || !strings.Contains(taRec.Body.String(), `"domain":"shop.example.de"`) {
		t.Fatalf("POST /api/temp-allows failed: %d %s", taRec.Code, taRec.Body.String())
	}
	if len(store.Snapshot().TempAllows) != 1 {
		t.Fatalf("expected 1 temp allow rule, got %d", len(store.Snapshot().TempAllows))
	}
	taID := store.Snapshot().TempAllows[0].ID

	taDel := httptest.NewRequest(http.MethodDelete, "/api/temp-allows/"+taID, nil)
	taDel.RemoteAddr = "127.0.0.1:50006"
	taDel.Header.Set("X-Requested-With", "LocalDNS")
	taDelRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(taDelRec, taDel)
	if taDelRec.Code != http.StatusOK || len(store.Snapshot().TempAllows) != 0 {
		t.Fatalf("DELETE /api/temp-allows failed: %d %+v", taDelRec.Code, store.Snapshot().TempAllows)
	}

	// 3. Per-Group Whitelist (custom_allowed)
	grpReq := httptest.NewRequest(http.MethodPost, "/api/groups", strings.NewReader(`{"name":"VIP","custom_allowed":["allowed.example.com"],"custom_blocked":["blocked.example.com"]}`))
	grpReq.RemoteAddr = "127.0.0.1:50006"
	grpReq.Header.Set("X-Requested-With", "LocalDNS")
	grpRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(grpRec, grpReq)
	if grpRec.Code != http.StatusCreated || !strings.Contains(grpRec.Body.String(), `"allowed.example.com"`) {
		t.Fatalf("POST /api/groups with custom_allowed failed: %d %s", grpRec.Code, grpRec.Body.String())
	}

	// 4. Settings: DNS-Rebinding, Cache Prefetch/Serve-Stale, QueryLog retention
	setBody := `{"upstreams":["1.1.1.1:53"],"block_mode":"null","dns_rebinding_protection":true,"dns_rebinding_allowlist":["plex.direct","my.lan"],"cache_prefetch_enabled":true,"cache_serve_stale_enabled":true,"query_log_retention_days":14}`
	setReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(setBody))
	setReq.RemoteAddr = "127.0.0.1:50006"
	setReq.Header.Set("X-Requested-With", "LocalDNS")
	setRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(setRec, setReq)
	snap := store.Snapshot()
	if setRec.Code != http.StatusOK || !snap.DNSRebindingProtection || snap.QueryLogRetentionDays != 14 || !snap.CachePrefetchEnabled || !snap.CacheServeStaleEnabled {
		t.Fatalf("PUT /api/settings v1.25 fields failed: %d %+v", setRec.Code, snap)
	}

	// 5. SSE Query-Log Live Stream delivers live query event and exits cleanly on cancel
	ctx, cancel := context.WithCancel(context.Background())
	sseReq := httptest.NewRequest(http.MethodGet, "/api/queries/stream?status=blocked", nil).WithContext(ctx)
	sseReq.RemoteAddr = "127.0.0.1:50006"
	sseRec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		srv.httpServer.Handler.ServeHTTP(sseRec, sseReq)
		close(done)
	}()

	time.Sleep(40 * time.Millisecond)
	srv.querylog.Record(querylog.Entry{
		ClientIP:  "192.168.1.55",
		Domain:    "live-blocked.example.com",
		QueryType: "A",
		Status:    querylog.StatusBlocked,
	})
	time.Sleep(40 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("SSE handler did not exit promptly after context cancel")
	}
	if !strings.Contains(sseRec.Body.String(), "live-blocked.example.com") {
		t.Fatalf("expected SSE stream to contain live-blocked.example.com, got: %s", sseRec.Body.String())
	}
}

func TestSecurityAuditHardening(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Managed cert ID path traversal & reserved IDs rejected
	for _, badID := range []string{"../evil", "a/b", "default", "primary"} {
		body := `{"id":"` + badID + `","name":"Evil","mode":"dns01","domains":["example.org"]}`
		req := httptest.NewRequest(http.MethodPost, "/api/tls/certificates", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:50007"
		req.Header.Set("X-Requested-With", "LocalDNS")
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad cert id %q, got %d %s", badID, rec.Code, rec.Body.String())
		}
	}

	// 2. Path traversal segment ".." rejected before route exemptions
	travReq := httptest.NewRequest(http.MethodGet, "/setup/../api/status", nil)
	travReq.RemoteAddr = "203.0.113.10:50007"
	travRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal path, got %d", travRec.Code)
	}

	// 3. Reverse proxy (LAN peer) forwarding a public X-Forwarded-For IP cannot bypass !authActive internet guard
	proxiedReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	proxiedReq.RemoteAddr = "192.168.1.1:54321"
	proxiedReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	proxiedRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(proxiedRec, proxiedReq)
	if proxiedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public X-Forwarded-For behind LAN proxy without login, got %d", proxiedRec.Code)
	}

	// 4. HSTS header set when LAN reverse proxy signals X-Forwarded-Proto: https
	httpsProxyReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	httpsProxyReq.RemoteAddr = "192.168.1.1:54321"
	httpsProxyReq.Header.Set("X-Forwarded-Proto", "https")
	httpsProxyRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(httpsProxyRec, httpsProxyReq)
	if httpsProxyRec.Code != http.StatusOK || httpsProxyRec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected 200 with HSTS behind HTTPS LAN proxy, got %d HSTS=%q", httpsProxyRec.Code, httpsProxyRec.Header().Get("Strict-Transport-Security"))
	}

	// 5. Invalid MAC in TempAllowRule must be rejected
	badMACReq := httptest.NewRequest(http.MethodPost, "/api/temp-allows", strings.NewReader(`{"domain":"*","device_mac":"not-a-mac","duration_minutes":15}`))
	badMACReq.RemoteAddr = "127.0.0.1:50007"
	badMACReq.Header.Set("X-Requested-With", "LocalDNS")
	badMACRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(badMACRec, badMACReq)
	if badMACRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid device_mac in temp-allow, got %d %s", badMACRec.Code, badMACRec.Body.String())
	}
}

func TestV126APIFeatures(t *testing.T) {
	srv, store := newTestServer(t)

	// 1. Per-client detail stats ("Wer funkt wohin?")
	srv.querylog.Record(querylog.Entry{ClientIP: "192.168.1.42", ClientName: "SmartTV", Domain: "telemetry.tv.example", QueryType: "A", Status: querylog.StatusBlocked})
	srv.querylog.Record(querylog.Entry{ClientIP: "192.168.1.42", ClientName: "SmartTV", Domain: "api.netflix.com", QueryType: "A", Status: querylog.StatusAllowed, Cached: true})

	csReq := httptest.NewRequest(http.MethodGet, "/api/clients/stats?client=192.168.1.42&range=24h", nil)
	csReq.RemoteAddr = "127.0.0.1:50008"
	csRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(csRec, csReq)
	if csRec.Code != http.StatusOK || !strings.Contains(csRec.Body.String(), `"total":2`) || !strings.Contains(csRec.Body.String(), `"telemetry.tv.example"`) {
		t.Fatalf("GET /api/clients/stats unexpected: %d %s", csRec.Code, csRec.Body.String())
	}

	// 2. Automatic rotated backups API
	bkCfgReq := httptest.NewRequest(http.MethodPut, "/api/backups/config", strings.NewReader(`{"enabled":true,"interval_hours":12,"retention_count":5}`))
	bkCfgReq.RemoteAddr = "127.0.0.1:50008"
	bkCfgReq.Header.Set("X-Requested-With", "LocalDNS")
	bkCfgRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(bkCfgRec, bkCfgReq)
	if bkCfgRec.Code != http.StatusOK || store.Snapshot().Backup.RetentionCount != 5 {
		t.Fatalf("PUT /api/backups/config failed: %d %s", bkCfgRec.Code, bkCfgRec.Body.String())
	}

	bkRunReq := httptest.NewRequest(http.MethodPost, "/api/backups/run", nil)
	bkRunReq.RemoteAddr = "127.0.0.1:50008"
	bkRunReq.Header.Set("X-Requested-With", "LocalDNS")
	bkRunRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(bkRunRec, bkRunReq)
	if bkRunRec.Code != http.StatusOK || !strings.Contains(bkRunRec.Body.String(), "local-dns-backup-") {
		t.Fatalf("POST /api/backups/run failed: %d %s", bkRunRec.Code, bkRunRec.Body.String())
	}

	// 3. Settings: Anti-Bypass Canaries, Port-53 ACL & TTL Clamping
	setBody := `{"upstreams":["1.1.1.1:53"],"block_mode":"null","block_firefox_canary":true,"block_apple_private_relay":true,"block_ddr":true,"dns_acl_enabled":true,"dns_allowed_cidrs":["192.168.0.0/16","10.0.0.0/8"],"cache_min_ttl_sec":60,"cache_max_ttl_sec":1800}`
	setReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(setBody))
	setReq.RemoteAddr = "127.0.0.1:50008"
	setReq.Header.Set("X-Requested-With", "LocalDNS")
	setRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(setRec, setReq)
	snap := store.Snapshot()
	if setRec.Code != http.StatusOK || !snap.BlockApplePrivateRelay || !snap.DNSACLEnabled || snap.CacheMinTTLSec != 60 || snap.CacheMaxTTLSec != 1800 {
		t.Fatalf("PUT /api/settings v1.26 fields failed: %d %+v", setRec.Code, snap)
	}

	// 4. OPNsense cert deploy target creation + API secret redaction
	opnBody := `{"name":"OPNsense FW","type":"opnsense","url":"https://192.168.1.1","username":"opn-key","password":"opn-super-secret","cert_desc":"LocalDNS","insecure_skip_verify":true,"auto_deploy":true}`
	opnReq := httptest.NewRequest(http.MethodPost, "/api/tls/deploy/targets", strings.NewReader(opnBody))
	opnReq.RemoteAddr = "127.0.0.1:50008"
	opnReq.Header.Set("X-Requested-With", "LocalDNS")
	opnRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(opnRec, opnReq)
	if opnRec.Code != http.StatusOK || strings.Contains(opnRec.Body.String(), "opn-super-secret") || !strings.Contains(opnRec.Body.String(), `"type":"opnsense"`) {
		t.Fatalf("POST /api/tls/deploy/targets opnsense failed: %d %s", opnRec.Code, opnRec.Body.String())
	}
}

func TestV127DeviceIdentificationAPIs(t *testing.T) {
	srv, store := newTestServer(t)
	srv.SetMikroTik(mikrotik.New(store))

	// Record DNS traffic for an unknown device with a randomized MAC and a static-IP Tuya device.
	srv.querylog.Record(querylog.Entry{ClientIP: "192.168.10.20", ClientMAC: "d2:11:22:33:44:55", Domain: "gateway.icloud.com", QueryType: "A", Status: querylog.StatusAllowed})
	srv.querylog.Record(querylog.Entry{ClientIP: "192.168.10.50", ClientMAC: "00:11:32:aa:bb:cc", Domain: "m2.tuyaeu.com", QueryType: "A", Status: querylog.StatusAllowed})

	// 1. Discovered devices endpoint must include vendor, random_mac and DNS device_hint.
	srv.devices.MergeExternalHosts([]devices.ExternalHost{
		{IP: "192.168.10.20", MAC: "d2:11:22:33:44:55", Hostname: ""},
		{IP: "192.168.10.50", MAC: "00:11:32:aa:bb:cc", Hostname: ""},
	})
	devReq := httptest.NewRequest(http.MethodGet, "/api/devices", nil)
	devReq.RemoteAddr = "127.0.0.1:50009"
	devRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(devRec, devReq)
	body := devRec.Body.String()
	if devRec.Code != http.StatusOK ||
		!strings.Contains(body, `"random_mac":true`) ||
		!strings.Contains(body, `"vendor":"Synology NAS"`) ||
		!strings.Contains(body, `"device_hint":"Apple`) ||
		!strings.Contains(body, `"device_hint":"Tuya`) ||
		!strings.Contains(body, `"last_dns_activity":"`) ||
		!strings.Contains(body, `"client_activity":{`) {
		t.Fatalf("GET /api/devices missing v1.27/v1.28 identification fields: %d %s", devRec.Code, body)
	}

	// 2. MikroTik sync endpoint must enrich leases, ARP entries, and neighbors with vendor & DNS hints.
	mockRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/ip/dhcp-server/lease":
			_, _ = w.Write([]byte(`[{"address":"192.168.10.20","mac-address":"D2:11:22:33:44:55","status":"bound","server":"dhcp-lan","dynamic":"true"}]`))
		case "/rest/ip/arp":
			_, _ = w.Write([]byte(`[{"address":"192.168.10.50","mac-address":"00:11:32:AA:BB:CC","interface":"vlan10","status":"reachable","dynamic":"true"}]`))
		case "/rest/ip/neighbor":
			_, _ = w.Write([]byte(`[{"identity":"AP-Flur","address":"192.168.10.2","mac-address":"48:A9:8A:12:34:56","interface":"ether2","platform":"MikroTik"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockRouter.Close()

	putBody := `{"enabled":true,"url":"` + mockRouter.URL + `","username":"localdns","password":"pw","sync_dhcp_leases":true,"sync_arp":true,"sync_neighbors":true,"include_bound_only":true,"register_dns":true}`
	putReq := httptest.NewRequest(http.MethodPut, "/api/mikrotik", strings.NewReader(putBody))
	putReq.RemoteAddr = "127.0.0.1:50009"
	putReq.Header.Set("X-Requested-With", "LocalDNS")
	putRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/mikrotik failed: %d %s", putRec.Code, putRec.Body.String())
	}

	syncReq := httptest.NewRequest(http.MethodPost, "/api/mikrotik/sync", nil)
	syncReq.RemoteAddr = "127.0.0.1:50009"
	syncReq.Header.Set("X-Requested-With", "LocalDNS")
	syncRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(syncRec, syncReq)
	syncBody := syncRec.Body.String()
	if syncRec.Code != http.StatusOK ||
		!strings.Contains(syncBody, `"device_hint":"Apple`) ||
		!strings.Contains(syncBody, `"device_hint":"Tuya`) ||
		!strings.Contains(syncBody, `"last_seen":"`) ||
		!strings.Contains(syncBody, `"arp_count":1`) ||
		!strings.Contains(syncBody, `"static_ip_count":1`) ||
		!strings.Contains(syncBody, `"identity":"AP-Flur"`) {
		t.Fatalf("POST /api/mikrotik/sync missing v1.27/v1.28 enrichment: %d %s", syncRec.Code, syncBody)
	}

	// 3. UniFi Cloud Key cert deploy target creation + bare IP normalization + secret redaction
	unifiBody := `{"name":"UniFi Cloud Key Gen2+","type":"unifi","url":"192.168.1.5","username":"","password":"unifi-ssh-secret","insecure_skip_verify":true,"auto_deploy":true}`
	unifiReq := httptest.NewRequest(http.MethodPost, "/api/tls/deploy/targets", strings.NewReader(unifiBody))
	unifiReq.RemoteAddr = "127.0.0.1:50009"
	unifiReq.Header.Set("X-Requested-With", "LocalDNS")
	unifiRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(unifiRec, unifiReq)
	if unifiRec.Code != http.StatusOK ||
		strings.Contains(unifiRec.Body.String(), "unifi-ssh-secret") ||
		!strings.Contains(unifiRec.Body.String(), `"type":"unifi"`) ||
		!strings.Contains(unifiRec.Body.String(), `"url":"ssh://192.168.1.5"`) ||
		!strings.Contains(unifiRec.Body.String(), `"username":"root"`) {
		t.Fatalf("POST /api/tls/deploy/targets unifi failed: %d %s", unifiRec.Code, unifiRec.Body.String())
	}

	// 4. Atomic editing of local DNS records (changing Split-Horizon scope & value must replace in place without duplicates)
	lrCreate := httptest.NewRequest(http.MethodPost, "/api/local-records", strings.NewReader(`{"domain":"nas.lan","type":"A","value":"192.168.1.10","scope":"all","ttl":300}`))
	lrCreate.RemoteAddr = "127.0.0.1:50009"
	lrCreate.Header.Set("X-Requested-With", "LocalDNS")
	lrCreateRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(lrCreateRec, lrCreate)
	if lrCreateRec.Code != http.StatusOK {
		t.Fatalf("POST /api/local-records create failed: %d %s", lrCreateRec.Code, lrCreateRec.Body.String())
	}

	lrEdit := httptest.NewRequest(http.MethodPost, "/api/local-records", strings.NewReader(`{"domain":"nas.lan","type":"A","value":"192.168.1.11","scope":"lan","ttl":120,"original_domain":"nas.lan","original_type":"A","original_scope":"all"}`))
	lrEdit.RemoteAddr = "127.0.0.1:50009"
	lrEdit.Header.Set("X-Requested-With", "LocalDNS")
	lrEditRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(lrEditRec, lrEdit)
	if lrEditRec.Code != http.StatusOK {
		t.Fatalf("POST /api/local-records edit failed: %d %s", lrEditRec.Code, lrEditRec.Body.String())
	}
	recs := store.Snapshot().LocalRecords
	if len(recs) != 1 || recs[0].Scope != "lan" || recs[0].Value != "192.168.1.11" || recs[0].TTL != 120 {
		t.Fatalf("expected exactly 1 edited local record with scope=lan value=192.168.1.11, got %+v", recs)
	}

	// 5. PWA manifest, service worker & icons must be embedded and served cleanly.
	for _, p := range []string{"/manifest.webmanifest", "/sw.js", "/icon-192.png", "/icon-512.png", "/icon.svg"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = "127.0.0.1:50009"
		rec := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s failed: status=%d len=%d", p, rec.Code, rec.Body.Len())
		}
	}

	// 6. GitHub Releases Auto-Updater API: repo URL normalization & token redaction
	updPut := httptest.NewRequest(http.MethodPut, "/api/updater", strings.NewReader(`{"enabled":true,"auto_install":true,"github_repo":"https://github.com/Niemand2006/local-dns.git","github_token":"ghp_secret_dummy_token","check_interval_hours":6,"notify_on_update":true}`))
	updPut.RemoteAddr = "127.0.0.1:50009"
	updPut.Header.Set("X-Requested-With", "LocalDNS")
	updRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(updRec, updPut)
	if updRec.Code != http.StatusOK ||
		strings.Contains(updRec.Body.String(), "ghp_secret_dummy_token") ||
		!strings.Contains(updRec.Body.String(), `"github_repo":"Niemand2006/local-dns"`) ||
		!strings.Contains(updRec.Body.String(), `"has_token":true`) {
		t.Fatalf("PUT /api/updater failed: %d %s", updRec.Code, updRec.Body.String())
	}

	// 7. Upstream latency monitor endpoint + smart_upstream_enabled setting
	upReq := httptest.NewRequest(http.MethodGet, "/api/diagnostics/upstreams", nil)
	upReq.RemoteAddr = "127.0.0.1:50009"
	upRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK || !strings.Contains(upRec.Body.String(), `"smart_upstream_enabled":`) || !strings.Contains(upRec.Body.String(), `"upstreams":[`) {
		t.Fatalf("GET /api/diagnostics/upstreams failed: %d %s", upRec.Code, upRec.Body.String())
	}
}
