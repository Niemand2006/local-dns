package web

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"local-dns/internal/config"
	"local-dns/internal/license"
)

func doLANJSON(t *testing.T, srv *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Buffer
	if body == "" {
		buf = &bytes.Buffer{}
	} else {
		buf = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, path, buf)
	req.RemoteAddr = "127.0.0.1:44444"
	req.Header.Set("X-Requested-With", "LocalDNS")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	return rec
}

func newFreeTestServer(t *testing.T) (*Server, *config.Store, ed25519.PrivateKey) {
	t.Helper()
	srv, store := newTestServer(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate license keypair: %v", err)
	}
	t.Setenv("LOCALDNS_LICENSE_PUBKEY", hex.EncodeToString(pub))
	if err := store.Update(func(c *config.Config) error {
		c.LicenseKey = ""
		return nil
	}); err != nil {
		t.Fatalf("clear license key: %v", err)
	}
	return srv, store, priv
}

func TestLicenseEnforcementFreeAndUnlock(t *testing.T) {
	srv, store, priv := newFreeTestServer(t)

	// 1. GET /api/license reports enforced=true and free_limits.
	rec := doLANJSON(t, srv, http.MethodGet, "/api/license", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/license expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var licResp struct {
		Status     license.Status `json:"status"`
		FreeLimits map[string]int `json:"free_limits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &licResp); err != nil {
		t.Fatalf("decode license response: %v", err)
	}
	if !licResp.Status.Enforced || licResp.Status.Active {
		t.Fatalf("expected enforced inactive Free status, got %+v", licResp.Status)
	}
	if licResp.FreeLimits["certificates"] != 1 || licResp.FreeLimits["deploy_targets"] != 1 ||
		licResp.FreeLimits["groups"] != 2 || licResp.FreeLimits["uptime_targets"] != 3 {
		t.Fatalf("unexpected free_limits: %+v", licResp.FreeLimits)
	}

	// 2. TLS certificates: 1st allowed, editing 1st allowed, 2nd blocked (402).
	cert1Body := `{"id":"c1","name":"Cert 1","mode":"dns01","domains":["a.example.de"],"email":"a@example.de","dns_provider":"cloudflare","dns_token":"tok"}`
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/certificates", cert1Body); r.Code != http.StatusOK {
		t.Fatalf("1st cert expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/certificates", cert1Body); r.Code != http.StatusOK {
		t.Fatalf("editing 1st cert expected 200, got %d: %s", r.Code, r.Body.String())
	}
	cert2Body := `{"id":"c2","name":"Cert 2","mode":"dns01","domains":["b.example.de"],"email":"a@example.de","dns_provider":"cloudflare","dns_token":"tok"}`
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/certificates", cert2Body); r.Code != http.StatusPaymentRequired {
		t.Fatalf("2nd cert expected 402, got %d: %s", r.Code, r.Body.String())
	}

	// 3. Auto-Deploy targets: 1st allowed, editing 1st allowed, 2nd blocked (402).
	dt1 := `{"id":"dt1","name":"Target 1","type":"webhook","url":"https://example.de/hook"}`
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/deploy/targets", dt1); r.Code != http.StatusOK {
		t.Fatalf("1st deploy target expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/deploy/targets", dt1); r.Code != http.StatusOK {
		t.Fatalf("editing 1st deploy target expected 200, got %d: %s", r.Code, r.Body.String())
	}
	dt2 := `{"id":"dt2","name":"Target 2","type":"webhook","url":"https://example.de/hook2"}`
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/deploy/targets", dt2); r.Code != http.StatusPaymentRequired {
		t.Fatalf("2nd deploy target expected 402, got %d: %s", r.Code, r.Body.String())
	}

	// 4. Groups: 1st and 2nd allowed (default config starts with 0 groups), 3rd blocked (402).
	if err := store.Update(func(c *config.Config) error {
		c.Groups = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rG1 := doLANJSON(t, srv, http.MethodPost, "/api/groups", `{"name":"Gruppe 1"}`)
	if rG1.Code != http.StatusCreated {
		t.Fatalf("1st group expected 201, got %d: %s", rG1.Code, rG1.Body.String())
	}
	var g1Resp struct {
		Group config.Group `json:"group"`
	}
	_ = json.Unmarshal(rG1.Body.Bytes(), &g1Resp)
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups", `{"name":"Gruppe 2"}`); r.Code != http.StatusCreated {
		t.Fatalf("2nd group expected 201, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups", `{"name":"Gruppe 3"}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("3rd group expected 402, got %d: %s", r.Code, r.Body.String())
	}

	// 5. Uptime hosts: 1st–3rd allowed, editing existing allowed, 4th blocked (402).
	for i, id := range []string{"u1", "u2", "u3"} {
		body := `{"id":"` + id + `","name":"Host ` + id + `","host":"192.168.1.` + string(rune('1'+i)) + `","port":80}`
		if r := doLANJSON(t, srv, http.MethodPost, "/api/uptime", body); r.Code != http.StatusOK {
			t.Fatalf("uptime %s expected 200, got %d: %s", id, r.Code, r.Body.String())
		}
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/uptime", `{"id":"u1","name":"Host u1 edit","host":"192.168.1.10","port":443}`); r.Code != http.StatusOK {
		t.Fatalf("editing uptime u1 expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/uptime", `{"id":"u4","name":"Host u4","host":"192.168.1.4","port":80}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("4th uptime host expected 402, got %d: %s", r.Code, r.Body.String())
	}

	// 6. Pro-only feature gates return 402 in Free mode; disabling remains allowed.
	if r := doLANJSON(t, srv, http.MethodPut, "/api/groups/"+g1Resp.Group.ID, `{"name":"Gruppe 1","upstreams":["1.1.1.1"]}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("group_upstreams expected 402, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/groups/"+g1Resp.Group.ID, `{"name":"Gruppe 1","upstreams":[]}`); r.Code != http.StatusOK {
		t.Fatalf("clearing group upstreams expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups/"+g1Resp.Group.ID+"/focus", `{"minutes":60}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("focus_mode start expected 402, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups/"+g1Resp.Group.ID+"/focus", `{"minutes":0}`); r.Code != http.StatusOK {
		t.Fatalf("focus_mode stop expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/settings", `{"upstreams":["1.1.1.1:53"],"block_mode":"null","threat_auto_block":true}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("threat_auto_block enable expected 402, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/settings", `{"upstreams":["1.1.1.1:53"],"block_mode":"null","threat_auto_block":false}`); r.Code != http.StatusOK {
		t.Fatalf("threat_auto_block disable expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/cluster", `{"role":"primary","shared_secret":"supersecretkey123456"}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("cluster_sync enable expected 402, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/cluster", `{"role":"standalone"}`); r.Code != http.StatusOK {
		t.Fatalf("cluster standalone expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/mqtt", `{"enabled":true,"broker":"tcp://192.168.1.10:1883"}`); r.Code != http.StatusPaymentRequired {
		t.Fatalf("mqtt enable expected 402, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/mqtt", `{"enabled":false}`); r.Code != http.StatusOK {
		t.Fatalf("mqtt disable expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 7. Invalid license key returns 400.
	if r := doLANJSON(t, srv, http.MethodPut, "/api/license", `{"license_key":"LDNS1.invalid.sig"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid license key expected 400, got %d: %s", r.Code, r.Body.String())
	}

	// 8. Activate valid Pro key -> all 9 gated operations unlock.
	proFeatures, proLimits := license.DefaultTierFeatures(license.TierPro)
	proKey, err := license.Sign(license.Claims{
		ID:       "LIC-PRO-1",
		Tier:     license.TierPro,
		Email:    "pro@example.de",
		Features: proFeatures,
		Limits:   proLimits,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/license", `{"license_key":"`+proKey+`"}`); r.Code != http.StatusOK {
		t.Fatalf("activate Pro key expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/certificates", cert2Body); r.Code != http.StatusOK {
		t.Fatalf("Pro 2nd cert expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/tls/deploy/targets", dt2); r.Code != http.StatusOK {
		t.Fatalf("Pro 2nd deploy target expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups", `{"name":"Gruppe 3"}`); r.Code != http.StatusCreated {
		t.Fatalf("Pro 3rd group expected 201, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/uptime", `{"id":"u4","name":"Host u4","host":"192.168.1.4","port":80}`); r.Code != http.StatusOK {
		t.Fatalf("Pro 4th uptime host expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/groups/"+g1Resp.Group.ID, `{"name":"Gruppe 1","upstreams":["1.1.1.1"]}`); r.Code != http.StatusOK {
		t.Fatalf("Pro group_upstreams expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups/"+g1Resp.Group.ID+"/focus", `{"minutes":60}`); r.Code != http.StatusOK {
		t.Fatalf("Pro focus_mode expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/settings", `{"upstreams":["1.1.1.1:53"],"block_mode":"null","threat_auto_block":true}`); r.Code != http.StatusOK {
		t.Fatalf("Pro threat_auto_block expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/cluster", `{"role":"primary","shared_secret":"supersecretkey123456"}`); r.Code != http.StatusOK {
		t.Fatalf("Pro cluster_sync expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/mqtt", `{"enabled":true,"broker":"tcp://192.168.1.10:1883"}`); r.Code != http.StatusOK {
		t.Fatalf("Pro mqtt expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 9. Activate valid Owner key -> remains fully unlocked.
	ownerFeatures, ownerLimits := license.DefaultTierFeatures(license.TierOwner)
	ownerKey, err := license.Sign(license.Claims{
		ID:       "OWNER-1",
		Tier:     license.TierOwner,
		Email:    "owner@example.de",
		Features: ownerFeatures,
		Limits:   ownerLimits,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if r := doLANJSON(t, srv, http.MethodPut, "/api/license", `{"license_key":"`+ownerKey+`"}`); r.Code != http.StatusOK {
		t.Fatalf("activate Owner key expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doLANJSON(t, srv, http.MethodPost, "/api/groups", `{"name":"Gruppe 4"}`); r.Code != http.StatusCreated {
		t.Fatalf("Owner 4th group expected 201, got %d: %s", r.Code, r.Body.String())
	}
}
