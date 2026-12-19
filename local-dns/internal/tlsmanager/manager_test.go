package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"local-dns/internal/config"
)

func TestManualCertificateLoadAndStatus(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeSelfSignedCert(t, certPath, keyPath, "dns.example.test", 60*24*time.Hour)

	store, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	err = store.Update(func(c *config.Config) error {
		c.TLS = config.TLSConfig{
			Enabled:      true,
			Mode:         config.TLSModeManual,
			HTTPSAddr:    ":8443",
			HTTPAddr:     ":8081",
			RedirectHTTP: true,
			CertFile:     certPath,
			KeyFile:      keyPath,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := New(store)
	st := mgr.Status()
	if !st.HasCert {
		t.Fatalf("expected HasCert=true, got error=%q", st.LastError)
	}
	if st.Subject != "dns.example.test" {
		t.Errorf("expected subject dns.example.test, got %q", st.Subject)
	}
	if st.DaysLeft < 58 || st.DaysLeft > 61 {
		t.Errorf("unexpected DaysLeft: %d", st.DaysLeft)
	}

	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "dns.example.test"}); err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
}

func TestDNS01ProvidersPresentAndCleanup(t *testing.T) {
	// 1. DuckDNS provider
	var duckCalls []string
	duckSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		duckCalls = append(duckCalls, r.URL.RawQuery)
		_, _ = w.Write([]byte("OK"))
	}))
	defer duckSrv.Close()

	duck := &duckdnsProvider{token: "secret", baseURL: duckSrv.URL, httpClient: duckSrv.Client()}
	if err := duck.Present(context.Background(), "dns.myhome.duckdns.org", "_acme-challenge.dns.myhome.duckdns.org.", "tok123"); err != nil {
		t.Fatalf("duck Present failed: %v", err)
	}
	if err := duck.CleanUp(context.Background(), "dns.myhome.duckdns.org", "_acme-challenge.dns.myhome.duckdns.org.", "tok123"); err != nil {
		t.Fatalf("duck CleanUp failed: %v", err)
	}
	if len(duckCalls) != 2 {
		t.Fatalf("expected 2 duck calls, got %d", len(duckCalls))
	}

	// 2. Webhook provider
	var actions []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		actions = append(actions, body["action"])
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	wh := &webhookProvider{endpoint: whSrv.URL, token: "tok", httpClient: whSrv.Client()}
	if err := wh.Present(context.Background(), "dns.example.com", "_acme-challenge.dns.example.com.", "val"); err != nil {
		t.Fatalf("webhook Present failed: %v", err)
	}
	if err := wh.CleanUp(context.Background(), "dns.example.com", "_acme-challenge.dns.example.com.", "val"); err != nil {
		t.Fatalf("webhook CleanUp failed: %v", err)
	}
	if len(actions) != 2 || actions[0] != "present" || actions[1] != "cleanup" {
		t.Fatalf("unexpected webhook actions: %v", actions)
	}

	// 3. Hetzner Cloud Console DNS (api.hetzner.cloud/v1) provider: 404 on add_records -> fallback create RRSet -> remove_records
	var hcPaths []string
	var hcQuotedVal string
	hcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hcloud-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hcPaths = append(hcPaths, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/dns.example.de":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/example.de":
			_, _ = w.Write([]byte(`{"zone":{"name":"example.de"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/example.de/rrsets/_acme-challenge.dns/TXT/actions/add_records":
			// Simulate RRSet does not exist yet
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/zones/example.de/rrsets":
			var body struct {
				Records []struct {
					Value string `json:"value"`
				} `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Records) > 0 {
				hcQuotedVal = body.Records[0].Value
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"rrset":{"name":"_acme-challenge.dns","type":"TXT"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/example.de/rrsets/_acme-challenge.dns/TXT/actions/remove_records":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"action":{"status":"running"}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer hcSrv.Close()

	hc := &hetznerCloudProvider{
		token:      "hcloud-secret",
		baseURL:    hcSrv.URL,
		httpClient: hcSrv.Client(),
		records:    make(map[string]hcRecordRef),
	}
	if err := hc.Present(context.Background(), "dns.example.de", "_acme-challenge.dns.example.de.", "acme-token-xyz"); err != nil {
		t.Fatalf("hetzner-cloud Present failed: %v", err)
	}
	if hcQuotedVal != `"acme-token-xyz"` {
		t.Errorf("expected quoted TXT value %q, got %q", `"acme-token-xyz"`, hcQuotedVal)
	}
	if err := hc.CleanUp(context.Background(), "dns.example.de", "_acme-challenge.dns.example.de.", "acme-token-xyz"); err != nil {
		t.Fatalf("hetzner-cloud CleanUp failed: %v", err)
	}
	if len(hcPaths) != 5 {
		t.Fatalf("expected 5 Hetzner Cloud API calls, got %d (%v)", len(hcPaths), hcPaths)
	}
}

func writeSelfSignedCert(t *testing.T, certPath, keyPath, cn string, validFor time.Duration) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}
