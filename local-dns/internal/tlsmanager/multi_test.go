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
	"sync"
	"testing"
	"time"

	"local-dns/internal/config"
)

func writeTestSelfSignedCert(t *testing.T, dir, prefix, cn string, dnsNames []string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}

	certPath = filepath.Join(dir, prefix+"-cert.pem")
	keyPath = filepath.Join(dir, prefix+"-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestMultiCertSNIRoutingDeployAndClusterSync(t *testing.T) {
	tmp := t.TempDir()
	primaryCert, primaryKey := writeTestSelfSignedCert(t, tmp, "primary", "example.com", []string{"example.com", "*.example.com"})
	dotCert, dotKey := writeTestSelfSignedCert(t, tmp, "dot", "dns.example.com", []string{"*.dns.example.com", "dns.example.com"})
	appCert, appKey := writeTestSelfSignedCert(t, tmp, "app", "app.example.org", []string{"app.example.org"})

	// Webhook mock capturing which subject was pushed to which endpoint
	var mu sync.Mutex
	pushed := map[string]string{}
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Subject string `json:"subject"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		pushed[r.URL.Path] = payload.Subject
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.Domain = "example.com"
		c.TLS.CertDir = filepath.Join(tmp, "certs")
		c.TLS.CertFile = primaryCert
		c.TLS.KeyFile = primaryKey
		c.TLS.Certificates = []config.ManagedCertificate{
			{
				ID:        "dot-wildcard",
				Name:      "Android DoT Wildcard",
				Mode:      config.TLSModeManual,
				Domains:   []string{"*.dns.example.com", "dns.example.com"},
				CertFile:  dotCert,
				KeyFile:   dotKey,
				AutoRenew: true,
			},
			{
				ID:        "app-special",
				Name:      "App Special",
				Mode:      config.TLSModeManual,
				Domains:   []string{"app.example.org"},
				CertFile:  appCert,
				KeyFile:   appKey,
				AutoRenew: true,
			},
		}
		c.Proxy.Routes = []config.ProxyRoute{
			{
				ID:      "r-explicit",
				Domain:  "custom.example.com",
				Target:  "http://127.0.0.1:8081",
				Enabled: true,
				CertID:  "app-special",
			},
		}
		c.TLS.DeployTargets = []config.CertDeployTarget{
			{
				ID:         "t-primary",
				Name:       "Primary Target",
				Type:       config.DeployTypeWebhook,
				URL:        hookSrv.URL + "/primary",
				AutoDeploy: true,
			},
			{
				ID:         "t-dot",
				Name:       "DoT Target",
				Type:       config.DeployTypeWebhook,
				URL:        hookSrv.URL + "/dot",
				CertID:     "dot-wildcard",
				AutoDeploy: true,
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("store.Update: %v", err)
	}

	mgr := New(store)
	if !mgr.HasAnyCert() {
		t.Fatal("expected HasAnyCert() == true")
	}
	if !mgr.HasWildcardForDomain("dns.example.com") {
		t.Fatal("expected HasWildcardForDomain(dns.example.com) == true via managed cert")
	}

	// 1. SNI Selection checks
	checkSNI := func(serverName, wantCN string) {
		t.Helper()
		c, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: serverName})
		if err != nil {
			t.Fatalf("GetCertificate(%q): %v", serverName, err)
		}
		leaf := parseLeaf(c)
		if leaf == nil || leaf.Subject.CommonName != wantCN {
			got := ""
			if leaf != nil {
				got = leaf.Subject.CommonName
			}
			t.Fatalf("GetCertificate(%q): got CN=%q, want %q", serverName, got, wantCN)
		}
	}

	// Deeper wildcard (*.dns.example.com) must beat parent wildcard (*.example.com)
	checkSNI("tok123.dns.example.com", "dns.example.com")
	// Parent wildcard covers direct subdomains
	checkSNI("nas.example.com", "example.com")
	// Exact SAN match on separate app cert
	checkSNI("app.example.org", "app.example.org")

	// 2. Per-certificate Auto-Deploy isolation
	mgr.DeployAutoForCert(context.Background(), "dot-wildcard")
	mu.Lock()
	dotSubj := pushed["/dot"]
	primSubj := pushed["/primary"]
	mu.Unlock()
	if dotSubj != "dns.example.com" {
		t.Fatalf("expected /dot webhook to receive dns.example.com, got %q", dotSubj)
	}
	if primSubj != "" {
		t.Fatalf("expected /primary webhook NOT to be triggered for dot-wildcard renewal, got %q", primSubj)
	}

	// 3. Multi-Site Cluster Sync round-trip of all managed certificates
	exported := mgr.ExportAllClusterManagedCerts()
	if len(exported) != 2 {
		t.Fatalf("expected 2 exported cluster managed certs, got %d", len(exported))
	}

	secDir := filepath.Join(tmp, "secondary")
	secStore, err := config.Load(filepath.Join(secDir, "config.json"))
	if err != nil {
		t.Fatalf("secondary config.Load: %v", err)
	}
	_ = secStore.Update(func(c *config.Config) error {
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertDir = filepath.Join(secDir, "certs")
		c.TLS.Certificates = store.Snapshot().TLS.Certificates
		return nil
	})
	secMgr := New(secStore)
	updatedIDs := secMgr.InstallSyncedManagedCerts(exported)
	if len(updatedIDs) != 2 {
		t.Fatalf("expected 2 updated managed certs on secondary, got %v", updatedIDs)
	}
	// Verify secondary actually serves the synced cert via SNI from its cluster-managed folder
	secCert, err := secMgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "abc.dns.example.com"})
	if err != nil {
		t.Fatalf("secondary GetCertificate: %v", err)
	}
	if leaf := parseLeaf(secCert); leaf == nil || leaf.Subject.CommonName != "dns.example.com" {
		t.Fatalf("secondary served wrong cert: %+v", leaf)
	}
}

func TestLegacySingleCertAutoMigration(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	raw := `{
  "tls": {
    "enabled": true,
    "mode": "dns01",
    "domain": "*.example.com",
    "extra_domains": ["example.com"],
    "dns_provider": "hetzner-cloud",
    "dns_token": "tok-legacy"
  }
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	snap := store.Snapshot().TLS
	if len(snap.Certificates) != 1 || snap.DefaultCertID != "default-cert" {
		t.Fatalf("expected legacy cert to migrate into unified Certificates list, got %+v", snap)
	}
	if snap.Certificates[0].Mode != config.TLSModeDNS01 || len(snap.Certificates[0].Domains) != 2 {
		t.Fatalf("unexpected migrated cert: %+v", snap.Certificates[0])
	}
	if snap.PrimaryHost() != "example.com" {
		t.Fatalf("expected PrimaryHost() == example.com, got %q", snap.PrimaryHost())
	}
}

func TestManagedCertFindsLegacyAndMismatchedFilenames(t *testing.T) {
	tmp := t.TempDir()
	certDir := filepath.Join(tmp, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}

	// Case 1: Legacy root file named after apex domain ("example.com.crt"),
	// while sorted Domains has "*.example.com" first.
	srcCert, srcKey := writeTestSelfSignedCert(t, tmp, "src1", "example.com", []string{"*.example.com", "example.com"})
	cBytes, _ := os.ReadFile(srcCert)
	kBytes, _ := os.ReadFile(srcKey)
	legacyCP, legacyKP := dns01CertPaths(certDir, "example.com")
	_ = os.WriteFile(legacyCP, cBytes, 0o644)
	_ = os.WriteFile(legacyKP, kBytes, 0o600)

	// Case 2: Managed cert dir contains a cert written under a different domain filename (e.g. old effCfg.Domain bug).
	mDir := managedCertDir(certDir, "dot-cert")
	_ = os.MkdirAll(mDir, 0o700)
	srcCert2, srcKey2 := writeTestSelfSignedCert(t, tmp, "src2", "dns.example.com", []string{"*.dns.example.com"})
	cBytes2, _ := os.ReadFile(srcCert2)
	kBytes2, _ := os.ReadFile(srcKey2)
	misCP, misKP := dns01CertPaths(mDir, "other-global-domain.de")
	_ = os.WriteFile(misCP, cBytes2, 0o644)
	_ = os.WriteFile(misKP, kBytes2, 0o600)

	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.TLS.Enabled = true
		c.TLS.CertDir = certDir
		c.TLS.DNSProvider = "hetzner-cloud"
		c.TLS.DNSToken = "tok"
		c.TLS.Certificates = []config.ManagedCertificate{
			{
				ID:        "main-wc",
				Name:      "Main Wildcard",
				Mode:      config.TLSModeDNS01,
				Domains:   []string{"*.example.com", "example.com"},
				AutoRenew: true,
			},
			{
				ID:        "dot-cert",
				Name:      "DoT Wildcard",
				Mode:      config.TLSModeDNS01,
				Domains:   []string{"*.dns.example.com"},
				AutoRenew: true,
			},
		}
		return nil
	})

	mgr := New(store)
	list := mgr.ListManagedStatus()
	if len(list) != 2 {
		t.Fatalf("expected 2 managed cert statuses, got %d", len(list))
	}
	for _, st := range list {
		if !st.HasCert {
			t.Fatalf("expected managed cert %q to be detected as HasCert=true, got %+v", st.ID, st)
		}
	}
}
