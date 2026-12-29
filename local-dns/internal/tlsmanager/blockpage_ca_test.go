package tlsmanager

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"local-dns/internal/config"
)

func writeBlockpageTestCert(t *testing.T, dir, dnsName string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "primary.crt")
	keyPath = filepath.Join(dir, "primary.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestBlockpageCAAndLeafSigning(t *testing.T) {
	tmp := t.TempDir()
	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(tmp, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	primaryCert, primaryKey := writeBlockpageTestCert(t, certDir, "dns.local.test")

	if err := store.Update(func(c *config.Config) error {
		c.BlockMode = config.BlockModePage
		c.BlockPageHTTPSCA = true
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertDir = certDir
		c.TLS.Domain = "dns.local.test"
		c.TLS.CertFile = primaryCert
		c.TLS.KeyFile = primaryKey
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mgr := New(store)
	st, err := mgr.EnsureBlockpageCA()
	if err != nil {
		t.Fatalf("EnsureBlockpageCA: %v", err)
	}
	if !st.Exists || st.FingerprintSHA256 == "" {
		t.Fatalf("unexpected CA status: %+v", st)
	}

	// Reload from disk with a new Manager instance -> same fingerprint (persistence).
	mgr2 := New(store)
	st2 := mgr2.BlockpageCAStatus()
	if !st2.Exists || st2.FingerprintSHA256 != st.FingerprintSHA256 {
		t.Fatalf("expected persisted CA fingerprint %q, got %q", st.FingerprintSHA256, st2.FingerprintSHA256)
	}

	// Configured LocalDNS domain still receives its real primary certificate.
	ownCert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "dns.local.test"})
	if err != nil {
		t.Fatalf("GetCertificate(own): %v", err)
	}
	ownLeaf, err := x509.ParseCertificate(ownCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if ownLeaf.Subject.CommonName != "dns.local.test" {
		t.Fatalf("expected own cert CN dns.local.test, got %q", ownLeaf.Subject.CommonName)
	}

	// Foreign/blocked SNI receives a leaf cert signed by the local Blockpage Root-CA.
	leaf1, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "instagram.com"})
	if err != nil {
		t.Fatalf("GetCertificate(blocked): %v", err)
	}
	leaf2, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "instagram.com"})
	if err != nil {
		t.Fatalf("GetCertificate(blocked cached): %v", err)
	}
	if leaf1 != leaf2 {
		t.Fatal("expected cached leaf certificate to be reused")
	}

	caPEM, err := mgr.BlockpageCACertPEM()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	parsedLeaf, err := x509.ParseCertificate(leaf1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsedLeaf.Verify(x509.VerifyOptions{
		DNSName: "instagram.com",
		Roots:   pool,
	}); err != nil {
		t.Fatalf("leaf cert failed verification against Blockpage CA: %v", err)
	}
}
