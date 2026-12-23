package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local-dns/internal/config"
)

func generateTestBundle(t *testing.T, cn string) *CertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	b, err := parseCertBundle(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEncodePKCS12(t *testing.T) {
	bundle := generateTestBundle(t, "test.local")
	p12, err := EncodePKCS12(bundle, "secret123")
	if err != nil {
		t.Fatalf("EncodePKCS12 failed: %v", err)
	}
	var parsed pfxStruct
	if _, err := asn1.Unmarshal(p12, &parsed); err != nil {
		t.Fatalf("ASN.1 unmarshal of PKCS#12 failed: %v", err)
	}
	if parsed.Version != 3 {
		t.Fatalf("expected PFX version 3, got %d", parsed.Version)
	}
	if len(parsed.MacData.Mac.Digest) != 32 {
		t.Fatalf("expected SHA-256 MAC digest, got %d bytes", len(parsed.MacData.Mac.Digest))
	}
}

func TestDeployWebhookTemplateAndHMAC(t *testing.T) {
	bundle := generateTestBundle(t, "hook.local")
	var gotBody []byte
	var gotSig string
	var gotCustom string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-LocalDNS-Signature")
		gotCustom = r.Header.Get("X-Custom-Test")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	target := config.CertDeployTarget{
		Type:            config.DeployTypeWebhook,
		URL:             srv.URL,
		WebhookSecret:   "my-hmac-secret",
		WebhookHeaders:  map[string]string{"X-Custom-Test": "ok"},
		WebhookTemplate: `{"domain":"{{subject}}","p12":"{{p12_base64}}"}`,
		P12Password:     "pw",
	}

	msg, err := deployWebhook(context.Background(), target, bundle)
	if err != nil {
		t.Fatalf("deployWebhook failed: %v", err)
	}
	if !strings.Contains(msg, "HTTP 200") {
		t.Fatalf("unexpected message: %s", msg)
	}
	if gotCustom != "ok" {
		t.Fatalf("expected custom header 'ok', got %q", gotCustom)
	}
	mac := hmac.New(sha256.New, []byte("my-hmac-secret"))
	mac.Write(gotBody)
	wantSig := "sha256=" + fmt.Sprintf("%x", mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC mismatch: want %s, got %s", wantSig, gotSig)
	}
	if !strings.Contains(string(gotBody), `"domain":"hook.local"`) {
		t.Fatalf("template not rendered properly: %s", string(gotBody))
	}
	if strings.Contains(string(gotBody), "{{p12_base64}}") {
		t.Fatalf("p12 placeholder was not replaced")
	}
}

func TestDeployQNAPAndPfSenseAndNPMAndPortainer(t *testing.T) {
	bundle := generateTestBundle(t, "lab.local")

	// QNAP mock
	qnap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/cgi-bin/authLogin.cgi") {
			_, _ = w.Write([]byte(`<QDocRoot><authPassed>1</authPassed><authSid>sid123</authSid></QDocRoot>`))
			return
		}
		if r.URL.Path == "/cgi-bin/sys/sysRequest.cgi" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer qnap.Close()
	if _, err := deployQNAP(context.Background(), config.CertDeployTarget{URL: qnap.URL, Username: "admin", Password: "pw"}, bundle); err != nil {
		t.Fatalf("deployQNAP failed: %v", err)
	}

	// pfSense mock
	pf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/system/certificates" {
			_, _ = w.Write([]byte(`{"data":[{"id":7,"descr":"LocalDNS"}]}`))
			return
		}
		if r.URL.Path == "/api/v2/system/certificate" && r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer pf.Close()
	if msg, err := deployPfSense(context.Background(), config.CertDeployTarget{URL: pf.URL, Password: "key", CertDesc: "LocalDNS"}, bundle); err != nil || !strings.Contains(msg, "aktualisiert") {
		t.Fatalf("deployPfSense failed: msg=%q err=%v", msg, err)
	}

	// NPM mock
	npm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/tokens":
			_, _ = w.Write([]byte(`{"token":"tok"}`))
		case r.URL.Path == "/api/nginx/certificates" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == "/api/nginx/certificates" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"id":42}`))
		case r.URL.Path == "/api/nginx/certificates/42/upload":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer npm.Close()
	if _, err := deployNPM(context.Background(), config.CertDeployTarget{URL: npm.URL, Username: "a@b.de", Password: "pw"}, bundle); err != nil {
		t.Fatalf("deployNPM failed: %v", err)
	}

	// Portainer mock
	port := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/upload/TLS/portainer" && r.Header.Get("X-API-Key") == "pk" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer port.Close()
	if _, err := deployPortainer(context.Background(), config.CertDeployTarget{URL: port.URL, Password: "pk"}, bundle); err != nil {
		t.Fatalf("deployPortainer failed: %v", err)
	}
}

func TestRecordDeployOutcomeRetryAndHistory(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.TLS.DeployTargets = []config.CertDeployTarget{{
			ID:         "t1",
			Name:       "Test",
			Type:       config.DeployTypeWebhook,
			URL:        "https://example.invalid",
			AutoDeploy: true,
		}}
		return nil
	})
	mgr := New(store)
	mgr.recordDeployOutcome("t1", "", "offline", "auto", true)
	t1 := store.Snapshot().TLS.DeployTargets[0]
	if t1.RetryCount != 1 || t1.NextRetryAt == "" {
		t.Fatalf("expected retry scheduled, got count=%d next=%q", t1.RetryCount, t1.NextRetryAt)
	}
	if len(t1.History) != 1 || t1.History[0].Success {
		t.Fatalf("expected 1 failed history entry, got %+v", t1.History)
	}

	mgr.recordDeployOutcome("t1", time.Now().UTC().Format(time.RFC3339), "ok", "retry", false)
	t1 = store.Snapshot().TLS.DeployTargets[0]
	if t1.RetryCount != 0 || t1.NextRetryAt != "" || t1.LastError != "" {
		t.Fatalf("expected retry cleared on success, got %+v", t1)
	}
	if len(t1.History) != 2 || !t1.History[0].Success {
		t.Fatalf("expected success entry at head of history, got %+v", t1.History)
	}
}
