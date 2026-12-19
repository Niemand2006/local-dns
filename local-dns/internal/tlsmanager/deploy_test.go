package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local-dns/internal/config"
)

func generateTestCertChainFiles(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()

	// Root/Intermediate CA
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}

	// Leaf cert
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "home.example.org"},
		DNSNames:     []string{"home.example.org", "fritz.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	certPath = filepath.Join(dir, "fullchain.pem")
	keyPath = filepath.Join(dir, "privkey.pem")

	fullChain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, fullChain, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestSolveFritzChallengePBKDF2AndMD5(t *testing.T) {
	// PBKDF2 v2 format
	ch := "2$100$0102030405060708$50$aabbccdd11223344"
	resp, err := solveFritzChallenge(ch, "geheim123")
	if err != nil {
		t.Fatalf("solveFritzChallenge PBKDF2 failed: %v", err)
	}
	parts := strings.Split(resp, "$")
	if len(parts) != 2 || parts[0] != "aabbccdd11223344" || len(parts[1]) != 64 {
		t.Fatalf("unexpected PBKDF2 response format: %q", resp)
	}

	// Legacy MD5 format (known AVM test vector: challenge=1234567z, password=äbc -> 1234567z-9e224a41eeefa284df7bb0f26c2913e2)
	md5Resp, err := solveFritzChallenge("1234567z", "äbc")
	if err != nil {
		t.Fatalf("solveFritzChallenge MD5 failed: %v", err)
	}
	if md5Resp != "1234567z-9e224a41eeefa284df7bb0f26c2913e2" {
		t.Fatalf("unexpected AVM MD5 vector result: got %q", md5Resp)
	}
}

func TestDeployToFritzBoxAndSynology(t *testing.T) {
	tmp := t.TempDir()
	certPath, keyPath := generateTestCertChainFiles(t, tmp)

	// --- Mock FRITZ!Box Server ---
	var fritzUploaded atomic.Bool
	var fritzLoggedOut atomic.Bool
	const expectedChallenge = "2$10$01020304$10$aabbccdd"
	expectedResp, _ := solveFritzChallenge(expectedChallenge, "fritzpass")

	fritzMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login_sid.lua":
			if r.URL.Query().Get("logout") == "1" {
				fritzLoggedOut.Store(true)
				_, _ = w.Write([]byte(`<SessionInfo><SID>0000000000000000</SID></SessionInfo>`))
				return
			}
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`<SessionInfo><SID>0000000000000000</SID><Challenge>` + expectedChallenge + `</Challenge><BlockTime>0</BlockTime></SessionInfo>`))
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") == "fritzuser" && r.FormValue("response") == expectedResp {
				_, _ = w.Write([]byte(`<SessionInfo><SID>1234567890abcdef</SID><BlockTime>0</BlockTime></SessionInfo>`))
				return
			}
			_, _ = w.Write([]byte(`<SessionInfo><SID>0000000000000000</SID><BlockTime>1</BlockTime></SessionInfo>`))

		case "/cgi-bin/firmwarecfg":
			if err := r.ParseMultipartForm(4 << 20); err != nil {
				t.Errorf("fritz multipart parse: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.FormValue("sid") != "1234567890abcdef" {
				t.Errorf("unexpected fritz sid: %q", r.FormValue("sid"))
			}
			file, _, err := r.FormFile("BoxCertImportFile")
			if err != nil {
				t.Errorf("missing BoxCertImportFile: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			data, _ := io.ReadAll(file)
			file.Close()
			if !strings.Contains(string(data), "PRIVATE KEY") || !strings.Contains(string(data), "BEGIN CERTIFICATE") {
				t.Errorf("BoxCertImportFile missing key or cert")
			}
			fritzUploaded.Store(true)
			_, _ = w.Write([]byte(`<html><body>Das Zertifikat wurde erfolgreich importiert.</body></html>`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fritzMock.Close()

	// --- Mock Synology DSM 7 Server ---
	var synoUploaded atomic.Bool
	var synoMatchedExistingID atomic.Bool
	var synoLoggedOut atomic.Bool

	synoMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/webapi/entry.cgi" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ct := r.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "multipart/form-data") {
			if err := r.ParseMultipartForm(4 << 20); err != nil {
				t.Errorf("syno multipart parse: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Header.Get("X-SYNO-TOKEN") != "tok-abc" {
				t.Errorf("missing X-SYNO-TOKEN header on import")
			}
			if r.FormValue("id") == "cert-existing-42" {
				synoMatchedExistingID.Store(true)
			}
			if r.FormValue("as_default") != "true" {
				t.Errorf("expected as_default=true, got %q", r.FormValue("as_default"))
			}
			for _, field := range []string{"key", "cert", "inter_cert"} {
				f, _, err := r.FormFile(field)
				if err != nil {
					t.Errorf("missing multipart field %q: %v", field, err)
					continue
				}
				f.Close()
			}
			synoUploaded.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"id": "cert-existing-42"}})
			return
		}

		_ = r.ParseForm()
		api := r.FormValue("api")
		method := r.FormValue("method")
		switch {
		case api == "SYNO.API.Auth" && method == "login":
			if r.FormValue("account") == "nasadmin" && r.FormValue("passwd") == "naspass" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"data":    map[string]any{"sid": "syno-sid-99", "synotoken": "tok-abc"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": map[string]any{"code": 400}})
		case api == "SYNO.API.Auth" && method == "logout":
			synoLoggedOut.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case api == "SYNO.Core.Certificate.CRT" && method == "list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"certificates": []map[string]any{
						{"id": "cert-other", "desc": "OtherCert", "is_default": false},
						{"id": "cert-existing-42", "desc": "LocalDNS-Homelab", "is_default": true},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer synoMock.Close()

	// Configure Store & TLSManager with Manual cert + both deploy targets
	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	err = store.Update(func(c *config.Config) error {
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertFile = certPath
		c.TLS.KeyFile = keyPath
		c.TLS.DeployTargets = []config.CertDeployTarget{
			{
				ID:                 "my-fritzbox",
				Name:               "FRITZ!Box 7590",
				Type:               config.DeployTypeFritzBox,
				URL:                fritzMock.URL,
				Username:           "fritzuser",
				Password:           "fritzpass",
				InsecureSkipVerify: true,
				AutoDeploy:         true,
			},
			{
				ID:                 "my-nas",
				Name:               "Synology DS920+",
				Type:               config.DeployTypeSynology,
				URL:                synoMock.URL,
				Username:           "nasadmin",
				Password:           "naspass",
				CertDesc:           "LocalDNS-Homelab",
				SetAsDefault:       true,
				InsecureSkipVerify: true,
				AutoDeploy:         true,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := New(store)

	// 1. Deploy to FRITZ!Box
	resFritz, err := mgr.DeployToTarget(context.Background(), "my-fritzbox")
	if err != nil || !resFritz.Success {
		t.Fatalf("FRITZ!Box deploy failed: err=%v res=%+v", err, resFritz)
	}
	if !fritzUploaded.Load() || !fritzLoggedOut.Load() {
		t.Fatalf("expected fritz upload (%v) and logout (%v)", fritzUploaded.Load(), fritzLoggedOut.Load())
	}

	// 2. Deploy to Synology NAS (must detect existing ID for in-place update!)
	resSyno, err := mgr.DeployToTarget(context.Background(), "my-nas")
	if err != nil || !resSyno.Success {
		t.Fatalf("Synology deploy failed: err=%v res=%+v", err, resSyno)
	}
	if !synoUploaded.Load() || !synoMatchedExistingID.Load() || !synoLoggedOut.Load() {
		t.Fatalf("expected syno upload (%v), in-place id match (%v), and logout (%v)", synoUploaded.Load(), synoMatchedExistingID.Load(), synoLoggedOut.Load())
	}

	// 3. Verify LastDeployed persisted and LastError is empty
	snap := store.Snapshot().TLS.DeployTargets
	for _, tgt := range snap {
		if tgt.LastDeployed == "" || tgt.LastError != "" {
			t.Errorf("unexpected persisted state for %s: LastDeployed=%q LastError=%q", tgt.ID, tgt.LastDeployed, tgt.LastError)
		}
	}
}

func TestDeployToProxmoxTrueNASAndWebhook(t *testing.T) {
	tmp := t.TempDir()
	certPath, keyPath := generateTestCertChainFiles(t, tmp)

	// 1. Mock Proxmox VE API (API-Token auth + auto node discovery + /certificates/custom)
	var pveUploaded atomic.Bool
	pveMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=root@pam!localdns=secret-uuid-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api2/json/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"node": "pve01"}}})
		case "/api2/json/nodes/pve01/certificates/custom":
			_ = r.ParseForm()
			if !strings.Contains(r.FormValue("certificates"), "BEGIN CERTIFICATE") || !strings.Contains(r.FormValue("key"), "PRIVATE KEY") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.FormValue("force") != "1" || r.FormValue("restart") != "1" {
				t.Errorf("expected force=1&restart=1, got force=%q restart=%q", r.FormValue("force"), r.FormValue("restart"))
			}
			pveUploaded.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"subject": "home.example.org"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer pveMock.Close()

	// 2. Mock TrueNAS SCALE API (Bearer API key + /api/v2.0/certificate + ui_certificate + ui_restart)
	var tnImported, tnAssigned, tnRestarted atomic.Bool
	tnMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tn-api-key-xyz" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2.0/certificate":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["create_type"] != "CERTIFICATE_CREATE_IMPORTED" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tnImported.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "name": body["name"]})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v2.0/system/general":
			var body map[string]int
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["ui_certificate"] == 7 {
				tnAssigned.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ui_certificate": 7})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2.0/system/general/ui_restart":
			tnRestarted.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tnMock.Close()

	// 3. Mock Custom Webhook
	var whReceived atomic.Bool
	whMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer wh-token-555" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["subject"] == "home.example.org" && strings.Contains(body["fullchain_pem"], "BEGIN CERTIFICATE") && strings.Contains(body["key_pem"], "PRIVATE KEY") {
			whReceived.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whMock.Close()

	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertFile = certPath
		c.TLS.KeyFile = keyPath
		c.TLS.DeployTargets = []config.CertDeployTarget{
			{
				ID:                 "pve",
				Name:               "Proxmox VE",
				Type:               config.DeployTypeProxmox,
				URL:                pveMock.URL,
				Username:           "root@pam!localdns",
				Password:           "secret-uuid-123",
				InsecureSkipVerify: true,
			},
			{
				ID:                 "truenas",
				Name:               "TrueNAS SCALE",
				Type:               config.DeployTypeTrueNAS,
				URL:                tnMock.URL,
				Password:           "tn-api-key-xyz",
				CertDesc:           "localdns",
				SetAsDefault:       true,
				InsecureSkipVerify: true,
			},
			{
				ID:       "hook",
				Name:     "Unraid Hook",
				Type:     config.DeployTypeWebhook,
				URL:      whMock.URL,
				Password: "wh-token-555",
			},
		}
		return nil
	})

	mgr := New(store)

	if res, err := mgr.DeployToTarget(context.Background(), "pve"); err != nil || !res.Success || !pveUploaded.Load() {
		t.Fatalf("Proxmox deploy failed: err=%v res=%+v uploaded=%v", err, res, pveUploaded.Load())
	}
	if res, err := mgr.DeployToTarget(context.Background(), "truenas"); err != nil || !res.Success || !tnImported.Load() || !tnAssigned.Load() || !tnRestarted.Load() {
		t.Fatalf("TrueNAS deploy failed: err=%v res=%+v imp=%v ass=%v rst=%v", err, res, tnImported.Load(), tnAssigned.Load(), tnRestarted.Load())
	}
	if res, err := mgr.DeployToTarget(context.Background(), "hook"); err != nil || !res.Success || !whReceived.Load() {
		t.Fatalf("Webhook deploy failed: err=%v res=%+v recv=%v", err, res, whReceived.Load())
	}
}

func TestWildcardTLSValidationAndSANDeduplication(t *testing.T) {
	// 1. Wildcard must be rejected for HTTP-01, allowed for DNS-01
	httpCfg := config.TLSConfig{
		Enabled: true,
		Mode:    config.TLSModeHTTP01,
		Domain:  "*.example.org",
	}
	if err := config.ValidateTLSConfig(&httpCfg); err == nil {
		t.Fatalf("expected HTTP-01 wildcard config to be rejected")
	}

	dnsCfg := config.TLSConfig{
		Enabled:      true,
		Mode:         config.TLSModeDNS01,
		Domain:       "example.org",
		ExtraDomains: []string{"*.example.org", "*.lab.example.org"},
		DNSProvider:  "hetzner-cloud",
		DNSToken:     "tok-123",
	}
	if err := config.ValidateTLSConfig(&dnsCfg); err != nil {
		t.Fatalf("expected DNS-01 wildcard config to be valid, got: %v", err)
	}

	// 2. collectTLSDomains deduplicates 1-level subdomains covered by *.example.org,
	// while keeping apex (example.org) and 2-level subdomains not covered by *.example.org!
	full := config.DefaultConfig()
	dnsCfg.ExtraDomains = []string{
		"*.example.org",
		"*.lab.example.org",
		"ha.example.org",
		"nas.example.org",
		"app.lab.example.org",
		"blog.other.net",
	}
	full.TLS = dnsCfg

	got := collectTLSDomains(full)
	want := map[string]bool{
		"example.org":       true,
		"*.example.org":     true,
		"*.lab.example.org": true,
		"blog.other.net":    true,
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d deduplicated SAN domains, got %d (%v)", len(want), len(got), got)
	}
	for _, d := range got {
		if !want[d] {
			t.Errorf("unexpected domain in SAN list: %q (full=%v)", d, got)
		}
	}
}

func TestDeployOPNsenseAddAndInPlaceUpdate(t *testing.T) {
	var storedUUID string
	var addCount, setCount, reconfCount, caddyReloadCount int

	opnSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "opn-api-key" || pass != "opn-api-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/trust/cert/search":
			if storedUUID == "" {
				_, _ = w.Write([]byte(`{"rows":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"rows":[{"uuid":"` + storedUUID + `","descr":"LocalDNS-Wildcard"}]}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/api/trust/cert/add":
			var body map[string]map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if body["cert"]["action"] != "import" || !strings.Contains(body["cert"]["crt_payload"], "BEGIN CERTIFICATE") || !strings.Contains(body["cert"]["prv_payload"], "BEGIN") {
				http.Error(w, "invalid cert payload", http.StatusBadRequest)
				return
			}
			addCount++
			storedUUID = "11111111-2222-3333-4444-555555555555"
			_, _ = w.Write([]byte(`{"result":"saved","uuid":"` + storedUUID + `"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/trust/cert/set/11111111-2222-3333-4444-555555555555":
			setCount++
			_, _ = w.Write([]byte(`{"result":"saved"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/trust/settings/reconfigure":
			reconfCount++
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/caddy/service/reconfigure":
			caddyReloadCount++
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer opnSrv.Close()

	certFile, keyFile := generateTestCertChainFiles(t, t.TempDir())
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertFile = certFile
		c.TLS.KeyFile = keyFile
		c.TLS.DeployTargets = []config.CertDeployTarget{
			{
				ID:                 "opn-1",
				Name:               "OPNsense",
				Type:               config.DeployTypeOPNsense,
				URL:                opnSrv.URL,
				Username:           "opn-api-key",
				Password:           "opn-api-secret",
				CertDesc:           "LocalDNS-Wildcard",
				SetAsDefault:       true, // triggers automatic Caddy reload on OPNsense
				InsecureSkipVerify: true,
				AutoDeploy:         true,
			},
		}
		return nil
	})

	mgr := New(store)
	// First run: imports new certificate (/add) + reloads Caddy
	res1, err := mgr.DeployToTarget(context.Background(), "opn-1")
	if err != nil || !res1.Success || addCount != 1 || setCount != 0 || reconfCount != 1 || caddyReloadCount != 1 {
		t.Fatalf("first OPNsense deploy failed: err=%v res=%+v add=%d set=%d reconf=%d caddy=%d", err, res1, addCount, setCount, reconfCount, caddyReloadCount)
	}
	// Second run: updates existing certificate in-place (/set/{uuid}) + reloads Caddy
	res2, err := mgr.DeployToTarget(context.Background(), "opn-1")
	if err != nil || !res2.Success || addCount != 1 || setCount != 1 || reconfCount != 2 || caddyReloadCount != 2 || !strings.Contains(res2.Message, "Caddy neu geladen") {
		t.Fatalf("second OPNsense deploy (in-place) failed: err=%v res=%+v add=%d set=%d reconf=%d caddy=%d", err, res2, addCount, setCount, reconfCount, caddyReloadCount)
	}
}
