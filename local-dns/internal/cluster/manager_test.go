package cluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/dyndns"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
)

func writeTestCertFiles(t *testing.T, dir string, dnsNames ...string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestMultiSitePullSyncScopesSiteLocalPreservationAndCertSync(t *testing.T) {
	secret, err := config.GenerateClusterSecret()
	if err != nil {
		t.Fatalf("GenerateClusterSecret: %v", err)
	}

	// --- Setup Primary (Standort A: 192.168.178.0/24) ---
	dirA := t.TempDir()
	certA, keyA := writeTestCertFiles(t, dirA, "*.example.de", "example.de")
	storeA, err := config.Load(filepath.Join(dirA, "config.json"))
	if err != nil {
		t.Fatalf("load primary config: %v", err)
	}
	_ = storeA.Update(func(c *config.Config) error {
		c.RouterAddr = "192.168.178.1:53"
		c.Blacklist = []string{"ads.global.test"}
		c.Groups = []config.Group{{ID: "kinder", Name: "Kinder", SafeSearch: true}}
		c.LocalRecords = []config.LocalRecord{{Domain: "nas.site-a.lan", Type: "A", Value: "192.168.178.50", TTL: 60}}
		c.RemoteDNS.BaseDomain = "example.de"
		c.RemoteDNS.DoTEnabled = true
		c.RemoteDNS.Clients = []config.RemoteDNSClient{{ID: "pixel", Name: "Pixel", Token: "abcd2345efgh6789jkmn", Enabled: true}}
		c.DynDNS.Domain = "site-a.example.de"
		c.TLS.Enabled = true
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertDir = filepath.Join(dirA, "certs")
		c.TLS.CertFile = certA
		c.TLS.KeyFile = keyA
		c.Cluster.Role = config.ClusterRolePrimary
		c.Cluster.NodeName = "Zuhause-Primary"
		c.Cluster.SiteLabel = "Standort A · 192.168.178.0/24"
		c.Cluster.SharedSecret = secret
		return nil
	})
	tlsA := tlsmanager.New(storeA)
	primaryMgr := New(storeA, tlsA, nil)

	primaryMux := http.NewServeMux()
	primaryMux.HandleFunc("GET /api/cluster/sync", primaryMgr.HandlePrimarySync)
	primaryHTTP := httptest.NewServer(primaryMux)
	defer primaryHTTP.Close()

	// --- Setup Secondary (Standort B: 192.168.10.0/24) ---
	dirB := t.TempDir()
	storeB, err := config.Load(filepath.Join(dirB, "config.json"))
	if err != nil {
		t.Fatalf("load secondary config: %v", err)
	}
	_ = storeB.Update(func(c *config.Config) error {
		c.RouterAddr = "192.168.10.1:53"
		c.DNSAddr = ":5353"
		c.LocalRecords = []config.LocalRecord{{Domain: "printer.site-b.lan", Type: "A", Value: "192.168.10.20", TTL: 60}}
		c.DynDNS.Domain = "site-b.example.de"
		c.TLS.Enabled = true
		c.TLS.CertDir = filepath.Join(dirB, "certs")
		c.Cluster.Role = config.ClusterRoleSecondary
		c.Cluster.NodeName = "Buero-Secondary"
		c.Cluster.SiteLabel = "Standort B · 192.168.10.0/24"
		c.Cluster.SharedSecret = secret
		c.Cluster.PrimaryURL = primaryHTTP.URL
		c.Cluster.Scopes = config.DefaultClusterScopes()
		c.Cluster.Scopes.SyncLocalRecords = false // keep site-local DNS records separate!
		c.Cluster.Scopes.SyncTLSCert = true
		return nil
	})
	tlsB := tlsmanager.New(storeB)
	secondaryMgr := New(storeB, tlsB, nil)

	// 1. First Pull syncs rules, groups, remote DNS tokens, and wildcard TLS certificate!
	rep, err := secondaryMgr.PullNow(context.Background())
	if err != nil {
		t.Fatalf("PullNow failed: %v", err)
	}
	if !rep.Changed || !rep.CertUpdated {
		t.Fatalf("expected Changed=true & CertUpdated=true, got %+v", rep)
	}

	snapB := storeB.Snapshot()
	if len(snapB.Blacklist) != 1 || snapB.Blacklist[0] != "ads.global.test" {
		t.Fatalf("expected synced blacklist, got %v", snapB.Blacklist)
	}
	if len(snapB.Groups) != 1 || snapB.Groups[0].ID != "kinder" {
		t.Fatalf("expected synced group, got %+v", snapB.Groups)
	}
	if len(snapB.RemoteDNS.Clients) != 1 || snapB.RemoteDNS.Clients[0].Token != "abcd2345efgh6789jkmn" {
		t.Fatalf("expected synced remote DNS client, got %+v", snapB.RemoteDNS.Clients)
	}
	// Verify site-local fields on Standort B were NOT overwritten!
	if snapB.RouterAddr != "192.168.10.1:53" || snapB.DNSAddr != ":5353" || snapB.DynDNS.Domain != "site-b.example.de" {
		t.Fatalf("site-local settings overwritten! router=%s dns=%s dyndns=%s", snapB.RouterAddr, snapB.DNSAddr, snapB.DynDNS.Domain)
	}
	if len(snapB.LocalRecords) != 1 || snapB.LocalRecords[0].Domain != "printer.site-b.lan" {
		t.Fatalf("site-local DNS records overwritten when SyncLocalRecords=false: %+v", snapB.LocalRecords)
	}
	// Verify wildcard TLS certificate was installed on Secondary!
	stB := tlsB.Status()
	if !stB.HasCert || len(stB.DNSNames) == 0 || stB.DNSNames[0] != "*.example.de" {
		t.Fatalf("expected synced wildcard cert on Secondary, got %+v", stB)
	}

	// 2. Second Pull with unchanged revision gets 304 Not Modified (Changed=false)
	rep2, err := secondaryMgr.PullNow(context.Background())
	if err != nil {
		t.Fatalf("second PullNow failed: %v", err)
	}
	if rep2.Changed {
		t.Fatalf("expected 304 Not Modified (Changed=false) on unchanged revision")
	}

	// 3. Primary tracks Standort B live as Online & InSync
	primStatus := primaryMgr.Status()
	if len(primStatus.Nodes) != 1 || !primStatus.Nodes[0].Online || !primStatus.Nodes[0].InSync || primStatus.Nodes[0].NodeName != "Buero-Secondary" {
		t.Fatalf("unexpected Primary tracked nodes: %+v", primStatus.Nodes)
	}

	// 4. Test immediate Push from Primary to Secondary
	secMux := http.NewServeMux()
	secMux.HandleFunc("POST /api/cluster/push", secondaryMgr.HandleSecondaryPush)
	secHTTP := httptest.NewServer(secMux)
	defer secHTTP.Close()

	_ = storeA.Update(func(c *config.Config) error {
		c.Blacklist = append(c.Blacklist, "pushed.tracker.test")
		c.Cluster.Peers = []config.ClusterPeerConfig{
			{ID: "buero", Name: "Buero-Secondary", URL: secHTTP.URL, Enabled: true},
		}
		return nil
	})
	pushRes := primaryMgr.PushAllNow(context.Background())
	if len(pushRes) != 1 || !pushRes[0].Success {
		t.Fatalf("expected PushAllNow success, got %+v", pushRes)
	}
	snapB = storeB.Snapshot()
	foundPushed := false
	for _, d := range snapB.Blacklist {
		if d == "pushed.tracker.test" {
			foundPushed = true
		}
	}
	if !foundPushed {
		t.Fatalf("pushed blacklist domain not found on Secondary: %v", snapB.Blacklist)
	}
}

func TestClusterHMACRejectsBadSecretAndReplayTimestamp(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRolePrimary
		c.Cluster.SharedSecret = "0123456789abcdef0123456789abcdef"
		return nil
	})
	mgr := New(store, nil, nil)

	// 1. Wrong secret -> 401
	reqBad := httptest.NewRequest(http.MethodGet, "/api/cluster/sync", nil)
	signRequest(reqBad, "wrong-secret-0000000000000000000", config.ClusterConfig{NodeID: "n1", NodeName: "Rogue"}, nil)
	recBad := httptest.NewRecorder()
	mgr.HandlePrimarySync(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad secret, got %d", recBad.Code)
	}

	// 2. Expired timestamp (> 5 min old) -> 401 replay protection
	reqOld := httptest.NewRequest(http.MethodGet, "/api/cluster/sync", nil)
	oldTS := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	reqOld.Header.Set("X-Cluster-Timestamp", oldTS)
	reqOld.Header.Set("X-Cluster-Signature", computeHMAC("0123456789abcdef0123456789abcdef", http.MethodGet, "/api/cluster/sync", oldTS, nil))
	recOld := httptest.NewRecorder()
	mgr.HandlePrimarySync(recOld, reqOld)
	if recOld.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed/expired timestamp, got %d", recOld.Code)
	}
}

func TestMultiSiteFailoverAndClusterStatsAggregation(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Mock external failover DNS endpoint (simulating Hetzner/Cloudflare/Custom API)
	var failoverHits int
	failoverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failoverHits++
		_, _ = w.Write([]byte("OK"))
	}))
	defer failoverSrv.Close()

	// Setup Secondary with Failover threshold=2 pointing to unreachable Primary URL first
	dirB := t.TempDir()
	storeB, _ := config.Load(filepath.Join(dirB, "config.json"))
	_ = storeB.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRoleSecondary
		c.Cluster.NodeName = "Site-B"
		c.Cluster.SharedSecret = secret
		c.Cluster.PrimaryURL = "http://127.0.0.1:1" // closed port
		c.Cluster.Failover = config.ClusterFailoverConfig{
			Enabled:            true,
			ThresholdFailures:  2,
			Provider:           "custom",
			Domain:             "home.example.de",
			CustomURL:          failoverSrv.URL + "/update?host={domain}&ip={ip}",
			UpdateIPv4:         true,
			FailbackOnRecovery: true,
		}
		return nil
	})
	qlB := querylog.New(20)
	qlB.Record(querylog.Entry{Domain: "ads.test", Status: querylog.StatusBlocked})
	qlB.Record(querylog.Entry{Domain: "ok.test", Status: querylog.StatusAllowed})

	dynB := dyndns.New(storeB, nil)
	dynB.SetIPv4DetectFunc(func(context.Context) (string, error) { return "198.51.100.22", nil })
	secMgr := New(storeB, nil, nil)
	secMgr.SetQueryLog(qlB)
	secMgr.SetDynDNS(dynB)

	// 1. Two consecutive failed Pulls to closed port trigger automatic Multi-Site DNS Failover!
	_, _ = secMgr.PullNow(context.Background())
	if failoverHits != 0 {
		t.Fatalf("failover triggered too early on 1st failure")
	}
	_, _ = secMgr.PullNow(context.Background())
	if failoverHits != 1 {
		t.Fatalf("expected automatic failover on 2nd failure, got hits=%d", failoverHits)
	}
	if !secMgr.Status().Failover.Active {
		t.Fatalf("expected Failover.Active=true after failover")
	}

	// Setup live Primary to test Auto-Failback + Multi-Site stats aggregation via X-Cluster-Stats header
	dirA := t.TempDir()
	storeA, _ := config.Load(filepath.Join(dirA, "config.json"))
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRolePrimary
		c.Cluster.NodeName = "Site-A"
		c.Cluster.SharedSecret = secret
		return nil
	})
	qlA := querylog.New(20)
	qlA.Record(querylog.Entry{Domain: "site-a.test", Status: querylog.StatusAllowed})
	primMgr := New(storeA, nil, nil)
	primMgr.SetQueryLog(qlA)

	primMux := http.NewServeMux()
	primMux.HandleFunc("GET /api/cluster/sync", primMgr.HandlePrimarySync)
	primHTTP := httptest.NewServer(primMux)
	defer primHTTP.Close()

	// 2. Point Secondary to live Primary and pull -> clears Failover + reports its 2 queries via X-Cluster-Stats!
	_ = storeB.Update(func(c *config.Config) error {
		c.Cluster.PrimaryURL = primHTTP.URL
		return nil
	})
	if _, err := secMgr.PullNow(context.Background()); err != nil {
		t.Fatalf("PullNow to live primary failed: %v", err)
	}
	if secMgr.Status().Failover.Active {
		t.Fatalf("expected Failover.Active=false after Primary recovered")
	}

	combined, sites := primMgr.ClusterDailyHistory(7)
	if combined.Total != 3 || combined.Blocked != 1 {
		t.Fatalf("expected combined Multi-Site total=3 blocked=1, got %+v", combined)
	}
	if len(sites) != 2 {
		t.Fatalf("expected 2 sites in breakdown, got %+v", sites)
	}
}

func TestClusterUpdateCascadeHMACAndCallback(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Secondary setup
	dirB := t.TempDir()
	storeB, _ := config.Load(filepath.Join(dirB, "config.json"))
	_ = storeB.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRoleSecondary
		c.Cluster.NodeID = "sec-b"
		c.Cluster.NodeName = "Site-B"
		c.Cluster.SharedSecret = secret
		return nil
	})
	secMgr := New(storeB, nil, nil)
	var triggeredVer string
	var triggerCount int
	secMgr.SetOnUpdateTrigger(func(_ context.Context, ver string) (string, error) {
		triggerCount++
		triggeredVer = ver
		return "Update auf " + ver + " angestoßen", nil
	})

	secMux := http.NewServeMux()
	secMux.HandleFunc("POST /api/cluster/update", secMgr.HandleSecondaryUpdate)
	secHTTP := httptest.NewServer(secMux)
	defer secHTTP.Close()

	// 1. Unsigned request is rejected with 401
	unauthReq, _ := http.NewRequest(http.MethodPost, secHTTP.URL+"/api/cluster/update", strings.NewReader(`{"version":"v1.34.0"}`))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unsigned request error: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unsigned /api/cluster/update, got %d", unauthResp.StatusCode)
	}
	if triggerCount != 0 {
		t.Fatalf("callback must not fire on unauthorized request")
	}

	// 2. Primary triggers sequential peer update via HMAC
	dirA := t.TempDir()
	storeA, _ := config.Load(filepath.Join(dirA, "config.json"))
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRolePrimary
		c.Cluster.NodeID = "prim-a"
		c.Cluster.NodeName = "Site-A"
		c.Cluster.SharedSecret = secret
		c.Cluster.Peers = []config.ClusterPeerConfig{
			{ID: "peer-b", Name: "Site-B", URL: secHTTP.URL, Enabled: true},
		}
		return nil
	})
	primMgr := New(storeA, nil, nil)
	results := primMgr.TriggerPeerUpdates(context.Background(), "v1.34.0")
	if len(results) != 1 || !results[0].Success {
		t.Fatalf("expected 1 successful peer update result, got %+v", results)
	}
	if triggerCount != 1 || triggeredVer != "v1.34.0" {
		t.Fatalf("expected callback once with v1.34.0, got count=%d ver=%q", triggerCount, triggeredVer)
	}
}

func TestClusterSyncNotifyScope(t *testing.T) {
	dirA := t.TempDir()
	storeA, _ := config.Load(filepath.Join(dirA, "config.json"))
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRolePrimary
		c.Notify = config.NotifyConfig{
			Enabled:        true,
			Provider:       "discord",
			DiscordWebhook: "https://discord.com/api/webhooks/123456/abcdef",
		}
		return nil
	})
	primMgr := New(storeA, nil, nil)
	bundle := primMgr.BuildBundle()

	dirB := t.TempDir()
	storeB, _ := config.Load(filepath.Join(dirB, "config.json"))
	_ = storeB.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRoleSecondary
		c.Cluster.Scopes.SyncNotify = false
		c.Notify = config.NotifyConfig{
			Enabled:  false,
			Provider: "ntfy",
		}
		return nil
	})
	secMgr := New(storeB, nil, nil)

	// 1. Default (SyncNotify=false): Secondary keeps local notify config
	if _, err := secMgr.ApplyBundle(bundle, "pull"); err != nil {
		t.Fatalf("ApplyBundle failed: %v", err)
	}
	if storeB.Snapshot().Notify.DiscordWebhook != "" {
		t.Fatalf("expected Discord webhook not to sync when SyncNotify=false")
	}

	// 2. Enabled on Primary (SyncNotify=true): Secondary receives Discord webhook from Primary
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Scopes.SyncNotify = true
		return nil
	})
	bundle = primMgr.BuildBundle()
	secMgr.ResetAppliedRevision()
	if _, err := secMgr.ApplyBundle(bundle, "pull"); err != nil {
		t.Fatalf("ApplyBundle with SyncNotify=true failed: %v", err)
	}
	got := storeB.Snapshot().Notify
	if !got.Enabled || got.Provider != "discord" || got.DiscordWebhook != "https://discord.com/api/webhooks/123456/abcdef" {
		t.Fatalf("unexpected synced Notify config: %+v", got)
	}
}

func TestClusterSyncHetznerDNSScope(t *testing.T) {
	dirA := t.TempDir()
	storeA, _ := config.Load(filepath.Join(dirA, "config.json"))
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRolePrimary
		c.HetznerDNS = config.HetznerDNSConfig{
			Mode:  "cloud",
			Token: "hetzner-test-token-123456",
		}
		return nil
	})
	primMgr := New(storeA, nil, nil)
	bundle := primMgr.BuildBundle()

	dirB := t.TempDir()
	storeB, _ := config.Load(filepath.Join(dirB, "config.json"))
	_ = storeB.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRoleSecondary
		c.Cluster.Scopes.SyncHetznerDNS = false
		c.HetznerDNS = config.HetznerDNSConfig{Mode: "legacy", Token: ""}
		return nil
	})
	secMgr := New(storeB, nil, nil)

	// 1. Default (SyncHetznerDNS=false): Secondary keeps local Hetzner config
	if _, err := secMgr.ApplyBundle(bundle, "pull"); err != nil {
		t.Fatalf("ApplyBundle failed: %v", err)
	}
	if storeB.Snapshot().HetznerDNS.Token != "" {
		t.Fatalf("expected Hetzner token not to sync when SyncHetznerDNS=false")
	}

	// 2. Enabled on Primary (SyncHetznerDNS=true): Secondary receives Mode & Token from Primary
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Scopes.SyncHetznerDNS = true
		return nil
	})
	bundle = primMgr.BuildBundle()
	secMgr.ResetAppliedRevision()
	if _, err := secMgr.ApplyBundle(bundle, "pull"); err != nil {
		t.Fatalf("ApplyBundle with SyncHetznerDNS=true failed: %v", err)
	}
	got := storeB.Snapshot().HetznerDNS
	if got.Mode != "cloud" || got.Token != "hetzner-test-token-123456" {
		t.Fatalf("unexpected synced HetznerDNS config: %+v", got)
	}
}

func TestClusterPauseSyncImmediateAndTempAllows(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	pauseUntil := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)
	tempExpiry := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)
	expiredTemp := time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339)
	bypassUntil := time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339)
	focusUntil := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)

	// Setup Secondary receiving push
	dirB := t.TempDir()
	storeB, err := config.Load(filepath.Join(dirB, "config.json"))
	if err != nil {
		t.Fatalf("load secondary: %v", err)
	}
	_ = storeB.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRoleSecondary
		c.Cluster.NodeName = "Push-Secondary"
		c.Cluster.SharedSecret = secret
		c.Cluster.PrimaryURL = "http://127.0.0.1:8080"
		c.Cluster.Scopes.SyncBlocklists = false // global PauseUntil must STILL sync!
		c.Cluster.Scopes.SyncGroups = true
		return nil
	})
	secMgr := New(storeB, nil, nil)
	secMux := http.NewServeMux()
	secMux.HandleFunc("POST /api/cluster/push", secMgr.HandleSecondaryPush)
	secHTTP := httptest.NewServer(secMux)
	defer secHTTP.Close()

	// Setup Primary with push peer + one pull-only online node
	dirA := t.TempDir()
	storeA, err := config.Load(filepath.Join(dirA, "config.json"))
	if err != nil {
		t.Fatalf("load primary: %v", err)
	}
	_ = storeA.Update(func(c *config.Config) error {
		c.Cluster.Role = config.ClusterRolePrimary
		c.Cluster.NodeName = "Primary-Node"
		c.Cluster.SharedSecret = secret
		c.Cluster.Scopes.SyncBlocklists = false
		c.Cluster.Scopes.SyncGroups = true
		c.PauseUntil = pauseUntil
		c.TempAllows = []config.TempAllowRule{
			{ID: "ta-active", Domain: "shop.example", ExpiresAt: tempExpiry},
			{ID: "ta-old", Domain: "old.example", ExpiresAt: expiredTemp},
		}
		c.Groups = []config.Group{{
			ID:          "kids",
			Name:        "Kinder",
			BypassUntil: bypassUntil,
			FocusUntil:  focusUntil,
			TimeBudgets: []config.GroupTimeBudget{{
				ID:           "tb-1",
				Name:         "YouTube",
				Services:     []string{"youtube"},
				DailyMinutes: 60,
				BonusDate:    "2026-12-28",
				BonusMinutes: 15,
				ResetAt:      pauseUntil,
				Enabled:      true,
			}},
		}}
		c.Cluster.Peers = []config.ClusterPeerConfig{
			{ID: "push-b", Name: "Push-Secondary", URL: secHTTP.URL, Enabled: true},
		}
		return nil
	})
	primMgr := New(storeA, nil, nil)
	primMgr.recordNodeHeartbeat("pull-only-1", "Pull-Branch", "Filiale", "10.20.30.40", AppVersion, "pull", "old", true, "", nil)

	sum := primMgr.PushImmediate(context.Background())
	if sum.PushedOK != 1 || sum.PushedFailed != 0 || sum.PullOnlyOnline != 1 {
		t.Fatalf("unexpected InstantPushSummary: %+v", sum)
	}

	snapB := storeB.Snapshot()
	if snapB.PauseUntil != pauseUntil {
		t.Fatalf("expected global PauseUntil synced even with SyncBlocklists=false: got %q want %q", snapB.PauseUntil, pauseUntil)
	}
	if len(snapB.TempAllows) != 1 || snapB.TempAllows[0].ID != "ta-active" {
		t.Fatalf("expected only active TempAllow synced, got %+v", snapB.TempAllows)
	}
	if len(snapB.Groups) != 1 || snapB.Groups[0].BypassUntil != bypassUntil || snapB.Groups[0].FocusUntil != focusUntil {
		t.Fatalf("expected group pause/focus synced, got %+v", snapB.Groups)
	}
	if len(snapB.Groups[0].TimeBudgets) != 1 || snapB.Groups[0].TimeBudgets[0].BonusMinutes != 15 || snapB.Groups[0].TimeBudgets[0].ResetAt != pauseUntil {
		t.Fatalf("expected group time budget synced with bonus/reset, got %+v", snapB.Groups[0].TimeBudgets)
	}
}
