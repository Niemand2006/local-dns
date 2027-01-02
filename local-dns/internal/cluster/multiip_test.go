package cluster

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"local-dns/internal/config"
	"local-dns/internal/dyndns"
	"local-dns/internal/tlsmanager"
)

func TestClusterMultiIPActiveActiveFailoverAndRecovery(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"

	var dnsMu sync.Mutex
	var published [][]string
	hetznerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones"):
			_, _ = io.WriteString(w, `{"zones":[{"name":"example.de"}]}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/set_records"):
			var body struct {
				Records []struct {
					Value string `json:"value"`
				} `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			var vals []string
			for _, rec := range body.Records {
				vals = append(vals, rec.Value)
			}
			dnsMu.Lock()
			published = append(published, vals)
			dnsMu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hetznerSrv.Close()

	// Primary setup with public IP 203.0.113.10
	pStore, err := config.Load(filepath.Join(t.TempDir(), "primary.json"))
	if err != nil {
		t.Fatalf("load primary config: %v", err)
	}
	_ = pStore.Update(func(c *config.Config) error {
		c.Cluster = config.ClusterConfig{
			Role:         config.ClusterRolePrimary,
			NodeID:       "prim-1",
			NodeName:     "Primary-Home",
			SharedSecret: secret,
			Scopes:       config.DefaultClusterScopes(),
		}
		c.DynDNS.LastIPv4 = "203.0.113.10"
		return nil
	})
	pTLS := tlsmanager.New(pStore)
	pMgr := New(pStore, pTLS, nil)

	var primDown atomic.Bool
	primSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if primDown.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		pMgr.HandlePrimarySync(w, r)
	}))
	defer primSrv.Close()

	// Secondary setup with public IP 198.51.100.20 + Multi-IP Active-Active enabled
	sStore, err := config.Load(filepath.Join(t.TempDir(), "secondary.json"))
	if err != nil {
		t.Fatalf("load secondary config: %v", err)
	}
	_ = sStore.Update(func(c *config.Config) error {
		c.Cluster = config.ClusterConfig{
			Role:         config.ClusterRoleSecondary,
			NodeID:       "sec-1",
			NodeName:     "Secondary-OPN",
			PrimaryURL:   primSrv.URL,
			SharedSecret: secret,
			Failover: config.ClusterFailoverConfig{
				Enabled:           true,
				MultiIPActive:     true,
				ThresholdFailures: 2,
				Provider:          "hetzner-cloud",
				Domain:            "dns.example.de",
				Token:             "test-token",
				UpdateIPv4:        true,
			},
		}
		return nil
	})
	sDyn := dyndns.New(sStore, nil)
	sDyn.SetIPv4DetectFunc(func(ctx context.Context) (string, error) { return "198.51.100.20", nil })
	sDyn.SetAPIBaseURLs(hetznerSrv.URL, "")
	sMgr := New(sStore, tlsmanager.New(sStore), nil)
	sMgr.SetDynDNS(sDyn)

	// 1. Initial PullNow -> publishes BOTH public IPs.
	if _, err := sMgr.PullNow(context.Background()); err != nil {
		t.Fatalf("initial PullNow failed: %v", err)
	}
	dnsMu.Lock()
	if len(published) != 1 || strings.Join(published[0], ",") != "198.51.100.20,203.0.113.10" {
		dnsMu.Unlock()
		t.Fatalf("expected initial Multi-IP [198.51.100.20,203.0.113.10], got %+v", published)
	}
	dnsMu.Unlock()

	// 2. Second PullNow with unchanged IPs -> idempotent (no extra DNS API call).
	if _, err := sMgr.PullNow(context.Background()); err != nil {
		t.Fatalf("second PullNow failed: %v", err)
	}
	dnsMu.Lock()
	if len(published) != 1 {
		dnsMu.Unlock()
		t.Fatalf("expected idempotent PullNow to skip redundant DNS update, got %d calls: %+v", len(published), published)
	}
	dnsMu.Unlock()

	// 3. Primary goes unreachable twice -> triggers failover publishing ONLY Secondary IP.
	primDown.Store(true)
	_, _ = sMgr.PullNow(context.Background())
	_, _ = sMgr.PullNow(context.Background())
	dnsMu.Lock()
	if len(published) != 2 || strings.Join(published[1], ",") != "198.51.100.20" {
		dnsMu.Unlock()
		t.Fatalf("expected failover to publish only 198.51.100.20, got %+v", published)
	}
	dnsMu.Unlock()

	// 4. Primary recovers -> restores BOTH IPs automatically.
	primDown.Store(false)
	if _, err := sMgr.PullNow(context.Background()); err != nil {
		t.Fatalf("recovery PullNow failed: %v", err)
	}
	dnsMu.Lock()
	defer dnsMu.Unlock()
	if len(published) != 3 || strings.Join(published[2], ",") != "198.51.100.20,203.0.113.10" {
		t.Fatalf("expected recovery to restore both IPs, got %+v", published)
	}
}
