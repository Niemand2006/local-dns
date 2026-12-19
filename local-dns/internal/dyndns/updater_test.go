package dyndns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"local-dns/internal/config"
)

func newTestUpdater(t *testing.T, ipv4, ipv6 string) (*Updater, *config.Store) {
	t.Helper()
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	u := New(store, nil)
	u.ipv4DetectFn = func(context.Context) (string, error) { return ipv4, nil }
	u.ipv6DetectFn = func(context.Context) (string, error) { return ipv6, nil }
	return u, store
}

func TestDynDNSIPv64AndSkipUnchanged(t *testing.T) {
	var hits atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		q := r.URL.Query()
		if q.Get("domain") != "home.ipv64.net" || q.Get("ip") != "203.0.113.42" || q.Get("key") != "secret-key" {
			http.Error(w, "bad params", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("good 203.0.113.42"))
	}))
	defer mock.Close()

	u, store := newTestUpdater(t, "203.0.113.42", "")
	u.ipv64BaseURL = mock.URL

	_ = store.Update(func(c *config.Config) error {
		c.DynDNS = config.DynDNSConfig{
			Enabled:    true,
			Provider:   "ipv64",
			Domain:     "home.ipv64.net",
			Token:      "secret-key",
			UpdateIPv4: true,
		}
		return nil
	})

	// First run updates IPv64
	rec, err := u.RunCheck(context.Background(), false)
	if err != nil || !rec.Success {
		t.Fatalf("expected IPv64 success, got err=%v rec=%+v", err, rec)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit, got %d", hits.Load())
	}

	// Second non-forced run with unchanged IP skips provider call
	rec2, err := u.RunCheck(context.Background(), false)
	if err != nil || !rec2.Success {
		t.Fatalf("expected skip success, got err=%v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected unchanged IP to skip HTTP call, got %d hits", hits.Load())
	}

	// Forced run calls provider again
	if _, err := u.RunCheck(context.Background(), true); err != nil {
		t.Fatalf("expected forced run success, got %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 hits after forced run, got %d", hits.Load())
	}
}

func TestDynDNSHetznerCloudAndCloudflareAndCustom(t *testing.T) {
	// 1. Hetzner Cloud Console DNS mock
	var hetznerUpdated atomic.Bool
	hetznerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hcloud-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zones": []map[string]any{{"id": 99, "name": "example.de"}},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rrsets/dns/A/actions/set_records"):
			hetznerUpdated.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"action":{"id":1}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer hetznerSrv.Close()

	u, store := newTestUpdater(t, "198.51.100.77", "")
	u.hetznerBaseURL = hetznerSrv.URL
	_ = store.Update(func(c *config.Config) error {
		c.DynDNS = config.DynDNSConfig{
			Enabled:    true,
			Provider:   "hetzner-cloud",
			Domain:     "dns.example.de",
			Token:      "hcloud-tok",
			UpdateIPv4: true,
		}
		return nil
	})
	if rec, err := u.RunCheck(context.Background(), true); err != nil || !rec.Success || !hetznerUpdated.Load() {
		t.Fatalf("hetzner-cloud update failed: err=%v rec=%+v updated=%v", err, rec, hetznerUpdated.Load())
	}

	// 2. Cloudflare DNS mock
	var cfUpdated atomic.Bool
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z123", "name": "example.de"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z123/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "r456", "type": "A", "name": "home.example.de"}},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/zones/z123/dns_records/r456":
			cfUpdated.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cfSrv.Close()

	u.cloudflareBaseURL = cfSrv.URL
	_ = store.Update(func(c *config.Config) error {
		c.DynDNS = config.DynDNSConfig{
			Enabled:    true,
			Provider:   "cloudflare",
			Domain:     "home.example.de",
			Token:      "cf-tok",
			UpdateIPv4: true,
		}
		return nil
	})
	if rec, err := u.RunCheck(context.Background(), true); err != nil || !rec.Success || !cfUpdated.Load() {
		t.Fatalf("cloudflare update failed: err=%v rec=%+v updated=%v", err, rec, cfUpdated.Load())
	}

	// 3. DuckDNS mock
	var duckHit atomic.Bool
	duckSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domains") == "myhome" && r.URL.Query().Get("token") == "duck-tok" && r.URL.Query().Get("ip") == "198.51.100.77" {
			duckHit.Store(true)
			_, _ = w.Write([]byte("OK"))
			return
		}
		http.Error(w, "KO", http.StatusBadRequest)
	}))
	defer duckSrv.Close()

	u.duckDNSBaseURL = duckSrv.URL
	_ = store.Update(func(c *config.Config) error {
		c.DynDNS = config.DynDNSConfig{
			Enabled:    true,
			Provider:   "duckdns",
			Domain:     "myhome.duckdns.org",
			Token:      "duck-tok",
			UpdateIPv4: true,
		}
		return nil
	})
	if rec, err := u.RunCheck(context.Background(), true); err != nil || !rec.Success || !duckHit.Load() {
		t.Fatalf("duckdns update failed: err=%v rec=%+v", err, rec)
	}

	// 4. Custom URL placeholder replacement
	var customGot string
	customSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		customGot = r.URL.RawQuery
		_, _ = w.Write([]byte("OK"))
	}))
	defer customSrv.Close()

	_ = store.Update(func(c *config.Config) error {
		c.DynDNS = config.DynDNSConfig{
			Enabled:    true,
			Provider:   "custom",
			Domain:     "custom.example.de",
			CustomURL:  customSrv.URL + "/update?host={domain}&ip={ip}",
			UpdateIPv4: true,
		}
		return nil
	})
	if rec, err := u.RunCheck(context.Background(), true); err != nil || !rec.Success {
		t.Fatalf("custom dyndns failed: err=%v rec=%+v", err, rec)
	}
	if !strings.Contains(customGot, "host=custom.example.de") || !strings.Contains(customGot, "ip=198.51.100.77") {
		t.Fatalf("unexpected custom query: %q", customGot)
	}
}
