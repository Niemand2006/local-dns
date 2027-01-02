package dyndns

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"local-dns/internal/config"
)

func TestExecuteMultiIPUpdateHetznerAndCloudflare(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	u := New(store, nil)

	// 1. Hetzner Cloud DNS mock: expects both IPs in set_records, then 1 IP on failover.
	var hMu sync.Mutex
	var hCalls [][]string
	hSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			vals := make([]string, 0, len(body.Records))
			for _, rec := range body.Records {
				vals = append(vals, rec.Value)
			}
			hMu.Lock()
			hCalls = append(hCalls, vals)
			hMu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hSrv.Close()

	// 2. Cloudflare mock: maintains stateful record list, creates missing, deletes stale.
	var cfMu sync.Mutex
	type cfRec struct {
		ID      string `json:"id"`
		Content string `json:"content"`
	}
	cfRecords := []cfRec{}
	cfNextID := 1
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfMu.Lock()
		defer cfMu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"z1"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": cfRecords})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			var body struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := "r" + string(rune('0'+cfNextID))
			cfNextID++
			cfRecords = append(cfRecords, cfRec{ID: id, Content: body.Content})
			_, _ = io.WriteString(w, `{"success":true}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records/"):
			delID := strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records/")
			next := make([]cfRec, 0, len(cfRecords))
			for _, rec := range cfRecords {
				if rec.ID != delID {
					next = append(next, rec)
				}
			}
			cfRecords = next
			_, _ = io.WriteString(w, `{"success":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfSrv.Close()

	u.SetAPIBaseURLs(hSrv.URL, cfSrv.URL)

	// Test Hetzner Cloud: 2 IPs -> 1 IP.
	hCfg := config.DynDNSConfig{Provider: "hetzner-cloud", Domain: "dns.example.de", Token: "tok", UpdateIPv4: true}
	if _, err := u.ExecuteMultiIPUpdate(context.Background(), hCfg, []string{"203.0.113.10", "198.51.100.20", "198.51.100.20", "127.0.0.1"}, nil); err != nil {
		t.Fatalf("hetzner multi-ip 2 IPs failed: %v", err)
	}
	if _, err := u.ExecuteMultiIPUpdate(context.Background(), hCfg, []string{"198.51.100.20"}, nil); err != nil {
		t.Fatalf("hetzner multi-ip 1 IP failed: %v", err)
	}
	hMu.Lock()
	if len(hCalls) != 2 || strings.Join(hCalls[0], ",") != "198.51.100.20,203.0.113.10" || strings.Join(hCalls[1], ",") != "198.51.100.20" {
		hMu.Unlock()
		t.Fatalf("unexpected hetzner calls: %+v", hCalls)
	}
	hMu.Unlock()

	// Test Cloudflare: create 2 -> idempotent re-run keeps 2 -> failover leaves 1.
	cfCfg := config.DynDNSConfig{Provider: "cloudflare", Domain: "dns.example.de", Token: "tok", UpdateIPv4: true}
	if _, err := u.ExecuteMultiIPUpdate(context.Background(), cfCfg, []string{"203.0.113.10", "198.51.100.20"}, nil); err != nil {
		t.Fatalf("cloudflare create 2 failed: %v", err)
	}
	if _, err := u.ExecuteMultiIPUpdate(context.Background(), cfCfg, []string{"203.0.113.10", "198.51.100.20"}, nil); err != nil {
		t.Fatalf("cloudflare idempotent 2 failed: %v", err)
	}
	cfMu.Lock()
	if len(cfRecords) != 2 {
		cfMu.Unlock()
		t.Fatalf("expected 2 cloudflare records, got %+v", cfRecords)
	}
	cfMu.Unlock()

	if _, err := u.ExecuteMultiIPUpdate(context.Background(), cfCfg, []string{"198.51.100.20"}, nil); err != nil {
		t.Fatalf("cloudflare shrink to 1 failed: %v", err)
	}
	cfMu.Lock()
	defer cfMu.Unlock()
	if len(cfRecords) != 1 || cfRecords[0].Content != "198.51.100.20" {
		t.Fatalf("expected single remaining cloudflare record 198.51.100.20, got %+v", cfRecords)
	}

	// Unsupported provider rejected.
	if _, err := u.ExecuteMultiIPUpdate(context.Background(), config.DynDNSConfig{Provider: "duckdns", Domain: "test.duckdns.org", Token: "t", UpdateIPv4: true}, []string{"203.0.113.10"}, nil); err == nil {
		t.Fatalf("expected error for unsupported Multi-IP provider duckdns")
	}
}
