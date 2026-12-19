package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"local-dns/internal/config"
)

func TestParseIPListIPv4IPv6AndComments(t *testing.T) {
	sample := `
# IPv64 / FireHOL / Spamhaus sample
185.220.101.1
185.220.101.0/24
1.10.16.0/20 ; SBL256894
2001:db8:bad::/48 # IPv6 attacker range
2001:db8:dead::1/128
::ffff:45.33.32.156
not-an-ip
`
	prefixes := ParseIPList(strings.NewReader(sample))
	if len(prefixes) != 6 {
		t.Fatalf("expected 6 parsed prefixes, got %d: %v", len(prefixes), prefixes)
	}
}

func TestIPBlockerCIDRWhitelistPrivateAndCheckAndBlock(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	err = store.Update(func(c *config.Config) error {
		c.Proxy.IPBlockingEnabled = true
		c.Proxy.IPBlockAction = config.IPBlockAction403
		c.Proxy.AllowPrivateIPs = true
		c.Proxy.IPBlocklists = []config.IPBlocklistEntry{}
		c.Proxy.IPBlacklist = []string{"185.220.101.0/24", "2001:db8:bad::/48", "192.168.1.50"}
		c.Proxy.IPWhitelist = []string{"185.220.101.42"}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	router := New(store, nil)

	// 1. Blocked IPv4 inside /24 CIDR gets 403 and is logged
	reqBad := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
	reqBad.RemoteAddr = "185.220.101.99:54321"
	recBad := httptest.NewRecorder()
	if !router.CheckAndBlock(recBad, reqBad) {
		t.Fatalf("expected blocked IPv4 to be rejected")
	}
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for blocked IPv4, got %d", recBad.Code)
	}
	if blocked, _ := router.CheckIPBlocked("185.220.101.99:853"); !blocked {
		t.Fatalf("expected CheckIPBlocked to reject blocked IPv4 for DoT")
	}

	// 2. Blocked IPv6 inside /48 CIDR gets 403
	reqBad6 := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
	reqBad6.RemoteAddr = "[2001:db8:bad::1234]:44321"
	recBad6 := httptest.NewRecorder()
	if !router.CheckAndBlock(recBad6, reqBad6) || recBad6.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for blocked IPv6, got %d", recBad6.Code)
	}

	// 3. Whitelisted IP inside blocked /24 is allowed
	reqWL := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
	reqWL.RemoteAddr = "185.220.101.42:55555"
	recWL := httptest.NewRecorder()
	if router.CheckAndBlock(recWL, reqWL) {
		t.Fatalf("expected whitelisted IP to be allowed")
	}

	// 4. Private LAN IP is protected when AllowPrivateIPs=true
	reqLAN := httptest.NewRequest(http.MethodGet, "https://dns.example.org/", nil)
	reqLAN.RemoteAddr = "192.168.1.50:55555"
	recLAN := httptest.NewRecorder()
	if router.CheckAndBlock(recLAN, reqLAN) {
		t.Fatalf("expected private LAN IP to be protected")
	}

	// 5. Blocked counter & recent event log recorded both blocked requests
	if total := router.Blocker().BlockedTotal(); total != 2 {
		t.Errorf("expected BlockedTotal=2, got %d", total)
	}
	if events := router.Blocker().RecentBlocked(10); len(events) != 2 {
		t.Errorf("expected 2 blocked events, got %d", len(events))
	}
}

func TestRateLimitAutoBanAndGeoIP(t *testing.T) {
	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "de") {
			_, _ = w.Write([]byte("203.0.113.0/24\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer geoSrv.Close()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Proxy.IPBlocklists = []config.IPBlocklistEntry{}
		c.Proxy.AllowPrivateIPs = true
		c.Proxy.GeoIPEnabled = true
		c.Proxy.GeoIPMode = config.GeoIPModeAllow
		c.Proxy.GeoIPCountries = []string{"DE"}
		c.Proxy.RateLimitEnabled = true
		c.Proxy.RateLimitRPM = 4
		c.Proxy.AutoBanEnabled = true
		c.Proxy.AutoBanThreshold = 3
		c.Proxy.AutoBanWindowSec = 120
		c.Proxy.AutoBanDurationMin = 30
		return nil
	})

	router := New(store, nil)
	router.GeoIP().v4URL = func(cc string) string { return geoSrv.URL + "/" + strings.ToLower(cc) }
	router.GeoIP().v6URL = func(cc string) string { return geoSrv.URL + "/" + strings.ToLower(cc) + "-v6" }
	if err := router.GeoIP().Refresh(context.Background()); err != nil {
		t.Fatalf("geoip refresh: %v", err)
	}

	// 1. GeoIP blocks non-DE public IP immediately (both HTTP and DoT)
	reqForeign := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
	reqForeign.RemoteAddr = "198.51.100.50:12345"
	recForeign := httptest.NewRecorder()
	if !router.CheckAndBlock(recForeign, reqForeign) || recForeign.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from GeoIP for non-DE IP, got %d", recForeign.Code)
	}
	if blocked, _ := router.CheckIPBlocked("198.51.100.50:853"); !blocked {
		t.Fatalf("expected GeoIP to block non-DE IP on DoT port 853")
	}

	// 2. Private LAN bypasses GeoIP
	reqLAN := httptest.NewRequest(http.MethodGet, "https://dns.example.org/", nil)
	reqLAN.RemoteAddr = "192.168.178.42:12345"
	if router.CheckAndBlock(httptest.NewRecorder(), reqLAN) {
		t.Fatalf("expected LAN IP to bypass GeoIP")
	}

	// 3. Auto-Ban: 3 suspicious strikes trigger automatic ban -> CheckAndBlock & CheckIPBlocked reject
	scannerIP := "203.0.113.99:55555"
	for i := 0; i < 3; i++ {
		router.Fail2Ban().RecordSuspicious(scannerIP, "dns.example.org", http.StatusNotFound)
	}
	rBanned := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
	rBanned.RemoteAddr = scannerIP
	wBanned := httptest.NewRecorder()
	if !router.CheckAndBlock(wBanned, rBanned) || wBanned.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after Auto-Ban triggered, got %d", wBanned.Code)
	}
	if bans := router.Fail2Ban().ActiveBans(); len(bans) != 1 || bans[0].IP != "203.0.113.99" {
		t.Fatalf("expected 1 active ban for 203.0.113.99, got %+v", bans)
	}

	// Unban restores immediate access
	router.Fail2Ban().Unban("203.0.113.99")
	if router.CheckAndBlock(httptest.NewRecorder(), rBanned) {
		t.Fatalf("expected access after unban")
	}

	// 4. Rate-Limiting: 5th request in 1 minute from same IP returns 429
	floodIP := "203.0.113.77:11111"
	for i := 0; i < 4; i++ {
		rf := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
		rf.RemoteAddr = floodIP
		if router.CheckAndBlock(httptest.NewRecorder(), rf) {
			t.Fatalf("rate req %d should be allowed", i+1)
		}
	}
	rfOver := httptest.NewRequest(http.MethodGet, "https://dns.example.org/dns-query/tok", nil)
	rfOver.RemoteAddr = floodIP
	wfOver := httptest.NewRecorder()
	if !router.CheckAndBlock(wfOver, rfOver) || wfOver.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on 5th request, got %d", wfOver.Code)
	}
}
