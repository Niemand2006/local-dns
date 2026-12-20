package mikrotik

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"

	"local-dns/internal/config"
)

func TestMikroTikSyncDNSResolutionAndCallbacks(t *testing.T) {
	mockRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "localdns" || pass != "mt-secret-pw" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/rest/ip/dhcp-server/lease":
			_, _ = w.Write([]byte(`[
				{"address":"192.168.88.10","active-address":"192.168.88.10","mac-address":"AA:BB:CC:DD:EE:01","host-name":"Büro Drucker","comment":"HP LaserJet","status":"bound","server":"dhcp-lan","dynamic":"true","disabled":"false"},
				{"address":"192.168.88.20","mac-address":"AA:BB:CC:DD:EE:02","host-name":"nas","comment":"Synology NAS","status":"waiting","server":"dhcp-lan","dynamic":"false","disabled":"false"},
				{"address":"192.168.88.30","mac-address":"AA:BB:CC:DD:EE:03","host-name":"disabled-host","status":"bound","disabled":"true"}
			]`))
		case "/rest/ip/dns/static":
			_, _ = w.Write([]byte(`[
				{"name":"router.home.arpa","address":"192.168.88.1","type":"A","comment":"Gateway","disabled":"false"},
				{"name":"files.home.arpa","cname":"nas.home.arpa","type":"CNAME","disabled":"false"},
				{"name":"ignored.home.arpa","address":"192.168.88.99","disabled":"true"}
			]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockRouter.Close()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.MikroTik = config.MikroTikConfig{
			Enabled:          true,
			URL:              mockRouter.URL,
			Username:         "localdns",
			Password:         "mt-secret-pw",
			DomainSuffix:     "home.arpa",
			IntervalSeconds:  60,
			SyncDHCPLeases:   true,
			SyncStaticDNS:    true,
			IncludeBoundOnly: true,
			RegisterDNS:      true,
		}
		return nil
	}); err != nil {
		t.Fatalf("store.Update: %v", err)
	}

	mgr := New(store)
	var syncedHosts []HostMapping
	mgr.SetOnSynced(func(h []HostMapping) {
		syncedHosts = append([]HostMapping(nil), h...)
	})

	st, err := mgr.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow failed: %v", err)
	}
	if st.LeaseCount != 1 {
		t.Fatalf("expected 1 bound non-disabled lease, got %d (%+v)", st.LeaseCount, st.Leases)
	}
	if st.StaticDNSCount != 2 {
		t.Fatalf("expected 2 enabled static DNS entries, got %d", st.StaticDNSCount)
	}
	if len(syncedHosts) != 1 || syncedHosts[0].IP != "192.168.88.10" || syncedHosts[0].MAC != "aa:bb:cc:dd:ee:01" || syncedHosts[0].Hostname != "Büro Drucker" {
		t.Fatalf("unexpected synced host mappings: %+v", syncedHosts)
	}

	// 1. Resolve FQDN with sanitized umlaut label ("buero-drucker.home.arpa")
	query := func(name string, qtype uint16) (*dns.Msg, string, string, bool) {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		return mgr.ResolveDNS(req, req.Question[0], config.NormalizeDomain(name))
	}

	resp, sum, reason, ok := query("buero-drucker.home.arpa", dns.TypeA)
	if !ok || sum != "192.168.88.10" || reason != "MikroTik DHCP" || len(resp.Answer) != 1 {
		t.Fatalf("FQDN A lookup failed: ok=%v sum=%q reason=%q", ok, sum, reason)
	}

	// 2. Short hostname lookup ("buero-drucker")
	_, sumShort, _, okShort := query("buero-drucker", dns.TypeA)
	if !okShort || sumShort != "192.168.88.10" {
		t.Fatalf("short hostname lookup failed: ok=%v sum=%q", okShort, sumShort)
	}

	// 3. AAAA on IPv4-only DHCP host must return NODATA locally (not leak to upstream)
	resp6, sum6, _, ok6 := query("buero-drucker.home.arpa", dns.TypeAAAA)
	if !ok6 || sum6 != "NODATA" || len(resp6.Answer) != 0 {
		t.Fatalf("expected local NODATA for AAAA, got ok=%v sum=%q", ok6, sum6)
	}

	// 4. Reverse PTR lookup
	_, ptrSum, _, okPTR := query("10.88.168.192.in-addr.arpa", dns.TypePTR)
	if !okPTR || ptrSum != "buero-drucker.home.arpa" {
		t.Fatalf("PTR lookup failed: ok=%v sum=%q", okPTR, ptrSum)
	}

	// 5. Static router DNS entries (A + CNAME)
	_, gwSum, gwReason, okGW := query("router.home.arpa", dns.TypeA)
	if !okGW || gwSum != "192.168.88.1" || gwReason != "MikroTik DNS" {
		t.Fatalf("static router A failed: ok=%v sum=%q reason=%q", okGW, gwSum, gwReason)
	}
	_, cnSum, _, okCN := query("files.home.arpa", dns.TypeCNAME)
	if !okCN || cnSum != "nas.home.arpa" {
		t.Fatalf("static router CNAME failed: ok=%v sum=%q", okCN, cnSum)
	}

	// 6. IncludeBoundOnly=false + UseCommentAsName=true includes waiting static lease under comment name
	_ = store.Update(func(c *config.Config) error {
		c.MikroTik.IncludeBoundOnly = false
		c.MikroTik.UseCommentAsName = true
		return nil
	})
	st2, err := mgr.SyncNow(context.Background())
	if err != nil || st2.LeaseCount != 2 {
		t.Fatalf("expected 2 leases when IncludeBoundOnly=false, got %d err=%v", st2.LeaseCount, err)
	}
	_, synSum, _, okSyn := query("synology-nas.home.arpa", dns.TypeA)
	if !okSyn || synSum != "192.168.88.20" {
		t.Fatalf("expected comment-based DNS name synology-nas.home.arpa -> 192.168.88.20, got ok=%v sum=%q", okSyn, synSum)
	}
}

func TestMikroTikVLANServerAndCIDRFiltering(t *testing.T) {
	mockRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/ip/dhcp-server/lease" {
			_, _ = w.Write([]byte(`[
				{"address":"192.168.10.11","mac-address":"AA:00:00:00:00:01","host-name":"pc-lan","status":"bound","server":"dhcp-vlan10","dynamic":"true"},
				{"address":"192.168.20.22","mac-address":"AA:00:00:00:00:02","host-name":"cam-iot","status":"bound","server":"dhcp-vlan20-iot","dynamic":"true"},
				{"address":"192.168.30.33","mac-address":"AA:00:00:00:00:03","host-name":"gast-handy","status":"bound","server":"dhcp-gast","dynamic":"true"}
			]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockRouter.Close()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.MikroTik = config.MikroTikConfig{
			Enabled:          true,
			URL:              mockRouter.URL,
			Username:         "localdns",
			Password:         "pw",
			DomainSuffix:     "lan",
			SyncDHCPLeases:   true,
			IncludeBoundOnly: true,
			RegisterDNS:      true,
			AllowedServers:   []string{"dhcp-vlan10", "dhcp-vlan20-iot"},
		}
		return nil
	})
	mgr := New(store)
	st, err := mgr.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow: %v", err)
	}
	// All 3 DHCP servers are reported for UI chips, while only 2 leases pass the VLAN filter.
	if len(st.AvailableServers) != 3 || st.LeaseCount != 2 || st.FilteredOutCount != 1 {
		t.Fatalf("unexpected VLAN filter result: avail=%v leases=%d filtered=%d", st.AvailableServers, st.LeaseCount, st.FilteredOutCount)
	}

	// Narrow further by CIDR / single IP: only 192.168.10.0/24 allowed
	_ = store.Update(func(c *config.Config) error {
		c.MikroTik.AllowedServers = nil
		c.MikroTik.AllowedCIDRs = []string{"192.168.10.0/24", "192.168.30.33"}
		return nil
	})
	st2, err := mgr.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow CIDR: %v", err)
	}
	if st2.LeaseCount != 2 || st2.FilteredOutCount != 1 {
		t.Fatalf("unexpected CIDR filter result: leases=%d filtered=%d", st2.LeaseCount, st2.FilteredOutCount)
	}
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn("cam-iot.lan"), dns.TypeA)
	if _, _, _, ok := mgr.ResolveDNS(req, req.Question[0], "cam-iot.lan"); ok {
		t.Fatal("expected cam-iot.lan (192.168.20.22) to be filtered out by AllowedCIDRs")
	}
	req2 := new(dns.Msg)
	req2.SetQuestion(dns.Fqdn("gast-handy.lan"), dns.TypeA)
	if _, sum, _, ok := mgr.ResolveDNS(req2, req2.Question[0], "gast-handy.lan"); !ok || sum != "192.168.30.33" {
		t.Fatalf("expected single-IP allowed host gast-handy.lan -> 192.168.30.33, got ok=%v sum=%q", ok, sum)
	}
}

func TestMikroTikARPAndNeighborsSync(t *testing.T) {
	mockRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/ip/dhcp-server/lease":
			_, _ = w.Write([]byte(`[
				{"address":"192.168.10.20","mac-address":"D2:11:22:33:44:55","host-name":"","status":"bound","server":"dhcp-lan","dynamic":"true"},
				{"address":"192.168.10.21","mac-address":"48:A9:8A:00:00:01","host-name":"","status":"bound","server":"dhcp-lan","dynamic":"true"}
			]`))
		case "/rest/ip/arp":
			_, _ = w.Write([]byte(`[
				{"address":"192.168.10.20","mac-address":"D2:11:22:33:44:55","interface":"vlan10-lan","status":"reachable","dynamic":"true"},
				{"address":"192.168.10.50","mac-address":"00:11:32:AA:BB:CC","interface":"vlan10-lan","comment":"Proxmox Host","status":"reachable","dynamic":"true"},
				{"address":"192.168.99.5","mac-address":"DC:A6:32:00:00:09","interface":"vlan99-mgmt","status":"reachable","dynamic":"true"},
				{"address":"192.168.10.51","mac-address":"","interface":"vlan10-lan","status":"incomplete","dynamic":"true"}
			]`))
		case "/rest/ip/neighbor":
			_, _ = w.Write([]byte(`[
				{"identity":"CRS326-Switch","address":"192.168.10.21","mac-address":"48:A9:8A:00:00:01","interface":"sfp-sfpplus1","platform":"MikroTik","board":"CRS326-24G-2S+","version":"7.15.3"}
			]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockRouter.Close()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.MikroTik = config.MikroTikConfig{
			Enabled:          true,
			URL:              mockRouter.URL,
			Username:         "localdns",
			Password:         "pw",
			SyncDHCPLeases:   true,
			SyncARP:          true,
			SyncNeighbors:    true,
			IncludeBoundOnly: true,
			RegisterDNS:      true,
			AllowedCIDRs:     []string{"192.168.10.0/24"},
		}
		return nil
	})

	mgr := New(store)
	var syncedHosts []HostMapping
	mgr.SetOnSynced(func(h []HostMapping) {
		syncedHosts = append([]HostMapping(nil), h...)
	})

	st, err := mgr.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow failed: %v", err)
	}

	// Neighbor identity should enrich the nameless DHCP lease 192.168.10.21
	if st.NeighborCount != 1 || len(st.Neighbors) != 1 || st.Neighbors[0].Identity != "CRS326-Switch" || st.Neighbors[0].Vendor != "MikroTik" {
		t.Fatalf("unexpected neighbors: %+v", st.Neighbors)
	}
	var foundRandom, foundSwitch bool
	for _, l := range st.Leases {
		if l.IP == "192.168.10.20" {
			foundRandom = l.RandomMAC
		}
		if l.IP == "192.168.10.21" {
			foundSwitch = l.DisplayName == "CRS326-Switch" && l.Vendor == "MikroTik"
		}
	}
	if !foundRandom {
		t.Fatalf("expected 192.168.10.20 to be flagged as RandomMAC, leases=%+v", st.Leases)
	}
	if !foundSwitch {
		t.Fatalf("expected 192.168.10.21 to be enriched with LLDP identity CRS326-Switch & vendor MikroTik, leases=%+v", st.Leases)
	}

	// ARP should filter out 192.168.99.5 (outside AllowedCIDRs) and incomplete entry (no MAC),
	// leaving 2 entries sorted with non-DHCP static IP (192.168.10.50) first.
	if st.ARPCount != 2 || st.StaticIPCount != 1 {
		t.Fatalf("expected ARPCount=2 StaticIPCount=1, got ARPCount=%d StaticIPCount=%d (%+v)", st.ARPCount, st.StaticIPCount, st.ARPEntries)
	}
	if st.ARPEntries[0].IP != "192.168.10.50" || st.ARPEntries[0].HasDHCP || st.ARPEntries[0].Vendor != "Synology NAS" {
		t.Fatalf("expected static IP 192.168.10.50 first with Vendor=Synology NAS, got %+v", st.ARPEntries[0])
	}
	if st.ARPEntries[1].IP != "192.168.10.20" || !st.ARPEntries[1].HasDHCP || !st.ARPEntries[1].RandomMAC {
		t.Fatalf("expected DHCP ARP entry second with RandomMAC=true, got %+v", st.ARPEntries[1])
	}

	// Non-DHCP static ARP device must also be pushed to devices.Manager via onSynced callback.
	var hasStaticMapping bool
	for _, hm := range syncedHosts {
		if hm.IP == "192.168.10.50" && hm.MAC == "00:11:32:aa:bb:cc" {
			hasStaticMapping = true
		}
	}
	if !hasStaticMapping {
		t.Fatalf("expected static ARP device 192.168.10.50 in host mappings, got %+v", syncedHosts)
	}
}

func TestMikroTikWriteLeaseComment(t *testing.T) {
	var patchedPath, patchedComment string
	mockRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/dhcp-server/lease":
			_, _ = w.Write([]byte(`[
				{".id":"*1A","address":"192.168.1.40","mac-address":"AA:BB:CC:11:22:33","host-name":"esp32","status":"bound","server":"dhcp-lan","dynamic":"true"}
			]`))
		case r.Method == http.MethodPatch && r.URL.RawPath == "/rest/ip/dhcp-server/lease/%2A1A",
			r.Method == http.MethodPatch && r.URL.Path == "/rest/ip/dhcp-server/lease/*1A":
			patchedPath = r.URL.Path
			buf := make([]byte, 512)
			n, _ := r.Body.Read(buf)
			patchedComment = string(buf[:n])
			_, _ = w.Write([]byte(`{".id":"*1A","comment":"Kueche Sensor"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockRouter.Close()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.MikroTik = config.MikroTikConfig{
			Enabled:          true,
			URL:              mockRouter.URL,
			Username:         "localdns",
			Password:         "pw",
			SyncDHCPLeases:   true,
			IncludeBoundOnly: true,
		}
		return nil
	})

	mgr := New(store)
	st, err := mgr.SyncNow(context.Background())
	if err != nil || len(st.Leases) != 1 || st.Leases[0].ID != "*1A" {
		t.Fatalf("SyncNow failed to capture lease .id: err=%v leases=%+v", err, st.Leases)
	}
	if err := mgr.WriteLeaseComment(context.Background(), "aa:bb:cc:11:22:33", "Kueche Sensor"); err != nil {
		t.Fatalf("WriteLeaseComment failed: %v", err)
	}
	if patchedPath != "/rest/ip/dhcp-server/lease/*1A" || patchedComment == "" {
		t.Fatalf("unexpected PATCH request: path=%q body=%q", patchedPath, patchedComment)
	}
	stAfter := mgr.Status()
	if stAfter.Leases[0].Comment != "Kueche Sensor" {
		t.Fatalf("expected updated cached comment 'Kueche Sensor', got %q", stAfter.Leases[0].Comment)
	}
}
