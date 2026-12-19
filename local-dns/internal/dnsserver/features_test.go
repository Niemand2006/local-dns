package dnsserver

import (
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/blocklist"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/querylog"
)

func startMockUpstream(t *testing.T, handler func(w dns.ResponseWriter, r *dns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           dns.HandlerFunc(handler),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func makeQuestion(domain string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true
	return m
}

func TestSplitHorizonDNSAndRebindingProtection(t *testing.T) {
	upstreamAddr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		dom := config.NormalizeDomain(q.Name)
		switch dom {
		case "cloud.example.org":
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("198.51.100.42").To4(),
			})
		case "evil-rebind.example.net":
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("192.168.1.1").To4(),
			})
		case "v6mapped.example.net":
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
				AAAA: net.ParseIP("::ffff:10.0.0.5"),
			})
		case "home.plex.direct":
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("192.168.1.50").To4(),
			})
		case "router.fritz.box":
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("192.168.178.1").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Upstreams = []string{upstreamAddr}
		c.Blocklists = []config.BlocklistEntry{}
		c.DNSRebindingProtection = true
		c.DNSRebindingAllowlist = []string{"plex.direct"}
		c.ConditionalForwards = []config.ConditionalForward{
			{Domain: "fritz.box", Server: upstreamAddr},
		}
		c.LocalRecords = []config.LocalRecord{
			{Domain: "cloud.example.org", Type: "A", Value: "192.168.10.20", TTL: 60, Scope: config.LocalRecordScopeLAN},
			{Domain: "onlyremote.example.org", Type: "A", Value: "203.0.113.9", TTL: 60, Scope: config.LocalRecordScopeRemote},
		}
		return nil
	})

	bl := blocklist.NewManager(store)
	bl.Rebuild()
	dev := devices.NewManager(store)
	dev.Rebuild()
	ql := querylog.New(100)
	srv := New(":0", store, bl, dev, ql)

	// 1. Split-Horizon: LAN gets internal IP, Remote falls through to upstream public IP
	lanReply, blocked := srv.resolveQuery(makeQuestion("cloud.example.org", dns.TypeA), "192.168.10.5", devices.PolicyDecision{}, false, false)
	if blocked || lanReply == nil || !strings.Contains(summarizeAnswers(lanReply), "192.168.10.20") {
		t.Fatalf("expected LAN split-horizon 192.168.10.20, got blocked=%v reply=%v", blocked, lanReply)
	}
	remReply, blocked := srv.resolveQuery(makeQuestion("cloud.example.org", dns.TypeA), "198.51.100.99", devices.PolicyDecision{}, false, true)
	if blocked || remReply == nil || !strings.Contains(summarizeAnswers(remReply), "198.51.100.42") {
		t.Fatalf("expected Remote split-horizon upstream 198.51.100.42, got blocked=%v reply=%v", blocked, remReply)
	}

	// 2. Remote-only record matches Remote, skipped on LAN
	remOnlyReply, _ := srv.resolveQuery(makeQuestion("onlyremote.example.org", dns.TypeA), "198.51.100.99", devices.PolicyDecision{}, true, true)
	if remOnlyReply == nil || !strings.Contains(summarizeAnswers(remOnlyReply), "203.0.113.9") {
		t.Fatalf("expected remote-only local record 203.0.113.9, got %v", remOnlyReply)
	}

	// 3. DNS-Rebinding blocks RFC1918 even if BypassBlocklists is true
	bypassDec := devices.PolicyDecision{BypassBlocklists: true}
	rebReply, rebBlocked := srv.resolveQuery(makeQuestion("evil-rebind.example.net", dns.TypeA), "192.168.10.5", bypassDec, false, false)
	if !rebBlocked || rebReply == nil || rebReply.Rcode != dns.RcodeRefused {
		t.Fatalf("expected DNS-Rebinding REFUSED even with BypassBlocklists, got blocked=%v rcode=%v", rebBlocked, rebReply)
	}

	// 4. DNS-Rebinding catches IPv4-mapped IPv6 (::ffff:10.0.0.5)
	v6Reply, v6Blocked := srv.resolveQuery(makeQuestion("v6mapped.example.net", dns.TypeAAAA), "192.168.10.5", devices.PolicyDecision{}, false, false)
	if !v6Blocked || v6Reply == nil || v6Reply.Rcode != dns.RcodeRefused {
		t.Fatalf("expected IPv4-mapped IPv6 rebinding REFUSED, got blocked=%v rcode=%v", v6Blocked, v6Reply)
	}

	// 5. DNS-Rebinding allowlist permits plex.direct
	plexReply, plexBlocked := srv.resolveQuery(makeQuestion("home.plex.direct", dns.TypeA), "192.168.10.5", devices.PolicyDecision{}, false, false)
	if plexBlocked || plexReply == nil || !strings.Contains(summarizeAnswers(plexReply), "192.168.1.50") {
		t.Fatalf("expected allowlisted plex.direct to pass rebinding guard, got blocked=%v reply=%v", plexBlocked, plexReply)
	}

	// 6. Conditional Forward to router is automatically exempt from DNS-Rebinding
	cfReply, cfBlocked := srv.resolveQuery(makeQuestion("router.fritz.box", dns.TypeA), "192.168.10.5", devices.PolicyDecision{}, false, false)
	if cfBlocked || cfReply == nil || !strings.Contains(summarizeAnswers(cfReply), "192.168.178.1") {
		t.Fatalf("expected conditional forward fritz.box to pass rebinding guard, got blocked=%v reply=%v", cfBlocked, cfReply)
	}
}

func TestGroupWhitelistTempAllowAndCacheCNAMEGuard(t *testing.T) {
	upstreamAddr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		dom := config.NormalizeDomain(q.Name)
		if dom == "metrics.shop.example" {
			resp.Answer = append(resp.Answer,
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120},
					Target: "tracker.ads.example.",
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "tracker.ads.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("93.184.216.34").To4(),
				},
			)
		} else {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("93.184.216.34").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Upstreams = []string{upstreamAddr}
		c.Blocklists = []config.BlocklistEntry{}
		c.Blacklist = []string{"tracker.ads.example", "blocked.example.com"}
		c.CNAMECloakingEnabled = true
		c.CacheEnabled = true
		c.Groups = []config.Group{
			{
				ID:            "work",
				Name:          "Arbeit",
				CustomBlocked: []string{"social.example.com"},
				CustomAllowed: []string{"metrics.shop.example", "blocked.example.com"},
			},
			{
				ID:            "kids",
				Name:          "Kinder",
				CustomBlocked: []string{"game.example.com"},
			},
		}
		c.TempAllows = []config.TempAllowRule{
			{
				ID:        "ta-1",
				Domain:    "game.example.com",
				GroupID:   "kids",
				ExpiresAt: time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			},
			{
				ID:        "ta-expired",
				Domain:    "blocked.example.com",
				GroupID:   "kids",
				ExpiresAt: time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339),
			},
		}
		return nil
	})

	bl := blocklist.NewManager(store)
	bl.Rebuild()
	dev := devices.NewManager(store)
	dev.Rebuild()
	ql := querylog.New(100)
	srv := New(":0", store, bl, dev, ql)

	// 1. Group Whitelist allows "metrics.shop.example" (and caches upstream CNAME reply) for "work"
	workDec := dev.EvaluateForGroupIDs("192.168.1.20", "Laptop", []string{"work"}, "metrics.shop.example")
	if !workDec.GroupAllowed {
		t.Fatalf("expected work group to whitelist metrics.shop.example")
	}
	workReply, workBlocked := srv.resolveQuery(makeQuestion("metrics.shop.example", dns.TypeA), "192.168.1.20", workDec, false, false)
	if workBlocked || workReply == nil || len(workReply.Answer) == 0 {
		t.Fatalf("expected work client to resolve CNAME-cloaked domain via group whitelist, got blocked=%v", workBlocked)
	}

	// 2. Restricted "kids" client hits the SAME cached entry — CNAME-Cloaking guard MUST still block it!
	kidsDec := dev.EvaluateForGroupIDs("192.168.1.30", "Tablet", []string{"kids"}, "metrics.shop.example")
	_, kidsBlocked := srv.resolveQuery(makeQuestion("metrics.shop.example", dns.TypeA), "192.168.1.30", kidsDec, false, false)
	if !kidsBlocked {
		t.Fatalf("expected cache-hit CNAME-Cloaking guard to block restricted client even after exempt client populated cache")
	}

	// 3. Active TempAllow lets "kids" access "game.example.com" despite group CustomBlocked
	kidsGameDec := dev.EvaluateForGroupIDs("192.168.1.30", "Tablet", []string{"kids"}, "game.example.com")
	if !kidsGameDec.Blocked {
		t.Fatalf("expected group policy to mark game.example.com blocked before temp allow")
	}
	_, gameBlocked := srv.resolveQuery(makeQuestion("game.example.com", dns.TypeA), "192.168.1.30", kidsGameDec, false, false)
	if gameBlocked {
		t.Fatalf("expected active TempAllow to override group block for game.example.com")
	}

	// 4. Expired TempAllow must NOT allow "blocked.example.com" for "kids"
	kidsExpDec := dev.EvaluateForGroupIDs("192.168.1.30", "Tablet", []string{"kids"}, "blocked.example.com")
	_, expBlocked := srv.resolveQuery(makeQuestion("blocked.example.com", dns.TypeA), "192.168.1.30", kidsExpDec, false, false)
	if !expBlocked {
		t.Fatalf("expected expired TempAllow to be ignored")
	}
}

func TestCachePrefetchAndServeStale(t *testing.T) {
	var upstreamHits atomic.Int32
	var failUpstream atomic.Bool

	upstreamAddr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamHits.Add(1)
		if failUpstream.Load() {
			resp := new(dns.Msg)
			resp.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(resp)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34").To4(),
		})
		_ = w.WriteMsg(resp)
	})

	// 1. Unit-test dnsCache Lookup prefetch trigger & 3-tier eviction directly
	cache := newDNSCache()
	t0 := time.Now()
	msg := makeQuestion("hot.example.com", dns.TypeA)
	msg.Response = true
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "hot.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("93.184.216.34").To4(),
	})
	cache.PutWithOptions("hot.example.com", dns.TypeA, dns.ClassINET, msg, 10, 24*time.Hour, false, t0)

	// Hit 1 at +10s -> no prefetch yet (remaining 50s > 6s threshold, hits=1)
	l1 := cache.Lookup("hot.example.com", dns.TypeA, dns.ClassINET, t0.Add(10*time.Second), true, true)
	if !l1.hit || l1.needPrefetch {
		t.Fatalf("expected hit without prefetch at +10s, got %+v", l1)
	}
	// Hit 2 at +56s -> remaining 4s <= 6s threshold & hits=2 -> triggers prefetch!
	l2 := cache.Lookup("hot.example.com", dns.TypeA, dns.ClassINET, t0.Add(56*time.Second), true, true)
	if !l2.hit || !l2.needPrefetch {
		t.Fatalf("expected prefetch trigger near TTL expiry, got %+v", l2)
	}
	// Concurrent Hit 3 while in-flight -> single-flight prevents duplicate prefetch
	l3 := cache.Lookup("hot.example.com", dns.TypeA, dns.ClassINET, t0.Add(57*time.Second), true, true)
	if !l3.hit || l3.needPrefetch {
		t.Fatalf("expected single-flight to suppress duplicate prefetch")
	}
	cache.FinishPrefetch("hot.example.com", dns.TypeA, dns.ClassINET)

	// Expired at +90s -> returns staleReply with TTL clamped to 30s
	lStale := cache.Lookup("hot.example.com", dns.TypeA, dns.ClassINET, t0.Add(90*time.Second), true, true)
	if lStale.hit || lStale.staleReply == nil || lStale.staleReply.Answer[0].Header().Ttl != serveStaleReplyTTL {
		t.Fatalf("expected stale fallback with TTL=%d, got %+v", serveStaleReplyTTL, lStale)
	}

	// 2. End-to-end Serve-Stale through Server when upstream becomes unreachable
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Upstreams = []string{upstreamAddr}
		c.Blocklists = []config.BlocklistEntry{}
		c.CacheEnabled = true
		c.CacheServeStaleEnabled = true
		c.CacheServeStaleMaxAgeSec = 3600
		return nil
	})
	bl := blocklist.NewManager(store)
	bl.Rebuild()
	ql := querylog.New(100)
	srv := New(":0", store, bl, nil, ql)

	// Seed cache with an already-expired-but-stale entry
	past := time.Now().Add(-2 * time.Minute)
	srv.cache.PutWithOptions("stale.example.com", dns.TypeA, dns.ClassINET, msg, 100, time.Hour, false, past)

	// Point upstreams to a dead port so forwardUpstream returns error
	_ = store.Update(func(c *config.Config) error {
		c.Upstreams = []string{"127.0.0.1:1"}
		return nil
	})

	reply, blocked := srv.resolveQuery(makeQuestion("stale.example.com", dns.TypeA), "127.0.0.1", devices.PolicyDecision{}, false, false)
	if blocked || reply == nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
		t.Fatalf("expected Serve-Stale reply on upstream outage, got blocked=%v reply=%v", blocked, reply)
	}
	if srv.CacheStats().StaleHits != 1 {
		t.Fatalf("expected StaleHits=1, got %+v", srv.CacheStats())
	}
}

func TestAntiBypassCanariesPort53ACLAndTTLClamping(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Blocklists = []config.BlocklistEntry{}
		c.BlockFirefoxCanary = true
		c.BlockApplePrivateRelay = true
		c.BlockDDR = true
		c.DNSACLEnabled = true
		c.DNSAllowedCIDRs = config.DefaultDNSAllowedCIDRs()
		c.CacheMinTTLSec = 60
		c.CacheMaxTTLSec = 300
		return nil
	})
	bl := blocklist.NewManager(store)
	bl.Rebuild()
	ql := querylog.New(50)
	srv := New(":0", store, bl, nil, ql)

	// 1. All 3 Anti-Bypass Canaries must return NXDOMAIN
	for _, canary := range []string{"use-application-dns.net", "mask.icloud.com", "_dns.resolver.arpa"} {
		reply, blocked := srv.resolveQuery(makeQuestion(canary, dns.TypeA), "192.168.1.50", devices.PolicyDecision{}, false, false)
		if !blocked || reply == nil || reply.Rcode != dns.RcodeNameError {
			t.Fatalf("expected NXDOMAIN for canary %s, got blocked=%v reply=%v", canary, blocked, reply)
		}
	}

	// 2. Port-53 Client-ACL permits LAN/Loopback/CGNAT and rejects public IPs
	cfg := store.Snapshot()
	for _, okIP := range []string{"127.0.0.1", "::1", "192.168.178.25", "10.0.5.12", "100.64.0.5", "fd00::1"} {
		if !isClientAllowedByACL(okIP, cfg) {
			t.Fatalf("expected ACL to allow %s", okIP)
		}
	}
	for _, badIP := range []string{"198.51.100.44", "8.8.8.8", "2001:db8::1"} {
		if isClientAllowedByACL(badIP, cfg) {
			t.Fatalf("expected ACL to deny public IP %s", badIP)
		}
	}

	// 3. Cache Min/Max TTL Clamping lifts 10s upstream TTL up to 60s
	cache := newDNSCache()
	cache.SetTTLBounds(60*time.Second, 300*time.Second)
	t0 := time.Now()
	shortMsg := makeQuestion("short.example.com", dns.TypeA)
	shortMsg.Response = true
	shortMsg.Answer = append(shortMsg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "short.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10},
		A:   net.ParseIP("93.184.216.34").To4(),
	})
	cache.PutWithOptions("short.example.com", dns.TypeA, dns.ClassINET, shortMsg, 100, time.Hour, false, t0)
	got, remTTL, hit := cache.Get("short.example.com", dns.TypeA, dns.ClassINET, t0.Add(5*time.Second))
	if !hit || remTTL < 54 || got.Answer[0].Header().Ttl < 54 {
		t.Fatalf("expected min-TTL clamping to ~55s remaining, got hit=%v remTTL=%d rrTTL=%d", hit, remTTL, got.Answer[0].Header().Ttl)
	}
}

func TestAutomaticLocalAndSelfPTR(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Blocklists = []config.BlocklistEntry{}
		c.LocalRecords = []config.LocalRecord{
			{Domain: "nas.lan", Type: "A", Value: "192.168.1.50", Scope: config.LocalRecordScopeLAN, TTL: 300},
			{Domain: "*.lab.lan", Type: "A", Value: "192.168.1.50", Scope: config.LocalRecordScopeAll, TTL: 300},
			{Domain: "ipv6host.lan", Type: "AAAA", Value: "fd00::1234", Scope: config.LocalRecordScopeAll, TTL: 300},
		}
		c.RemoteDNS.BaseDomain = "dns.example.com"
		return nil
	})
	bl := blocklist.NewManager(store)
	bl.Rebuild()
	ql := querylog.New(100)
	srv := New(":0", store, bl, nil, ql)

	// 1. IPv4 PTR from LocalRecords (wildcard must be skipped, concrete nas.lan returned)
	r1, blocked := srv.resolveQuery(makeQuestion("50.1.168.192.in-addr.arpa", dns.TypePTR), "192.168.1.10", devices.PolicyDecision{}, false, false)
	if blocked || r1 == nil || len(r1.Answer) != 1 {
		t.Fatalf("expected 1 PTR answer for 192.168.1.50, got blocked=%v resp=%v", blocked, r1)
	}
	if ptr, ok := r1.Answer[0].(*dns.PTR); !ok || ptr.Ptr != "nas.lan." {
		t.Fatalf("expected PTR nas.lan., got %v", r1.Answer[0])
	}

	// 2. IPv6 PTR from LocalRecords (fd00::1234)
	ip6PTR := "4.3.2.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
	r2, blocked2 := srv.resolveQuery(makeQuestion(ip6PTR, dns.TypePTR), "192.168.1.10", devices.PolicyDecision{}, false, false)
	if blocked2 || r2 == nil || len(r2.Answer) != 1 {
		t.Fatalf("expected 1 IPv6 PTR answer, got blocked=%v resp=%v", blocked2, r2)
	}
	if ptr, ok := r2.Answer[0].(*dns.PTR); !ok || ptr.Ptr != "ipv6host.lan." {
		t.Fatalf("expected PTR ipv6host.lan., got %v", r2.Answer[0])
	}

	// 3. Self-PTR fallback for own loopback/interface IP (127.0.0.1 -> dns.example.com.)
	r3, blocked3 := srv.resolveQuery(makeQuestion("1.0.0.127.in-addr.arpa", dns.TypePTR), "127.0.0.1", devices.PolicyDecision{}, false, false)
	if blocked3 || r3 == nil || len(r3.Answer) != 1 {
		t.Fatalf("expected Self-PTR answer for 127.0.0.1, got blocked=%v resp=%v", blocked3, r3)
	}
	if ptr, ok := r3.Answer[0].(*dns.PTR); !ok || ptr.Ptr != "dns.example.com." {
		t.Fatalf("expected Self-PTR dns.example.com., got %v", r3.Answer[0])
	}
}
