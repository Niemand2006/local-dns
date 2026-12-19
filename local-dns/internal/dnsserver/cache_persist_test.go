package dnsserver

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSCachePersistenceAndSeedStats(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "dns-cache.json")
	now := time.Now()

	c1 := newDNSCache()
	c1.SeedStats(75, 25)

	resp := new(dns.Msg)
	resp.SetQuestion("heise.de.", dns.TypeA)
	resp.Response = true
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "heise.de.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("193.99.144.80"),
	})
	c1.Put("heise.de", dns.TypeA, dns.ClassINET, resp, 100, now)

	if err := c1.SaveToFile(cachePath); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}

	c2 := newDNSCache()
	hits, misses := c1.Counters()
	c2.SeedStats(hits, misses)
	n, err := c2.LoadFromFile(cachePath, 100)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 restored cache entry, got %d", n)
	}
	got, remTTL, ok := c2.Get("heise.de", dns.TypeA, dns.ClassINET, time.Now())
	if !ok || got == nil || remTTL == 0 || len(got.Answer) != 1 {
		t.Fatalf("expected warm cache hit after reload, got ok=%v remTTL=%d", ok, remTTL)
	}
	st := c2.Stats(true, 100, false, false)
	if st.Hits != 76 || st.Misses != 25 || st.Entries != 1 {
		t.Fatalf("unexpected cache stats after warm reload: %+v", st)
	}
}
