package dnsserver

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/config"
)

func TestUpstreamDoHExchange(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("unexpected Content-Type: %q", ct)
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reqMsg := new(dns.Msg)
		if err := reqMsg.Unpack(wire); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		respMsg := new(dns.Msg)
		respMsg.SetReply(reqMsg)
		respMsg.Answer = append(respMsg.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   reqMsg.Question[0].Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    120,
			},
			A: net.ParseIP("93.184.216.34").To4(),
		})
		out, err := respMsg.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer ts.Close()

	res := newUpstreamResolver()
	// Use test server's trusted TLS client for self-signed httptest certificate.
	res.dohClient = ts.Client()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	reply, used, err := res.Exchange(q, []string{ts.URL + "/dns-query"}, false)
	if err != nil {
		t.Fatalf("DoH exchange failed: %v", err)
	}
	if used != ts.URL+"/dns-query" {
		t.Errorf("unexpected upstream reported: %q", used)
	}
	if len(reply.Answer) != 1 {
		t.Fatalf("expected 1 answer RR, got %d", len(reply.Answer))
	}
	a, ok := reply.Answer[0].(*dns.A)
	if !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("unexpected answer: %+v", reply.Answer[0])
	}
}

func TestDNSCacheTTLAndExpiry(t *testing.T) {
	c := newDNSCache()
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("93.184.216.34").To4(),
	})

	c.Put("example.com", dns.TypeA, dns.ClassINET, msg, 100, base)

	// Hit at +20s should decrement TTL to 40s
	got, rem, hit := c.Get("example.com", dns.TypeA, dns.ClassINET, base.Add(20*time.Second))
	if !hit || rem != 40 {
		t.Fatalf("expected cache hit with rem=40, got hit=%v rem=%d", hit, rem)
	}
	if got.Answer[0].Header().Ttl != 40 {
		t.Errorf("expected adjusted RR TTL=40, got %d", got.Answer[0].Header().Ttl)
	}

	// Expired at +61s
	if _, _, hit := c.Get("example.com", dns.TypeA, dns.ClassINET, base.Add(61*time.Second)); hit {
		t.Fatalf("expected cache miss after expiry")
	}
}

func TestWildcardLocalRecordsAndConditionalForwarding(t *testing.T) {
	records := []config.LocalRecord{
		{Domain: "*.lab.local", Type: "A", Value: "192.168.1.10", TTL: 300},
		{Domain: "*.api.lab.local", Type: "A", Value: "192.168.1.20", TTL: 300},
		{Domain: "nas.lab.local", Type: "A", Value: "192.168.1.50", TTL: 300},
	}

	// Exact record wins over wildcard
	m1 := MatchLocalRecords("nas.lab.local", records)
	if len(m1) != 1 || m1[0].Value != "192.168.1.50" {
		t.Fatalf("expected exact match 192.168.1.50, got %+v", m1)
	}
	// Deeper wildcard wins over broader wildcard
	m2 := MatchLocalRecords("v1.api.lab.local", records)
	if len(m2) != 1 || m2[0].Value != "192.168.1.20" {
		t.Fatalf("expected deeper wildcard 192.168.1.20, got %+v", m2)
	}
	// General wildcard catches other subdomains
	m3 := MatchLocalRecords("grafana.lab.local", records)
	if len(m3) != 1 || m3[0].Value != "192.168.1.10" {
		t.Fatalf("expected wildcard match 192.168.1.10, got %+v", m3)
	}

	// Conditional forwarding matching
	rules := []config.ConditionalForward{
		{Domain: "fritz.box", Server: "192.168.178.1:53"},
		{Domain: "sub.fritz.box", Server: "192.168.178.2:53"},
	}
	if srv, ok := matchConditionalForward("nas.fritz.box", rules, ""); !ok || srv != "192.168.178.1:53" {
		t.Fatalf("expected fritz.box forward, got %q (%v)", srv, ok)
	}
	if srv, ok := matchConditionalForward("a.sub.fritz.box", rules, ""); !ok || srv != "192.168.178.2:53" {
		t.Fatalf("expected more specific sub.fritz.box forward, got %q (%v)", srv, ok)
	}
	if srv, ok := matchConditionalForward("42.178.168.192.in-addr.arpa", rules, "192.168.178.1:53"); !ok || srv != "192.168.178.1:53" {
		t.Fatalf("expected reverse PTR forward to router, got %q (%v)", srv, ok)
	}
}

func TestSmartUpstreamLatencyOrderingAndFailover(t *testing.T) {
	slowAddr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(40 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.1.1.1").To4(),
		})
		_ = w.WriteMsg(resp)
	})
	fastAddr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.1.1.1").To4(),
		})
		_ = w.WriteMsg(resp)
	})

	res := newUpstreamResolver()
	upstreams := []string{slowAddr, fastAddr}
	stats := res.ProbeAll(upstreams, true)
	if len(stats) != 2 {
		t.Fatalf("expected 2 upstream stats, got %d", len(stats))
	}
	if !stats[1].Preferred || stats[0].Preferred {
		t.Fatalf("expected fast upstream %s to be preferred over slow %s, got %+v", fastAddr, slowAddr, stats)
	}

	// Next ExchangeSmart call must hit fastAddr first!
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, used, err := res.ExchangeSmart(q, upstreams, false, true)
	if err != nil || used != fastAddr {
		t.Fatalf("expected ExchangeSmart to pick fast upstream %s, got used=%q err=%v", fastAddr, used, err)
	}

	// Simulate 2 consecutive failures on fastAddr -> must automatically demote it behind slowAddr
	res.recordOutcome(fastAddr, 200, net.ErrClosed)
	res.recordOutcome(fastAddr, 200, net.ErrClosed)
	_, used2, err2 := res.ExchangeSmart(q, upstreams, false, true)
	if err2 != nil || used2 != slowAddr {
		t.Fatalf("expected automatic failover to slowAddr %s, got used=%q err=%v", slowAddr, used2, err2)
	}
}
