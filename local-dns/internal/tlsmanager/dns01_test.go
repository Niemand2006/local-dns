package tlsmanager

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startMockAuthDNS(t *testing.T, fqdn, txtValue string, ready *atomic.Bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Authoritative = true
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeTXT && dns.Fqdn(r.Question[0].Name) == dns.Fqdn(fqdn) && ready.Load() {
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: dns.Fqdn(fqdn), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{txtValue},
				})
			} else {
				resp.Rcode = dns.RcodeNameError
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestWaitForTargetsTXTRequiresAllAuthoritativeNS(t *testing.T) {
	origPoll := propagationPollInterval
	origSettle := propagationSettleDelay
	propagationPollInterval = 40 * time.Millisecond
	propagationSettleDelay = 20 * time.Millisecond
	t.Cleanup(func() {
		propagationPollInterval = origPoll
		propagationSettleDelay = origSettle
	})

	const fqdn = "_acme-challenge.example.com."
	const expected = "valid-acme-token-123"

	var ns1Ready, ns2Ready atomic.Bool
	ns1Ready.Store(true) // First NS already has the TXT record, second NS lags behind.
	ns2Ready.Store(false)

	addr1 := startMockAuthDNS(t, fqdn, expected, &ns1Ready)
	addr2 := startMockAuthDNS(t, fqdn, expected, &ns2Ready)

	targets := []authNS{
		{Host: "ns1.mock", Addr: addr1},
		{Host: "ns2.mock", Addr: addr2},
	}

	// Flip second NS ready after 150ms — waitForTargetsTXT must NOT return early on ns1 alone!
	go func() {
		time.Sleep(150 * time.Millisecond)
		ns2Ready.Store(true)
	}()

	start := time.Now()
	ok := waitForTargetsTXT(context.Background(), targets, fqdn, expected, false, start.Add(2*time.Second), start)
	elapsed := time.Since(start)
	if !ok {
		t.Fatal("expected waitForTargetsTXT to succeed once all NS are ready")
	}
	if !ns2Ready.Load() || elapsed < 140*time.Millisecond {
		t.Fatalf("returned prematurely before ns2 became ready (elapsed=%v, ns2Ready=%v)", elapsed, ns2Ready.Load())
	}
}

func TestHetznerCloudWaitActionError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/example.com":
			_, _ = w.Write([]byte(`{"zone":{"name":"example.com"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/example.com/rrsets/_acme-challenge/TXT/actions/add_records":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"action":{"id":99,"status":"error","error":{"code":"forbidden","message":"token read-only"}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	hc := &hetznerCloudProvider{
		token:      "tok",
		baseURL:    srv.URL,
		httpClient: srv.Client(),
		records:    make(map[string]hcRecordRef),
	}
	if err := hc.Present(context.Background(), "example.com", "_acme-challenge.example.com.", "tokval"); err == nil {
		t.Fatal("expected error when Hetzner Cloud DNS action returns status=error")
	}
}
