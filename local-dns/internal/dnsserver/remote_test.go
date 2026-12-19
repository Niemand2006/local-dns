package dnsserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/blocklist"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/querylog"
)

func generateWildcardTestCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func setupRemoteDNSTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	tok, err := config.GenerateRemoteToken()
	if err != nil {
		t.Fatalf("GenerateRemoteToken: %v", err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.LocalRecords = []config.LocalRecord{
			{Domain: "nas.home.local", Type: "A", Value: "192.168.1.50", TTL: 60},
		}
		c.Groups = []config.Group{
			{
				ID:            "mobile-strict",
				Name:          "Mobile Strict",
				CustomBlocked: []string{"ads.tracker.test"},
			},
		}
		c.RemoteDNS.DoHEnabled = true
		c.RemoteDNS.DoTEnabled = true
		c.RemoteDNS.DoTAddr = "127.0.0.1:0"
		c.RemoteDNS.BaseDomain = "example.org"
		c.RemoteDNS.Clients = []config.RemoteDNSClient{
			{
				ID:       "pixel-9",
				Name:     "Christians Pixel",
				Token:    tok,
				GroupIDs: []string{"mobile-strict"},
				Enabled:  true,
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("store.Update: %v", err)
	}

	bl := blocklist.NewManager(store)
	devMgr := devices.NewManager(store)
	devMgr.Rebuild()
	ql := querylog.New(50)
	srv := New("127.0.0.1:0", store, bl, devMgr, ql)
	return srv, tok
}

func TestRemoteDoHAuthAndGroupBlocking(t *testing.T) {
	srv, tok := setupRemoteDNSTestServer(t)

	// 1. Valid POST DoH query for local record -> 200 OK with 192.168.1.50
	qLocal := new(dns.Msg)
	qLocal.SetQuestion("nas.home.local.", dns.TypeA)
	wireLocal, _ := qLocal.Pack()

	reqPost := httptest.NewRequest(http.MethodPost, "/dns-query/"+tok, bytes.NewReader(wireLocal))
	reqPost.Header.Set("Content-Type", "application/dns-message")
	reqPost.RemoteAddr = "203.0.113.10:55555"
	recPost := httptest.NewRecorder()
	srv.ServeDoH(recPost, reqPost, tok)
	if recPost.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid DoH POST, got %d: %s", recPost.Code, recPost.Body.String())
	}
	ans := new(dns.Msg)
	if err := ans.Unpack(recPost.Body.Bytes()); err != nil {
		t.Fatalf("unpack DoH reply: %v", err)
	}
	if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "192.168.1.50" {
		t.Fatalf("unexpected DoH answer: %+v", ans.Answer)
	}

	// 2. Valid GET DoH query for group-blocked domain -> 200 OK with NULL block 0.0.0.0
	qBlocked := new(dns.Msg)
	qBlocked.SetQuestion("ads.tracker.test.", dns.TypeA)
	wireBlocked, _ := qBlocked.Pack()
	b64 := base64.RawURLEncoding.EncodeToString(wireBlocked)

	reqGet := httptest.NewRequest(http.MethodGet, "/dns-query/"+tok+"?dns="+b64, nil)
	reqGet.RemoteAddr = "203.0.113.10:55556"
	recGet := httptest.NewRecorder()
	srv.ServeDoH(recGet, reqGet, tok)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid DoH GET, got %d", recGet.Code)
	}
	ansBlk := new(dns.Msg)
	if err := ansBlk.Unpack(recGet.Body.Bytes()); err != nil {
		t.Fatalf("unpack blocked reply: %v", err)
	}
	if len(ansBlk.Answer) != 1 || ansBlk.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected group-blocked 0.0.0.0, got: %+v", ansBlk.Answer)
	}

	// 3. Invalid token -> 404 Not Found
	reqBad := httptest.NewRequest(http.MethodPost, "/dns-query/wrongtoken12345678", bytes.NewReader(wireLocal))
	recBad := httptest.NewRecorder()
	srv.ServeDoH(recBad, reqBad, "wrongtoken12345678")
	if recBad.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown token, got %d", recBad.Code)
	}

	// 4. Stats recorded accurately (2 total, 1 blocked)
	stats := srv.RemoteStatsSnapshot()["pixel-9"]
	if stats.Queries != 2 || stats.Blocked != 1 || stats.Protocol != "DoH" {
		t.Fatalf("unexpected remote DoH stats: %+v", stats)
	}
}

func TestRemoteDoTSNIAuthAndRejection(t *testing.T) {
	srv, tok := setupRemoteDNSTestServer(t)
	cert := generateWildcardTestCert(t, "*.example.org", "example.org")
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	}

	// Start DoT on ephemeral port
	if err := srv.ApplyDoT(getCert, nil); err != nil {
		t.Fatalf("ApplyDoT: %v", err)
	}
	defer srv.StopDoT()

	st := srv.DoTStatus()
	if !st.Running || st.Addr == "" {
		t.Fatalf("expected DoT running, got %+v", st)
	}

	// Helper to exchange a single DoT message over a TLS connection
	sendDoT := func(sni string, qname string) (*dns.Msg, error) {
		conn, err := tls.Dial("tcp", st.Addr, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		req := new(dns.Msg)
		req.SetQuestion(qname, dns.TypeA)
		wire, _ := req.Pack()

		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(wire); err != nil {
			return nil, err
		}

		var respLen [2]byte
		if _, err := io.ReadFull(conn, respLen[:]); err != nil {
			return nil, err
		}
		respWire := make([]byte, binary.BigEndian.Uint16(respLen[:]))
		if _, err := io.ReadFull(conn, respWire); err != nil {
			return nil, err
		}
		reply := new(dns.Msg)
		if err := reply.Unpack(respWire); err != nil {
			return nil, err
		}
		return reply, nil
	}

	// 1. Valid SNI (<token>.example.org) resolves local record
	replyLocal, err := sendDoT(tok+".example.org", "nas.home.local.")
	if err != nil {
		t.Fatalf("valid DoT query failed: %v", err)
	}
	if len(replyLocal.Answer) != 1 || replyLocal.Answer[0].(*dns.A).A.String() != "192.168.1.50" {
		t.Fatalf("unexpected DoT local answer: %+v", replyLocal.Answer)
	}

	// 2. Valid SNI enforces device group block -> 0.0.0.0
	replyBlocked, err := sendDoT(tok+".example.org", "ads.tracker.test.")
	if err != nil {
		t.Fatalf("valid DoT blocked query failed: %v", err)
	}
	if len(replyBlocked.Answer) != 1 || replyBlocked.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 for group-blocked domain over DoT, got: %+v", replyBlocked.Answer)
	}

	// 3. Unknown SNI must be rejected immediately (connection closed without DNS answer)
	if _, err := sendDoT("unauthorizedtoken1234.example.org", "nas.home.local."); err == nil {
		t.Fatalf("expected DoT query with unknown SNI to fail/close, but it succeeded")
	}

	// 4. Verify live stats updated
	stats := srv.RemoteStatsSnapshot()["pixel-9"]
	if stats.Queries != 2 || stats.Blocked != 1 || stats.Protocol != "DoT" {
		t.Fatalf("unexpected DoT stats: %+v", stats)
	}

	// 5. Verify IP-guard rejects blocked peers before TLS handshake
	if err := srv.ApplyDoT(getCert, func(string) (bool, string) {
		return true, "IPv64 Test Block"
	}); err != nil {
		t.Fatalf("ApplyDoT with ipGuard: %v", err)
	}
	st = srv.DoTStatus()
	if _, err := sendDoT(tok+".example.org", "nas.home.local."); err == nil {
		t.Fatalf("expected ipGuard-blocked DoT peer to be rejected")
	}
}

func TestCNAMECloakingProtectionAndWhitelistBypass(t *testing.T) {
	// Spin up local UDP upstream returning: metrics.shop.de CNAME tracker.bad.test -> 93.184.216.34
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	upMux := dns.NewServeMux()
	upMux.HandleFunc("metrics.shop.de.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{
			&dns.CNAME{
				Hdr:    dns.RR_Header{Name: "metrics.shop.de.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: "tracker.bad.test.",
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: "tracker.bad.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			},
		}
		_ = w.WriteMsg(m)
	})
	upSrv := &dns.Server{PacketConn: pc, Handler: upMux}
	go func() { _ = upSrv.ActivateAndServe() }()
	defer upSrv.Shutdown()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Upstreams = []string{pc.LocalAddr().String()}
		c.Blacklist = []string{"tracker.bad.test"}
		c.CNAMECloakingEnabled = true
		c.Blocklists = []config.BlocklistEntry{}
		return nil
	})
	bl := blocklist.NewManager(store)
	bl.Rebuild()
	ql := querylog.New(20)
	srv := New("127.0.0.1:0", store, bl, nil, ql)

	// 1. metrics.shop.de is NOT directly blacklisted, but its CNAME target tracker.bad.test IS -> must be blocked!
	res, err := srv.DiagnosticLookup("metrics.shop.de", dns.TypeA, false)
	if err != nil {
		t.Fatalf("DiagnosticLookup failed: %v", err)
	}
	if !res.Blocked || len(res.Answers) != 1 || res.Answers[0].Value != "0.0.0.0" {
		t.Fatalf("expected CNAME-cloaked domain to be blocked with 0.0.0.0, got %+v", res)
	}

	// 2. Explicitly whitelisting metrics.shop.de bypasses CNAME cloaking and returns real IP
	_ = store.Update(func(c *config.Config) error {
		c.Whitelist = []string{"metrics.shop.de"}
		return nil
	})
	bl.Rebuild()
	srv.ClearCache()

	res2, err := srv.DiagnosticLookup("metrics.shop.de", dns.TypeA, false)
	if err != nil {
		t.Fatalf("DiagnosticLookup whitelisted failed: %v", err)
	}
	if res2.Blocked || len(res2.CNAMEChain) == 0 || res2.CNAMEChain[0] != "tracker.bad.test" {
		t.Fatalf("expected whitelisted domain to resolve with CNAME chain, got %+v", res2)
	}
}
