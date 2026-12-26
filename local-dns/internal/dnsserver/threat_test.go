package dnsserver

import (
	"testing"

	"github.com/miekg/dns"
)

func TestAnalyzeDomainThreatBenign(t *testing.T) {
	benign := []string{
		"www.google.com",
		"d1234567890abcdef.cloudfront.net",
		"1.168.192.in-addr.arpa",
		"_acme-challenge.example.com",
		"mail.niemands-seite.de",
	}
	for _, dom := range benign {
		kind, reason, _, suspicious := AnalyzeDomainThreat(dom, dns.TypeA)
		if suspicious {
			t.Errorf("expected benign domain %q not to be flagged, got kind=%s reason=%s", dom, kind, reason)
		}
	}
}

func TestAnalyzeDomainThreatTunneling(t *testing.T) {
	cases := []struct {
		domain string
		qtype  uint16
	}{
		{"aGVsbG93b3JsZHRoaXNpc2F2ZXJ5bG9uZ2V4ZmlsdHJhdGlvbnBheWxvYWQxMjM.tunnel.evil.com", dns.TypeA},
		{"deadbeef0123456789abcdef0123456789abcdef.c2.evil.com", dns.TypeA},
		{"9f8e7d6c5b4a39281726354453627180abcd.exfil.evil.org", dns.TypeTXT},
	}
	for _, tc := range cases {
		kind, reason, _, suspicious := AnalyzeDomainThreat(tc.domain, tc.qtype)
		if !suspicious || kind != ThreatKindTunneling {
			t.Errorf("expected %q to be flagged as %s, got suspicious=%v kind=%q reason=%q", tc.domain, ThreatKindTunneling, suspicious, kind, reason)
		}
	}
}

func TestAnalyzeDomainThreatDGA(t *testing.T) {
	cases := []string{
		"qxzkvpmjwrthbfnldc.biz",
		"x9k2m7q4p8z1w5v3b6.top",
	}
	for _, dom := range cases {
		kind, reason, _, suspicious := AnalyzeDomainThreat(dom, dns.TypeA)
		if !suspicious || kind != ThreatKindDGA {
			t.Errorf("expected %q to be flagged as %s, got suspicious=%v kind=%q reason=%q", dom, ThreatKindDGA, suspicious, kind, reason)
		}
	}
}
