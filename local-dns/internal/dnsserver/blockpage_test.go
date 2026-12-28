package dnsserver

import (
	"testing"

	"github.com/miekg/dns"

	"local-dns/internal/config"
)

func TestBuildBlockedResponsePageDualStack(t *testing.T) {
	SetBlockPageIP("192.168.12.3")
	defer SetBlockPageIP("")

	// A query returns block_page_ip
	qa := new(dns.Msg)
	qa.SetQuestion("ads.example.com.", dns.TypeA)
	respA, sumA := buildBlockedResponse(qa, qa.Question[0], config.BlockModePage)
	if sumA != "192.168.12.3" || len(respA.Answer) != 1 {
		t.Fatalf("expected A=192.168.12.3, got sum=%q answers=%d", sumA, len(respA.Answer))
	}

	// AAAA query returns empty NOERROR (NODATA), not ::
	qaaaa := new(dns.Msg)
	qaaaa.SetQuestion("ads.example.com.", dns.TypeAAAA)
	respAAAA, sumAAAA := buildBlockedResponse(qaaaa, qaaaa.Question[0], config.BlockModePage)
	if sumAAAA != "NODATA" || respAAAA.Rcode != dns.RcodeSuccess || len(respAAAA.Answer) != 0 {
		t.Fatalf("expected AAAA NODATA NOERROR, got sum=%q rcode=%d answers=%d", sumAAAA, respAAAA.Rcode, len(respAAAA.Answer))
	}
}
