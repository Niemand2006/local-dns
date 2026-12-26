package dnsserver

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/notify"
)

const (
	threatHistoryCap = 100

	ThreatKindTunneling = "dns_tunneling"
	ThreatKindDGA       = "dga"
)

// ThreatEvent describes a suspicious DNS-Tunneling or Malware-DGA domain observed by the DNS server.
type ThreatEvent struct {
	ID         int64  `json:"id"`
	Timestamp  string `json:"timestamp"`
	ClientIP   string `json:"client_ip"`
	ClientName string `json:"client_name,omitempty"`
	Domain     string `json:"domain"`
	QueryType  string `json:"query_type"`
	Kind       string `json:"kind"` // "dns_tunneling" | "dga"
	Reason     string `json:"reason"`
	Blocked    bool   `json:"blocked"`
}

var benignThreatSuffixes = []string{
	".local",
	".lan",
	".home.arpa",
	".arpa",
	".in-addr.arpa",
	".ip6.arpa",
	"cloudfront.net",
	"akamaiedge.net",
	"akamai.net",
	"amazonaws.com",
	"azureedge.net",
	"fastly.net",
	"googleapis.com",
	"googleusercontent.com",
	"gstatic.com",
	"apple.com",
	"icloud.com",
	"icloud-content.com",
	"microsoft.com",
	"windowsupdate.com",
	"fbcdn.net",
	"twimg.com",
	"ytimg.com",
	"googlevideo.com",
	"cdn.jsdelivr.net",
}

var benignThreatPrefixes = []string{
	"_acme-challenge.",
	"_dmarc.",
	"_domainkey.",
	"_srv.",
	"_tcp.",
	"_udp.",
}

var multiPartPublicSuffixes = map[string]struct{}{
	"co.uk":  {},
	"org.uk": {},
	"ac.uk":  {},
	"gov.uk": {},
	"com.au": {},
	"net.au": {},
	"org.au": {},
	"co.jp":  {},
	"co.nz":  {},
	"com.br": {},
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func isHexOrBase32Label(s string) bool {
	if len(s) == 0 {
		return false
	}
	allHex := true
	allB32 := true
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
		isB32 := (ch >= 'a' && ch <= 'z') || (ch >= '2' && ch <= '7')
		if !isHex {
			allHex = false
		}
		if !isB32 {
			allB32 = false
		}
	}
	return allHex || allB32
}

func isBenignThreatDomain(dom string) bool {
	for _, p := range benignThreatPrefixes {
		if strings.HasPrefix(dom, p) || strings.Contains(dom, "."+p) {
			return true
		}
	}
	for _, s := range benignThreatSuffixes {
		if strings.HasPrefix(s, ".") {
			if strings.HasSuffix(dom, s) {
				return true
			}
			continue
		}
		if dom == s || strings.HasSuffix(dom, "."+s) {
			return true
		}
	}
	return false
}

func registrableSecondLevelLabel(labels []string) string {
	n := len(labels)
	if n < 2 {
		return ""
	}
	if n >= 3 {
		pair := labels[n-2] + "." + labels[n-1]
		if _, ok := multiPartPublicSuffixes[pair]; ok {
			return labels[n-3]
		}
	}
	return labels[n-2]
}

// AnalyzeDomainThreat evaluates a queried domain with fast zero-dependency heuristics
// for DNS tunneling (long/high-entropy subdomains) and malware DGA domains.
func AnalyzeDomainThreat(domain string, qtype uint16) (kind, reason string, score int, suspicious bool) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" || isBenignThreatDomain(dom) {
		return "", "", 0, false
	}
	labels := strings.Split(dom, ".")
	if len(labels) < 2 {
		return "", "", 0, false
	}

	left := labels[0]
	leftEnt := shannonEntropy(left)

	// 1. DNS Tunneling heuristics
	if len(dom) > 110 && len(labels) >= 4 && leftEnt >= 3.8 {
		return ThreatKindTunneling,
			fmt.Sprintf("DNS-Tunneling-Verdacht: extrem langer Domainname (%d Zeichen, Entropie %.2f)", len(dom), leftEnt),
			90, true
	}
	if len(labels) >= 3 {
		for _, lbl := range labels[:len(labels)-2] {
			ent := shannonEntropy(lbl)
			if len(lbl) >= 42 && ent >= 3.9 {
				return ThreatKindTunneling,
					fmt.Sprintf("DNS-Tunneling-Verdacht: sehr langes Subdomain-Label (%d Zeichen, Entropie %.2f)", len(lbl), ent),
					85, true
			}
			if len(lbl) >= 36 && isHexOrBase32Label(lbl) && ent >= 3.5 {
				return ThreatKindTunneling,
					fmt.Sprintf("DNS-Tunneling-Verdacht: kodiertes Hex/Base32-Label (%d Zeichen, Entropie %.2f)", len(lbl), ent),
					80, true
			}
		}
	}
	if (qtype == dns.TypeTXT || qtype == dns.TypeNULL || qtype == dns.TypeCNAME) && len(left) >= 32 && leftEnt >= 3.8 {
		return ThreatKindTunneling,
			fmt.Sprintf("DNS-Tunneling-Verdacht: %s-Abfrage mit hohentropischem Label (%d Zeichen, Entropie %.2f)", dns.TypeToString[qtype], len(left), leftEnt),
			82, true
	}

	// 2. Malware DGA heuristics on registrable second-level label
	sld := registrableSecondLevelLabel(labels)
	if len(sld) >= 14 && !strings.Contains(sld, "-") {
		ent := shannonEntropy(sld)
		letters := 0
		digits := 0
		vowels := 0
		consonants := 0
		maxConsecCons := 0
		curConsecCons := 0
		for i := 0; i < len(sld); i++ {
			ch := sld[i]
			if ch >= '0' && ch <= '9' {
				digits++
				curConsecCons = 0
				continue
			}
			if ch >= 'a' && ch <= 'z' {
				letters++
				switch ch {
				case 'a', 'e', 'i', 'o', 'u':
					vowels++
					curConsecCons = 0
				default:
					consonants++
					curConsecCons++
					if curConsecCons > maxConsecCons {
						maxConsecCons = curConsecCons
					}
				}
			} else {
				curConsecCons = 0
			}
		}
		if ent >= 3.7 && letters > 0 {
			consonantRatio := float64(consonants) / float64(letters)
			vowelRatio := float64(vowels) / float64(letters)
			hasMixOrCluster := digits >= 2 || maxConsecCons >= 5
			if (consonantRatio >= 0.78 || vowelRatio <= 0.12) && hasMixOrCluster {
				return ThreatKindDGA,
					fmt.Sprintf("Malware-DGA-Verdacht: zufällig wirkende Domain (%d Zeichen, Entropie %.2f, Konsonanten %.0f%%)", len(sld), ent, consonantRatio*100),
					78, true
			}
		}
	}

	return "", "", 0, false
}

func (s *Server) recordThreat(clientIP, clientName, domain string, qtype uint16, kind, reason string, blocked, sendNotify bool) {
	qtypeStr := dns.TypeToString[qtype]
	if qtypeStr == "" {
		qtypeStr = fmt.Sprintf("TYPE%d", qtype)
	}

	s.threatMu.Lock()
	s.nextThreatID++
	ev := ThreatEvent{
		ID:         s.nextThreatID,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		ClientIP:   clientIP,
		ClientName: clientName,
		Domain:     domain,
		QueryType:  qtypeStr,
		Kind:       kind,
		Reason:     reason,
		Blocked:    blocked,
	}
	s.threats = append(s.threats, ev)
	if len(s.threats) > threatHistoryCap {
		s.threats = s.threats[len(s.threats)-threatHistoryCap:]
	}
	s.threatMu.Unlock()

	if sendNotify {
		s.notifyMu.RLock()
		n := s.notifier
		s.notifyMu.RUnlock()
		if n != nil {
			title := "Malware-DGA-Verdacht erkannt"
			if kind == ThreatKindTunneling {
				title = "DNS-Tunneling-Verdacht erkannt"
			}
			who := clientIP
			if clientName != "" {
				who = fmt.Sprintf("%s (%s)", clientName, clientIP)
			}
			action := "nur protokolliert"
			if blocked {
				action = "automatisch blockiert"
			}
			n.NotifyRateLimited("threat:"+kind+":"+clientIP, 15*time.Minute, notify.Message{
				Event: notify.EventThreat,
				Level: notify.LevelWarning,
				Title: title,
				Body:  fmt.Sprintf("Client: %s\nDomain: %s (%s)\n%s — %s.", who, domain, qtypeStr, reason, action),
			})
		}
	}
}

// RecentThreats returns detected DNS-Tunneling and Malware-DGA events, newest first.
func (s *Server) RecentThreats() []ThreatEvent {
	s.threatMu.Lock()
	defer s.threatMu.Unlock()
	if len(s.threats) == 0 {
		return []ThreatEvent{}
	}
	out := make([]ThreatEvent, len(s.threats))
	for i := range s.threats {
		out[i] = s.threats[len(s.threats)-1-i]
	}
	return out
}

// ClearThreats clears the in-memory threat detection event buffer.
func (s *Server) ClearThreats() {
	s.threatMu.Lock()
	s.threats = nil
	s.threatMu.Unlock()
}
