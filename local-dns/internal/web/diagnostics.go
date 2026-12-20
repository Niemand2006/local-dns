package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/cluster"
	"local-dns/internal/config"
	"local-dns/internal/querylog"
)

// --- 30-Day Persistent History, Multi-Site Cluster Stats & CSV Export ---

func (s *Server) handleGetStatsHistory(w http.ResponseWriter, r *http.Request) {
	days := parseHistoryDays(r.URL.Query().Get("days"))
	scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))

	var snap querylog.HistorySnapshot
	var sites []cluster.SiteStatsSummary

	if scope == "cluster" && s.cluster != nil {
		snap, sites = s.cluster.ClusterDailyHistory(days)
	} else {
		if s.querylog != nil {
			snap = s.querylog.DailyHistory(days)
		}
		if s.cluster != nil {
			_, sites = s.cluster.ClusterDailyHistory(days)
		}
		scope = "local"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"scope":   scope,
		"history": snap,
		"sites":   sites,
	})
}

func (s *Server) handleExportStatsCSV(w http.ResponseWriter, r *http.Request) {
	days := parseHistoryDays(r.URL.Query().Get("days"))
	scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))

	var snap querylog.HistorySnapshot
	if scope == "cluster" && s.cluster != nil {
		snap, _ = s.cluster.ClusterDailyHistory(days)
	} else if s.querylog != nil {
		snap = s.querylog.DailyHistory(days)
		scope = "local"
	}

	csvText := querylog.FormatHistoryCSV(snap)
	filename := fmt.Sprintf("localdns-stats-%s-%dd.csv", scope, days)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(csvText))
}

func parseHistoryDays(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 {
		return 7
	}
	if n > 30 {
		return 30
	}
	return n
}

// --- Built-in Diagnose-Center (dig-style DNS Lookup & External 443/853 Self-Check) ---

func (s *Server) handleGetUpstreamStats(w http.ResponseWriter, r *http.Request) {
	if s.dns == nil {
		writeError(w, http.StatusServiceUnavailable, "DNS-Server nicht initialisiert")
		return
	}
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"smart_upstream_enabled": cfg.SmartUpstreamEnabled,
		"upstreams":              s.dns.UpstreamStats(),
	})
}

func (s *Server) handleProbeUpstreams(w http.ResponseWriter, r *http.Request) {
	if s.dns == nil {
		writeError(w, http.StatusServiceUnavailable, "DNS-Server nicht initialisiert")
		return
	}
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"smart_upstream_enabled": cfg.SmartUpstreamEnabled,
		"upstreams":              s.dns.ProbeUpstreams(),
	})
}

func (s *Server) handleDiagnosticDNS(w http.ResponseWriter, r *http.Request) {
	if s.dns == nil {
		writeError(w, http.StatusServiceUnavailable, "DNS-Server nicht initialisiert")
		return
	}
	var body struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
		Mode   string `json:"mode"` // "local" or "upstream"
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine Domain eingeben")
		return
	}

	qtype := parseDiagnosticQType(body.Type)
	// Convenience: if PTR requested for a raw IP address, auto-convert to reverse arpa name!
	if qtype == dns.TypePTR {
		if ip := net.ParseIP(domain); ip != nil {
			if arpa, err := dns.ReverseAddr(ip.String()); err == nil {
				domain = strings.TrimSuffix(arpa, ".")
			}
		}
	}

	directUpstream := strings.EqualFold(strings.TrimSpace(body.Mode), "upstream")
	res, err := s.dns.DiagnosticLookup(domain, qtype, directUpstream)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func parseDiagnosticQType(raw string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "AAAA":
		return dns.TypeAAAA
	case "CNAME":
		return dns.TypeCNAME
	case "MX":
		return dns.TypeMX
	case "TXT":
		return dns.TypeTXT
	case "PTR":
		return dns.TypePTR
	case "NS":
		return dns.TypeNS
	case "SRV":
		return dns.TypeSRV
	default:
		return dns.TypeA
	}
}

type probeCheck struct {
	OK           bool     `json:"ok"`
	Target       string   `json:"target"`
	LatencyMs    float64  `json:"latency_ms"`
	Message      string   `json:"message"`
	CertSubject  string   `json:"cert_subject,omitempty"`
	CertIssuer   string   `json:"cert_issuer,omitempty"`
	CertDaysLeft int      `json:"cert_days_left,omitempty"`
	CertMatches  bool     `json:"cert_matches,omitempty"`
	CertDNSNames []string `json:"cert_dns_names,omitempty"`
}

// handleDiagnosticReachability performs a live self-check of DNS resolution, HTTPS (port 443),
// and Android Private DNS / DoT (port 853) + wildcard certificate verification.
func (s *Server) handleDiagnosticReachability(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain      string `json:"domain"`
		ClientToken string `json:"client_token"`
		HTTPSPort   int    `json:"https_port"`
		DoTPort     int    `json:"dot_port"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := s.store.Snapshot()
	domain := strings.TrimPrefix(config.NormalizeDomain(body.Domain), "*.")
	if domain == "" {
		domain = effectiveRemoteBaseDomain(cfg)
	}
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine Domain angeben (z. B. meinedomain.de)")
		return
	}
	if err := config.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige Domain: "+err.Error())
		return
	}

	httpsPort := body.HTTPSPort
	if httpsPort <= 0 || httpsPort > 65535 {
		httpsPort = portFromAddr(cfg.TLS.HTTPSAddr, 443)
	}
	dotPort := body.DoTPort
	if dotPort <= 0 || dotPort > 65535 {
		dotPort = portFromAddr(cfg.RemoteDNS.DoTAddr, 853)
	}

	dotSNI := "check." + domain
	if tok := strings.ToLower(strings.TrimSpace(body.ClientToken)); tok != "" {
		cleanTok := true
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				cleanTok = false
				break
			}
		}
		if cleanTok && len(tok) <= 63 {
			dotSNI = tok + "." + domain
		}
	} else if len(cfg.RemoteDNS.Clients) > 0 {
		for _, c := range cfg.RemoteDNS.Clients {
			if c.Enabled && c.Token != "" {
				dotSNI = c.Token + "." + domain
				break
			}
		}
	}

	probeCtx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	// 1. Public DNS Resolution (A / AAAA)
	dnsStart := time.Now()
	ips, dnsErr := net.DefaultResolver.LookupIPAddr(probeCtx, domain)
	dnsProbe := probeCheck{
		Target:    domain,
		LatencyMs: float64(time.Since(dnsStart).Microseconds()) / 1000.0,
	}
	var resolvedIPs []string
	if dnsErr != nil || len(ips) == 0 {
		dnsProbe.OK = false
		if dnsErr != nil {
			dnsProbe.Message = "DNS-Auflösung fehlgeschlagen: " + dnsErr.Error()
		} else {
			dnsProbe.Message = "Keine A/AAAA-Records gefunden"
		}
	} else {
		for _, ip := range ips {
			resolvedIPs = append(resolvedIPs, ip.IP.String())
		}
		dnsProbe.OK = true
		dnsProbe.Message = "Aufgelöst auf: " + strings.Join(resolvedIPs, ", ")
	}

	// 2. HTTPS / DoH Port TLS Probe
	httpsProbe := probeTLSService(probeCtx, domain, httpsPort, domain)

	// 3. Android DoT Port TLS + Wildcard SNI Probe
	dotProbe := probeTLSService(probeCtx, domain, dotPort, dotSNI)

	writeJSON(w, http.StatusOK, map[string]any{
		"domain":       domain,
		"dot_sni":      dotSNI,
		"resolved_ips": resolvedIPs,
		"dns":          dnsProbe,
		"https":        httpsProbe,
		"dot":          dotProbe,
	})
}

func probeTLSService(ctx context.Context, connectHost string, port int, sni string) probeCheck {
	addr := net.JoinHostPort(connectHost, strconv.Itoa(port))
	res := probeCheck{Target: fmt.Sprintf("%s (SNI: %s)", addr, sni)}
	start := time.Now()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
		res.OK = false
		res.Message = fmt.Sprintf("Port %d nicht erreichbar: %v", port, err)
		return res
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // inspect peer certificate chain & verify hostname explicitly below
	})
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
		res.OK = false
		res.Message = "TLS-Handshake fehlgeschlagen: " + err.Error()
		return res
	}
	res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		res.OK = false
		res.Message = "Kein Server-Zertifikat empfangen"
		return res
	}
	leaf := state.PeerCertificates[0]
	res.CertSubject = leaf.Subject.CommonName
	if res.CertSubject == "" && len(leaf.DNSNames) > 0 {
		res.CertSubject = leaf.DNSNames[0]
	}
	res.CertIssuer = leaf.Issuer.CommonName
	if res.CertIssuer == "" && len(leaf.Issuer.Organization) > 0 {
		res.CertIssuer = leaf.Issuer.Organization[0]
	}
	res.CertDaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	res.CertDNSNames = append([]string(nil), leaf.DNSNames...)

	if verifyErr := leaf.VerifyHostname(sni); verifyErr != nil {
		res.CertMatches = false
		res.OK = false
		res.Message = fmt.Sprintf("Port %d offen, aber Zertifikat passt NICHT zu %s (%v)", port, sni, verifyErr)
		return res
	}
	res.CertMatches = true
	if res.CertDaysLeft <= 0 {
		res.OK = false
		res.Message = fmt.Sprintf("Port %d offen, aber Zertifikat ist ABGELAUFEN!", port)
		return res
	}
	res.OK = true
	res.Message = fmt.Sprintf("Erreichbar & gültiges Zertifikat für %s (noch %d Tage gültig, Aussteller: %s)", sni, res.CertDaysLeft, res.CertIssuer)
	return res
}

func portFromAddr(addr string, fallback int) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fallback
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return fallback
	}
	return p
}
