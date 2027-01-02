package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/blocklist"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/notify"
	"local-dns/internal/querylog"
)

const (
	blockTTL        = 60
	upstreamTimeout = 2500 * time.Millisecond

	// HealthProbeDomain is answered locally on loopback without query-log noise for /health/dns probes.
	HealthProbeDomain = "health.localdns.internal"
)

// Server serves DNS requests over both UDP and TCP with local records (exact + wildcard),
// per-group service blocking, blocklist NULL-blocking, in-memory TTL cache,
// conditional forwarding, and plain/DoT/DoH upstream forwarding.
type Server struct {
	mu        sync.Mutex
	addr      string
	store     *config.Store
	blocklist *blocklist.Manager
	devices   *devices.Manager
	querylog  *querylog.Log

	mux       *dns.ServeMux
	udpServer *dns.Server
	tcpServer *dns.Server
	resolver  *upstreamResolver
	cache     *dnsCache

	dotMu       sync.Mutex
	dotListener net.Listener
	dotAddr     string
	dotRunning  bool
	dotError    string
	dotConns    map[net.Conn]struct{}
	dotSem      chan struct{}

	remoteStatsMu sync.RWMutex
	remoteStats   map[string]*RemoteClientStats

	dynMu           sync.RWMutex
	dynamicResolver func(r *dns.Msg, q dns.Question, domain string) (*dns.Msg, string, string, bool)

	suspiciousMu sync.RWMutex
	onSuspicious func(remoteAddr, host string, statusCode int)

	notifyMu sync.RWMutex
	notifier *notify.Manager

	threatMu     sync.Mutex
	threats      []ThreatEvent
	nextThreatID int64

	prefetchSem chan struct{}
}

// SetNotifier attaches an optional push notification manager for security alerts (e.g. DNS-Rebinding blocks).
func (s *Server) SetNotifier(n *notify.Manager) {
	s.notifyMu.Lock()
	s.notifier = n
	s.notifyMu.Unlock()
}

func (s *Server) notifyRebindingBlocked(domain, clientIP, badIP string) {
	s.notifyMu.RLock()
	n := s.notifier
	s.notifyMu.RUnlock()
	if n == nil {
		return
	}
	n.NotifyRateLimited("rebinding:"+domain, 15*time.Minute, notify.Message{
		Event: notify.EventDNSRebinding,
		Level: notify.LevelWarning,
		Title: "DNS-Rebinding-Angriff blockiert",
		Body:  fmt.Sprintf("Domain %s lieferte private IP %s (Client: %s) — mit REFUSED blockiert.", domain, badIP, clientIP),
	})
}

// SetSuspiciousCallback registers an optional hook (e.g. proxy.Router.RecordSuspicious) called on
// unauthorized DoT SNI / DoH token probes so Mini-Fail2Ban can auto-ban scanners.
func (s *Server) SetSuspiciousCallback(fn func(remoteAddr, host string, statusCode int)) {
	s.suspiciousMu.Lock()
	s.onSuspicious = fn
	s.suspiciousMu.Unlock()
}

func (s *Server) reportSuspicious(remoteAddr, host string, statusCode int) {
	s.suspiciousMu.RLock()
	fn := s.onSuspicious
	s.suspiciousMu.RUnlock()
	if fn != nil {
		fn(remoteAddr, host, statusCode)
	}
}

// SetDynamicResolver registers an optional in-memory DNS resolver (e.g. MikroTik DHCP/DNS sync)
// queried right after manual LocalRecords and before blocklists/upstreams.
func (s *Server) SetDynamicResolver(fn func(r *dns.Msg, q dns.Question, domain string) (*dns.Msg, string, string, bool)) {
	s.dynMu.Lock()
	s.dynamicResolver = fn
	s.dynMu.Unlock()
}

// New creates a new DNS server instance bound to addr.
func New(addr string, store *config.Store, bl *blocklist.Manager, dev *devices.Manager, ql *querylog.Log) *Server {
	s := &Server{
		addr:        addr,
		store:       store,
		blocklist:   bl,
		devices:     dev,
		querylog:    ql,
		resolver:    newUpstreamResolver(),
		cache:       newDNSCache(),
		dotConns:    make(map[net.Conn]struct{}),
		dotSem:      make(chan struct{}, 512),
		remoteStats: make(map[string]*RemoteClientStats),
		prefetchSem: make(chan struct{}, 8),
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleDNS)
	s.mux = mux

	s.udpServer, s.tcpServer = s.newListeners(addr)
	return s
}

func (s *Server) newListeners(addr string) (*dns.Server, *dns.Server) {
	udp := &dns.Server{
		Addr:         addr,
		Net:          "udp",
		Handler:      s.mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	tcp := &dns.Server{
		Addr:         addr,
		Net:          "tcp",
		Handler:      s.mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	return udp, tcp
}

func startDNSPair(addr string, udpSrv, tcpSrv *dns.Server) error {
	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpErr := make(chan error, 1)
	tcpErr := make(chan error, 1)

	udpSrv.NotifyStartedFunc = func() { close(udpReady) }
	tcpSrv.NotifyStartedFunc = func() { close(tcpReady) }

	go func() {
		if err := udpSrv.ListenAndServe(); err != nil {
			udpErr <- err
		}
	}()
	go func() {
		if err := tcpSrv.ListenAndServe(); err != nil {
			tcpErr <- err
		}
	}()

	select {
	case <-udpReady:
	case err := <-udpErr:
		_ = tcpSrv.Shutdown()
		return fmt.Errorf("UDP-DNS-Server auf %s konnte nicht gestartet werden: %w", addr, err)
	}

	select {
	case <-tcpReady:
	case err := <-tcpErr:
		_ = udpSrv.Shutdown()
		return fmt.Errorf("TCP-DNS-Server auf %s konnte nicht gestartet werden: %w", addr, err)
	}

	return nil
}

// Start launches the UDP and TCP DNS listeners and waits until both are bound or fail.
func (s *Server) Start() error {
	s.mu.Lock()
	addr := s.addr
	udpSrv := s.udpServer
	tcpSrv := s.tcpServer
	s.mu.Unlock()
	return startDNSPair(addr, udpSrv, tcpSrv)
}

// Rebind starts fresh UDP and TCP listeners on newAddr and gracefully shuts down the previous listeners.
// If binding newAddr fails, the existing DNS server remains active without interruption.
func (s *Server) Rebind(newAddr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if newAddr == s.addr {
		return nil
	}

	nextUDP, nextTCP := s.newListeners(newAddr)
	if err := startDNSPair(newAddr, nextUDP, nextTCP); err != nil {
		return err
	}

	oldUDP, oldTCP, oldAddr := s.udpServer, s.tcpServer, s.addr
	s.udpServer = nextUDP
	s.tcpServer = nextTCP
	s.addr = newAddr

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if oldUDP != nil {
			_ = oldUDP.ShutdownContext(ctx)
		}
		if oldTCP != nil {
			_ = oldTCP.ShutdownContext(ctx)
		}
		log.Printf("[dns] Listener erfolgreich von %s auf %s umgestellt.", oldAddr, newAddr)
	}()

	return nil
}

// HealthProbe sends a real loopback UDP DNS query for HealthProbeDomain and measures round-trip latency.
func (s *Server) HealthProbe(ctx context.Context) (time.Duration, error) {
	s.mu.Lock()
	udpSrv := s.udpServer
	s.mu.Unlock()
	if udpSrv == nil || udpSrv.PacketConn == nil {
		return 0, errors.New("DNS-UDP-Listener läuft nicht")
	}
	localAddr := udpSrv.PacketConn.LocalAddr().String()
	host, port, err := net.SplitHostPort(localAddr)
	if err != nil || port == "" {
		return 0, fmt.Errorf("ungültige DNS-Listen-Adresse: %q", localAddr)
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	target := net.JoinHostPort(host, port)

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(HealthProbeDomain), dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}

	start := time.Now()
	resp, _, err := client.ExchangeContext(ctx, msg, target)
	lat := time.Since(start)
	if err != nil {
		return lat, fmt.Errorf("DNS-Health-Probe fehlgeschlagen: %w", err)
	}
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		return lat, errors.New("DNS-Health-Probe lieferte keine gültige Antwort")
	}
	return lat, nil
}

// Addr returns the currently bound DNS listen address.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Shutdown gracefully stops UDP, TCP, and DoT DNS listeners.
func (s *Server) Shutdown(ctx context.Context) error {
	s.StopDoT()
	s.mu.Lock()
	udpSrv := s.udpServer
	tcpSrv := s.tcpServer
	s.mu.Unlock()

	var errs []error
	if udpSrv != nil {
		if err := udpSrv.ShutdownContext(ctx); err != nil {
			errs = append(errs, fmt.Errorf("udp shutdown: %w", err))
		}
	}
	if tcpSrv != nil {
		if err := tcpSrv.ShutdownContext(ctx); err != nil {
			errs = append(errs, fmt.Errorf("tcp shutdown: %w", err))
		}
	}
	return errors.Join(errs...)
}

// ClearCache flushes all cached DNS entries.
func (s *Server) ClearCache() {
	s.cache.Clear()
}

// CacheStats returns live DNS cache statistics.
func (s *Server) CacheStats() CacheStats {
	cfg := s.store.Snapshot()
	return s.cache.Stats(cfg.CacheEnabled, cfg.CacheMaxEntries, cfg.CachePrefetchEnabled, cfg.CacheServeStaleEnabled)
}

// SeedCacheStats restores persisted DNS cache hit/miss counters on startup.
func (s *Server) SeedCacheStats(hits, misses uint64) {
	s.cache.SeedStats(hits, misses)
}

// CacheCounters returns the live DNS cache hit and miss counters for persistence.
func (s *Server) CacheCounters() (hits, misses uint64) {
	return s.cache.Counters()
}

// SaveCache persists non-expired DNS cache entries to disk for warm restarts.
func (s *Server) SaveCache(path string) error {
	return s.cache.SaveToFile(path)
}

// LoadCache restores still-valid DNS cache entries saved before a restart.
func (s *Server) LoadCache(path string) (int, error) {
	cfg := s.store.Snapshot()
	if !cfg.CacheEnabled {
		return 0, nil
	}
	return s.cache.LoadFromFile(path, cfg.CacheMaxEntries)
}

func (s *Server) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	// Drop unsolicited DNS response packets to prevent reflection/loop abuse.
	if r == nil || r.Response {
		return
	}

	clientIP := extractClientIP(w.RemoteAddr())
	useTCP := w.RemoteAddr() != nil && strings.HasPrefix(w.RemoteAddr().Network(), "tcp")

	// Fast-path loopback health probe: zero query-log noise, zero upstream dependency.
	if len(r.Question) == 1 && (clientIP == "127.0.0.1" || clientIP == "::1") && config.NormalizeDomain(r.Question[0].Name) == HealthProbeDomain {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Authoritative = true
		if r.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
				A:   net.ParseIP("127.0.0.1").To4(),
			})
		}
		writeDNSReply(w, r, resp)
		return
	}

	// Port-53 Client-ACL: refuse/drop unauthorized external clients so plain DNS never becomes an open resolver.
	cfg := s.store.Snapshot()
	if !isClientAllowedByACL(clientIP, cfg) {
		dom := ""
		qt := ""
		if len(r.Question) > 0 {
			dom = config.NormalizeDomain(r.Question[0].Name)
			qt = queryTypeName(r.Question[0].Qtype)
		}
		s.querylog.Record(querylog.Entry{
			Timestamp: time.Now().UTC(),
			ClientIP:  clientIP,
			Domain:    dom,
			QueryType: qt,
			Status:    querylog.StatusBlocked,
			Reason:    "Port-53 Client-ACL abgelehnt",
			Answer:    "DROP/REFUSED",
		})
		if useTCP {
			ref := new(dns.Msg)
			ref.SetRcode(r, dns.RcodeRefused)
			writeDNSReply(w, r, ref)
		}
		return
	}

	var devDecision devices.PolicyDecision
	if len(r.Question) > 0 {
		domain := config.NormalizeDomain(r.Question[0].Name)
		if s.devices != nil {
			devDecision = s.devices.Evaluate(clientIP, domain)
		} else {
			devDecision.Client.IP = clientIP
		}
	}

	resp, _ := s.resolveQuery(r, clientIP, devDecision, useTCP, false)
	if resp != nil {
		writeDNSReply(w, r, resp)
	}
}

// resolveQuery processes a DNS request through Split-Horizon local records, MikroTik dynamic DNS,
// temp-allows, per-group whitelist/blocks, SafeSearch rewrites, global blocklists, TTL cache
// (with Prefetch & Serve-Stale), conditional forwarding, upstreams, DNS-Rebinding protection, and CNAME cloaking.
// The second return value reports whether the query was blocked.
func (s *Server) resolveQuery(r *dns.Msg, clientIP string, devDecision devices.PolicyDecision, useTCP bool, isRemote bool) (*dns.Msg, bool) {
	if r == nil || r.Response {
		return nil, false
	}
	start := time.Now()

	if len(r.Question) == 0 {
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeFormatError)
		return resp, false
	}

	q := r.Question[0]
	domain := config.NormalizeDomain(q.Name)
	qtype := queryTypeName(q.Qtype)
	cfg := s.store.Snapshot()
	now := time.Now()

	recordEntry := func(status, reason, answer string, cached bool) {
		s.querylog.Record(querylog.Entry{
			Timestamp:  time.Now().UTC(),
			ClientIP:   clientIP,
			ClientMAC:  devDecision.Client.MAC,
			ClientName: devDecision.Client.Name,
			Groups:     devDecision.Client.GroupNames,
			Remote:     isRemote,
			Domain:     domain,
			QueryType:  qtype,
			Status:     status,
			Reason:     reason,
			Answer:     answer,
			DurationMs: elapsedMs(start),
			Cached:     cached,
		})
	}

	// 1. Check custom local DNS records first (Split-Horizon filtered by LAN vs Remote; never leaked to upstream).
	scopedRecords := filterLocalRecordsByScope(cfg.LocalRecords, isRemote)
	if resp, answerSummary, ok := resolveLocalRecord(r, q, domain, scopedRecords); ok {
		reason := "Lokaler DNS-Eintrag"
		if isRemote {
			reason = "Lokaler DNS-Eintrag (Unterwegs)"
		}
		recordEntry(querylog.StatusLocal, reason, answerSummary, false)
		return resp, false
	}

	// 1b. Check dynamic in-memory DNS records (e.g. synced MikroTik RouterOS DHCP leases / static DNS).
	s.dynMu.RLock()
	dynRes := s.dynamicResolver
	s.dynMu.RUnlock()
	if dynRes != nil {
		if resp, answerSummary, reason, ok := dynRes(r, q, domain); ok {
			recordEntry(querylog.StatusLocal, reason, answerSummary, false)
			return resp, false
		}
	}

	// 1b2. Automatic Reverse-DNS (PTR) fallback for LocalDNS's own interface IPs so nslookup shows the host name instead of "UnKnown".
	if !isRemote && q.Qtype == dns.TypePTR {
		if resp, answerSummary, ok := resolveSelfPTR(r, q, domain, cfg); ok {
			recordEntry(querylog.StatusLocal, "Lokaler DNS-Server (PTR)", answerSummary, false)
			return resp, false
		}
	}

	// 1c. Anti-Bypass Canary Domains (Firefox DoH canary, Apple iCloud Private Relay, RFC 9462 DDR).
	// Always respond with NXDOMAIN per Mozilla/Apple/RFC 9462 specs so clients cleanly fall back to LocalDNS.
	if canaryReason, isCanary := matchBypassCanary(domain, cfg); isCanary {
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeNameError)
		resp.RecursionAvailable = true
		recordEntry(querylog.StatusBlocked, canaryReason, "NXDOMAIN", false)
		return resp, true
	}

	// 2. Evaluate temporary allow rules (domain-specific or "*" client/group bypass).
	tempBypassAll, tempAllowDomain, tempReason := devices.MatchTempAllows(cfg.TempAllows, devDecision.Client, domain, now)
	blockingExempt := devDecision.BypassBlocklists || tempBypassAll || tempAllowDomain || devDecision.GroupAllowed

	// 2b. Check per-device / per-group service & domain blocks (suppressed by group whitelist or temp allow).
	if devDecision.Blocked && !tempBypassAll && !tempAllowDomain && !devDecision.GroupAllowed {
		resp, answerSummary := buildBlockedResponse(r, q, cfg.BlockMode)
		recordEntry(querylog.StatusBlocked, devDecision.Reason, answerSummary, false)
		return resp, true
	}

	// 2c. Apply per-group SafeSearch / YouTube Restricted Mode DNS rewrite (kept active unless tempBypassAll).
	if devDecision.RewriteTarget != "" && !tempBypassAll {
		resp, summary, err := s.resolveSafeSearchRewrite(r, q, devDecision.RewriteTarget, cfg, useTCP)
		if err == nil && resp != nil {
			recordEntry(querylog.StatusLocal, devDecision.RewriteReason+" → "+devDecision.RewriteTarget, summary, false)
			return resp, false
		}
	}

	// 3. Check global blocklists if active (not disabled, not paused, and not bypassed/whitelisted).
	if cfg.IsBlockingActive(now) && !blockingExempt {
		if blocked, source := s.blocklist.IsBlocked(domain); blocked {
			resp, answerSummary := buildBlockedResponse(r, q, cfg.BlockMode)
			recordEntry(querylog.StatusBlocked, source, answerSummary, false)
			return resp, true
		}
	}

	// 3b. Heuristic DNS-Tunneling & Malware-DGA detection.
	if cfg.ThreatDetectionEnabled && !blockingExempt && !(s.blocklist != nil && s.blocklist.IsWhitelisted(domain)) {
		if kind, reason, _, suspicious := AnalyzeDomainThreat(domain, q.Qtype); suspicious {
			s.recordThreat(clientIP, devDecision.Client.Name, domain, q.Qtype, kind, reason, cfg.ThreatAutoBlock, cfg.Notify.OnThreatDetected)
			if cfg.ThreatAutoBlock {
				resp, answerSummary := buildBlockedResponse(r, q, cfg.BlockMode)
				recordEntry(querylog.StatusBlocked, reason, answerSummary, false)
				return resp, true
			}
		}
	}

	cnameExempt := blockingExempt || (s.blocklist != nil && s.blocklist.IsWhitelisted(domain))
	checkRebinding := func(reply *dns.Msg, isCond bool) (string, bool) {
		if isCond || !cfg.DNSRebindingProtection || isRebindingAllowlisted(domain, cfg.DNSRebindingAllowlist) {
			return "", false
		}
		if badIP := FindRebindingIP(reply); badIP != "" {
			return badIP, true
		}
		return "", false
	}
	checkCNAME := func(reply *dns.Msg) (string, string, bool) {
		if !cfg.CNAMECloakingEnabled || !cfg.IsBlockingActive(now) || cnameExempt {
			return "", "", false
		}
		if target, source := s.findBlockedCNAME(reply); target != "" {
			return target, source, true
		}
		return "", "", false
	}

	// 4. Check in-memory TTL cache (with Prefetch & RFC 8767 Serve-Stale fallback).
	var staleReply *dns.Msg
	var staleIsCond bool
	if cfg.CacheEnabled {
		lookup := s.cache.Lookup(domain, q.Qtype, q.Qclass, now, cfg.CacheServeStaleEnabled, cfg.CachePrefetchEnabled)
		if lookup.hit {
			if badIP, bad := checkRebinding(lookup.reply, lookup.isConditional); bad {
				resp := buildRebindingResponse(r)
				recordEntry(querylog.StatusBlocked, fmt.Sprintf("DNS-Rebinding-Schutz (%s)", badIP), "REFUSED", false)
				return resp, true
			}
			if target, source, bad := checkCNAME(lookup.reply); bad {
				resp, answerSummary := buildBlockedResponse(r, q, cfg.BlockMode)
				recordEntry(querylog.StatusBlocked, fmt.Sprintf("CNAME-Cloaking: %s (%s)", target, source), answerSummary, false)
				return resp, true
			}
			if lookup.needPrefetch {
				s.triggerPrefetch(q, domain, useTCP, s.cache.Generation())
			}
			lookup.reply.Id = r.Id
			reason := formatCacheReason(lookup.remTTL)
			if tempReason != "" {
				reason = tempReason + " · " + reason
			} else if devDecision.GroupAllowed && devDecision.AllowReason != "" {
				reason = devDecision.AllowReason + " · " + reason
			}
			recordEntry(querylog.StatusAllowed, reason, summarizeAnswers(lookup.reply), true)
			return lookup.reply, false
		}
		staleReply = lookup.staleReply
		staleIsCond = lookup.isConditional
	}

	// 5. Check Conditional Forwarding rules (e.g. *.fritz.box -> router, *.in-addr.arpa -> router).
	targetUpstreams := cfg.Upstreams
	if len(devDecision.Upstreams) > 0 {
		targetUpstreams = devDecision.Upstreams
	}
	isConditional := false
	if cfServer, matched := matchConditionalForward(domain, cfg.ConditionalForwards, cfg.RouterAddr); matched {
		targetUpstreams = []string{cfServer}
		isConditional = true
	}

	// 6. Forward query to target upstream DNS server(s).
	reply, usedUpstream, err := s.forwardUpstream(r, targetUpstreams, useTCP)
	if err != nil {
		// RFC 8767 Serve-Stale fallback when upstream is unreachable.
		if cfg.CacheEnabled && cfg.CacheServeStaleEnabled && staleReply != nil {
			if badIP, bad := checkRebinding(staleReply, staleIsCond); bad {
				resp := buildRebindingResponse(r)
				recordEntry(querylog.StatusBlocked, fmt.Sprintf("DNS-Rebinding-Schutz (%s)", badIP), "REFUSED", false)
				return resp, true
			}
			if target, source, bad := checkCNAME(staleReply); bad {
				resp, answerSummary := buildBlockedResponse(r, q, cfg.BlockMode)
				recordEntry(querylog.StatusBlocked, fmt.Sprintf("CNAME-Cloaking: %s (%s)", target, source), answerSummary, false)
				return resp, true
			}
			s.cache.RecordStaleHit()
			staleReply.Id = r.Id
			recordEntry(querylog.StatusAllowed, "Cache (Serve-Stale)", summarizeAnswers(staleReply), true)
			return staleReply, false
		}

		log.Printf("[dns] Upstream-Fehler für %s (%s): %v", domain, qtype, err)
		fail := new(dns.Msg)
		fail.SetRcode(r, dns.RcodeServerFailure)
		fail.RecursionAvailable = true
		recordEntry(querylog.StatusError, "Upstream nicht erreichbar", "SERVFAIL", false)
		return fail, false
	}

	// 6a. DNS-Rebinding Protection FIRST (only for public upstream replies; never bypassed by allowlists/groups).
	if badIP, bad := checkRebinding(reply, isConditional); bad {
		resp := buildRebindingResponse(r)
		recordEntry(querylog.StatusBlocked, fmt.Sprintf("DNS-Rebinding-Schutz (%s)", badIP), "REFUSED", false)
		s.notifyRebindingBlocked(domain, clientIP, badIP)
		return resp, true
	}

	// Store valid non-rebinding reply in cache before per-client CNAME blocking so Step 4 can serve it
	// while still enforcing CNAME-cloaking per client without duplicate upstream roundtrips.
	if cfg.CacheEnabled {
		s.cache.SetTTLBounds(time.Duration(cfg.CacheMinTTLSec)*time.Second, time.Duration(cfg.CacheMaxTTLSec)*time.Second)
		staleMaxAge := time.Duration(cfg.CacheServeStaleMaxAgeSec) * time.Second
		s.cache.PutWithOptions(domain, q.Qtype, q.Qclass, reply, cfg.CacheMaxEntries, staleMaxAge, isConditional, time.Now())
	}

	// 6b. CNAME-Cloaking protection: inspect every CNAME target in the upstream answer against
	// global blocklists (unless the original queried domain is explicitly whitelisted or bypassed).
	if cloakedTarget, source, bad := checkCNAME(reply); bad {
		resp, answerSummary := buildBlockedResponse(r, q, cfg.BlockMode)
		recordEntry(querylog.StatusBlocked, fmt.Sprintf("CNAME-Cloaking: %s (%s)", cloakedTarget, source), answerSummary, false)
		return resp, true
	}

	reply.Id = r.Id

	reason := usedUpstream
	if isConditional {
		reason = "Forward → " + usedUpstream
	}
	if tempReason != "" {
		reason = tempReason + " · " + reason
	} else if devDecision.GroupAllowed && devDecision.AllowReason != "" {
		reason = devDecision.AllowReason + " · " + reason
	}

	recordEntry(querylog.StatusAllowed, reason, summarizeAnswers(reply), false)
	return reply, false
}

// triggerPrefetch refreshes a hot cache entry asynchronously with bounded concurrency,
// using a clean upstream query (never leaking client EDNS0 options), preserving conditional-forwarding
// routing, DNS-Rebinding protection, and cache clear-generation safety.
func (s *Server) triggerPrefetch(q dns.Question, domain string, useTCP bool, gen uint64) {
	select {
	case s.prefetchSem <- struct{}{}:
	default:
		s.cache.FinishPrefetch(domain, q.Qtype, q.Qclass)
		return
	}

	go func() {
		defer func() {
			<-s.prefetchSem
			s.cache.FinishPrefetch(domain, q.Qtype, q.Qclass)
		}()

		cfg := s.store.Snapshot()
		if !cfg.CacheEnabled || !cfg.CachePrefetchEnabled {
			return
		}
		targetUpstreams := cfg.Upstreams
		isConditional := false
		if cfServer, matched := matchConditionalForward(domain, cfg.ConditionalForwards, cfg.RouterAddr); matched {
			targetUpstreams = []string{cfServer}
			isConditional = true
		}

		cleanReq := new(dns.Msg)
		cleanReq.SetQuestion(q.Name, q.Qtype)
		cleanReq.Question[0].Qclass = q.Qclass
		cleanReq.RecursionDesired = true

		reply, _, err := s.forwardUpstream(cleanReq, targetUpstreams, useTCP)
		if err != nil || reply == nil {
			return
		}
		if !isConditional && cfg.DNSRebindingProtection && !isRebindingAllowlisted(domain, cfg.DNSRebindingAllowlist) {
			if FindRebindingIP(reply) != "" {
				return
			}
		}
		staleMaxAge := time.Duration(cfg.CacheServeStaleMaxAgeSec) * time.Second
		if s.cache.PutIfGeneration(gen, domain, q.Qtype, q.Qclass, reply, cfg.CacheMaxEntries, staleMaxAge, isConditional, time.Now()) {
			s.cache.RecordPrefetch()
		}
	}()
}

// filterLocalRecordsByScope filters local DNS records for Split-Horizon DNS (LAN vs Remote DoT/DoH).
func filterLocalRecordsByScope(records []config.LocalRecord, isRemote bool) []config.LocalRecord {
	if len(records) == 0 {
		return nil
	}
	out := make([]config.LocalRecord, 0, len(records))
	for _, rec := range records {
		scope := config.NormalizeLocalRecordScope(rec.Scope)
		switch scope {
		case config.LocalRecordScopeLAN:
			if isRemote {
				continue
			}
		case config.LocalRecordScopeRemote:
			if !isRemote {
				continue
			}
		}
		out = append(out, rec)
	}
	return out
}

// FindRebindingIP inspects A/AAAA answers in reply and returns the first private/internal IP found.
// Uses netip.Addr.Unmap() so IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.1.1) are also caught.
func FindRebindingIP(reply *dns.Msg) string {
	if reply == nil {
		return ""
	}
	for _, rr := range reply.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if isRebindingAddr(addr) {
			return addr.String()
		}
	}
	return ""
}

func isRebindingAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return true
	}
	// Carrier-grade NAT 100.64.0.0/10 (RFC 6598) is also non-global private address space.
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	return false
}

func isRebindingAllowlisted(domain string, allowlist []string) bool {
	if domain == "" || len(allowlist) == 0 {
		return false
	}
	for _, entry := range allowlist {
		norm := config.NormalizeDomain(entry)
		norm = strings.TrimPrefix(norm, "*.")
		if norm == "" {
			continue
		}
		if domain == norm || strings.HasSuffix(domain, "."+norm) {
			return true
		}
	}
	return false
}

func buildRebindingResponse(r *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetRcode(r, dns.RcodeRefused)
	resp.RecursionAvailable = true
	return resp
}

// matchBypassCanary detects standards-based DNS bypass canary domains (Mozilla Firefox DoH,
// Apple iCloud Private Relay, and RFC 9462 DDR auto-upgrade) that require NXDOMAIN.
func matchBypassCanary(domain string, cfg config.Config) (string, bool) {
	if domain == "" {
		return "", false
	}
	if cfg.BlockFirefoxCanary && domain == "use-application-dns.net" {
		return "Anti-Bypass: Firefox DoH-Canary", true
	}
	if cfg.BlockApplePrivateRelay && (domain == "mask.icloud.com" || domain == "mask-h2.icloud.com" || domain == "mask-api.icloud.com") {
		return "Anti-Bypass: Apple iCloud Private Relay", true
	}
	if cfg.BlockDDR && domain == "_dns.resolver.arpa" {
		return "Anti-Bypass: DDR Auto-Upgrade (RFC 9462)", true
	}
	return "", false
}

// isClientAllowedByACL checks whether a plain UDP/TCP port-53 client IP is permitted by DNSAllowedCIDRs.
// Loopback addresses are always allowed so local diagnostics never lock themselves out.
func isClientAllowedByACL(clientIP string, cfg config.Config) bool {
	if !cfg.DNSACLEnabled || len(cfg.DNSAllowedCIDRs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, entry := range cfg.DNSAllowedCIDRs {
		if pfx, err := netip.ParsePrefix(entry); err == nil {
			if pfx.Contains(addr) {
				return true
			}
			continue
		}
		if single, err := netip.ParseAddr(entry); err == nil {
			if single.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

// findBlockedCNAME inspects all CNAME records in an upstream DNS reply and returns the first target
// matched by active blocklists or regex rules (defeating first-party CNAME tracker cloaking).
func (s *Server) findBlockedCNAME(reply *dns.Msg) (string, string) {
	if reply == nil || s.blocklist == nil {
		return "", ""
	}
	for _, rr := range reply.Answer {
		cn, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		target := config.NormalizeDomain(cn.Target)
		if target == "" {
			continue
		}
		if blocked, source := s.blocklist.IsBlocked(target); blocked {
			return target, source
		}
	}
	return "", ""
}

// DiagnosticAnswer represents one DNS answer record for the Web UI diagnostic tool.
type DiagnosticAnswer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// DiagnosticResult contains detailed dig-style lookup output for the Diagnose-Center.
type DiagnosticResult struct {
	Domain       string             `json:"domain"`
	QueryType    string             `json:"query_type"`
	Mode         string             `json:"mode"` // "local" or "upstream"
	Rcode        string             `json:"rcode"`
	DurationMs   float64            `json:"duration_ms"`
	Blocked      bool               `json:"blocked"`
	BlockReason  string             `json:"block_reason,omitempty"`
	CNAMEChain   []string           `json:"cname_chain"`
	UpstreamUsed string             `json:"upstream_used,omitempty"`
	Answers      []DiagnosticAnswer `json:"answers"`
}

// DiagnosticLookup executes a live DNS query either through LocalDNS (with full blocking + CNAME cloaking)
// or directly against the configured upstream DNS servers for comparison.
func (s *Server) DiagnosticLookup(domain string, qtype uint16, directUpstream bool) (DiagnosticResult, error) {
	norm := config.NormalizeDomain(domain)
	if norm == "" {
		return DiagnosticResult{}, errors.New("Domain darf nicht leer sein")
	}
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(norm), qtype)
	req.RecursionDesired = true

	res := DiagnosticResult{
		Domain:     norm,
		QueryType:  queryTypeName(qtype),
		Mode:       "local",
		CNAMEChain: []string{},
		Answers:    []DiagnosticAnswer{},
	}

	start := time.Now()
	cfg := s.store.Snapshot()
	var reply *dns.Msg

	if directUpstream {
		res.Mode = "upstream"
		var used string
		var err error
		reply, used, err = s.forwardUpstream(req, cfg.Upstreams, false)
		res.DurationMs = elapsedMs(start)
		res.UpstreamUsed = used
		if err != nil {
			return res, fmt.Errorf("Upstream-Anfrage fehlgeschlagen: %w", err)
		}
	} else {
		// Check block reason upfront for clear diagnostic reporting
		if chk := s.blocklist.CheckDomain(norm); chk.Blocked && cfg.IsBlockingActive(time.Now()) {
			res.Blocked = true
			res.BlockReason = chk.Source
		}
		var wasBlocked bool
		reply, wasBlocked = s.resolveQuery(req, "127.0.0.1", devices.PolicyDecision{
			Client: devices.ClientIdentity{IP: "127.0.0.1", Name: "Diagnose"},
		}, false, false)
		res.DurationMs = elapsedMs(start)
		if wasBlocked {
			res.Blocked = true
			if res.BlockReason == "" {
				res.BlockReason = "Blockiert (CNAME-Cloaking / DNS-Rebinding / Gruppenregel)"
			}
		}
	}

	if reply != nil {
		res.Rcode = dns.RcodeToString[reply.Rcode]
		if res.Rcode == "" {
			res.Rcode = fmt.Sprintf("RCODE_%d", reply.Rcode)
		}
		for _, rr := range reply.Answer {
			hdr := rr.Header()
			val := extractRRValue(rr)
			if cn, ok := rr.(*dns.CNAME); ok {
				res.CNAMEChain = append(res.CNAMEChain, config.NormalizeDomain(cn.Target))
			}
			res.Answers = append(res.Answers, DiagnosticAnswer{
				Name:  strings.TrimSuffix(hdr.Name, "."),
				Type:  queryTypeName(hdr.Rrtype),
				TTL:   hdr.Ttl,
				Value: val,
			})
		}
	}
	return res, nil
}

func extractRRValue(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return strings.TrimSuffix(v.Target, ".")
	case *dns.PTR:
		return strings.TrimSuffix(v.Ptr, ".")
	case *dns.NS:
		return strings.TrimSuffix(v.Ns, ".")
	case *dns.MX:
		return fmt.Sprintf("%d %s", v.Preference, strings.TrimSuffix(v.Mx, "."))
	case *dns.TXT:
		return strings.Join(v.Txt, " ")
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, strings.TrimSuffix(v.Target, "."))
	default:
		parts := strings.SplitN(rr.String(), "\t", 5)
		if len(parts) == 5 {
			return parts[4]
		}
		return rr.String()
	}
}

func (s *Server) forwardUpstream(r *dns.Msg, upstreams []string, preferTCP bool) (*dns.Msg, string, error) {
	smart := false
	if s.store != nil {
		smart = s.store.Snapshot().SmartUpstreamEnabled
	}
	return s.resolver.ExchangeSmart(r, upstreams, preferTCP, smart)
}

// UpstreamStats returns live EWMA latency and health statistics for all configured upstream DNS servers.
func (s *Server) UpstreamStats() []UpstreamHealth {
	cfg := s.store.Snapshot()
	return s.resolver.HealthStats(cfg.Upstreams, cfg.SmartUpstreamEnabled)
}

// ProbeUpstreams actively probes all configured upstream DNS servers concurrently and returns updated health stats.
func (s *Server) ProbeUpstreams() []UpstreamHealth {
	cfg := s.store.Snapshot()
	return s.resolver.ProbeAll(cfg.Upstreams, cfg.SmartUpstreamEnabled)
}

// CacheEntries returns cached DNS entries matching filter for the Cache Inspector.
func (s *Server) CacheEntries(filter string, limit int) []CacheEntryInfo {
	if s.cache == nil {
		return nil
	}
	return s.cache.Entries(filter, limit)
}

// DeleteCacheDomain purges all cached DNS entries for a single domain.
func (s *Server) DeleteCacheDomain(domain string) int {
	if s.cache == nil {
		return 0
	}
	return s.cache.DeleteDomain(domain)
}

func writeDNSReply(w dns.ResponseWriter, req, resp *dns.Msg) {
	if resp == nil {
		return
	}
	if w.RemoteAddr() != nil && strings.HasPrefix(w.RemoteAddr().Network(), "udp") {
		maxSize := 512
		if req != nil {
			if opt := req.IsEdns0(); opt != nil {
				if sz := int(opt.UDPSize()); sz > maxSize {
					// Cap UDP responses at 1232 bytes (DNS Flag Day 2020 / RFC 9715) to avoid IP fragmentation & amplification.
					if sz > 1232 {
						sz = 1232
					}
					maxSize = sz
				}
			}
		}
		resp.Truncate(maxSize)
	}
	_ = w.WriteMsg(resp)
}

func (s *Server) resolveSafeSearchRewrite(r *dns.Msg, q dns.Question, targetHost string, cfg config.Config, preferTCP bool) (*dns.Msg, string, error) {
	targetFQDN := dns.Fqdn(targetHost)
	targetNorm := config.NormalizeDomain(targetHost)

	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.RecursionAvailable = true

	// Always include the CNAME pointing to the SafeSearch/Restricted endpoint.
	resp.Answer = append(resp.Answer, &dns.CNAME{
		Hdr: dns.RR_Header{
			Name:   q.Name,
			Rrtype: dns.TypeCNAME,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		Target: targetFQDN,
	})

	if q.Qtype == dns.TypeCNAME {
		return resp, targetHost, nil
	}

	// Resolve the SafeSearch target (using cache if enabled) and append its A/AAAA records directly.
	var targetReply *dns.Msg
	now := time.Now()
	if cfg.CacheEnabled {
		if cached, _, hit := s.cache.Get(targetNorm, q.Qtype, q.Qclass, now); hit {
			targetReply = cached
		}
	}
	if targetReply == nil {
		subReq := new(dns.Msg)
		subReq.SetQuestion(targetFQDN, q.Qtype)
		subReq.RecursionDesired = true
		reply, _, err := s.forwardUpstream(subReq, cfg.Upstreams, preferTCP)
		if err != nil {
			return nil, "", err
		}
		if cfg.CacheEnabled {
			s.cache.Put(targetNorm, q.Qtype, q.Qclass, reply, cfg.CacheMaxEntries, time.Now())
		}
		targetReply = reply
	}

	for _, rr := range targetReply.Answer {
		resp.Answer = append(resp.Answer, dns.Copy(rr))
	}
	return resp, summarizeAnswers(resp), nil
}

func matchConditionalForward(domain string, rules []config.ConditionalForward, routerAddr string) (string, bool) {
	if domain == "" {
		return "", false
	}

	bestLen := -1
	bestServer := ""
	for _, rule := range rules {
		suffix := config.NormalizeDomain(rule.Domain)
		if suffix == "" || rule.Server == "" {
			continue
		}
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			if len(suffix) > bestLen {
				bestLen = len(suffix)
				bestServer = rule.Server
			}
		}
	}
	if bestServer != "" {
		return bestServer, true
	}

	// Route local reverse lookups (PTR) to configured router if no explicit rule matched.
	if routerAddr != "" && (strings.HasSuffix(domain, ".in-addr.arpa") || strings.HasSuffix(domain, ".ip6.arpa")) {
		return routerAddr, true
	}
	return "", false
}

// MatchLocalRecords returns all local records matching domain:
// exact matches take precedence over wildcard records ("*.example.local"),
// and among wildcards the most specific (longest) suffix wins.
func MatchLocalRecords(domain string, records []config.LocalRecord) []config.LocalRecord {
	if len(records) == 0 || domain == "" {
		return nil
	}

	var exact []config.LocalRecord
	for _, rec := range records {
		if config.NormalizeDomain(rec.Domain) == domain {
			exact = append(exact, rec)
		}
	}
	if len(exact) > 0 {
		return exact
	}

	bestSuffixLen := -1
	var wildcardMatches []config.LocalRecord
	for _, rec := range records {
		pat := config.NormalizeDomain(rec.Domain)
		if !strings.HasPrefix(pat, "*.") {
			continue
		}
		suffix := strings.TrimPrefix(pat, "*.")
		if suffix == "" || !strings.HasSuffix(domain, "."+suffix) {
			continue
		}
		if len(suffix) > bestSuffixLen {
			bestSuffixLen = len(suffix)
			wildcardMatches = []config.LocalRecord{rec}
		} else if len(suffix) == bestSuffixLen {
			wildcardMatches = append(wildcardMatches, rec)
		}
	}
	return wildcardMatches
}

func resolveLocalRecord(r *dns.Msg, q dns.Question, domain string, records []config.LocalRecord) (*dns.Msg, string, bool) {
	// Automatic Reverse-DNS (PTR) lookup from local A/AAAA records (e.g. 10.1.168.192.in-addr.arpa -> local-dns.lan.).
	if q.Qtype == dns.TypePTR {
		if ptrIP, ok := parseReversePTRIP(domain); ok {
			var answers []dns.RR
			var summaries []string
			seen := make(map[string]struct{})
			for _, rec := range records {
				if rec.Type != "A" && rec.Type != "AAAA" {
					continue
				}
				recDom := config.NormalizeDomain(rec.Domain)
				if recDom == "" || strings.HasPrefix(recDom, "*.") {
					continue
				}
				recAddr, err := netip.ParseAddr(strings.TrimSpace(rec.Value))
				if err != nil || recAddr.Unmap() != ptrIP {
					continue
				}
				if _, dup := seen[recDom]; dup {
					continue
				}
				seen[recDom] = struct{}{}
				ttl := rec.TTL
				if ttl == 0 {
					ttl = 300
				}
				answers = append(answers, &dns.PTR{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
					Ptr: dns.Fqdn(recDom),
				})
				summaries = append(summaries, recDom)
			}
			if len(answers) > 0 {
				resp := new(dns.Msg)
				resp.SetReply(r)
				resp.Authoritative = true
				resp.RecursionAvailable = true
				resp.Answer = answers
				return resp, strings.Join(summaries, ", "), true
			}
		}
	}

	matchedForDomain := MatchLocalRecords(domain, records)
	if len(matchedForDomain) == 0 {
		return nil, "", false
	}

	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	var summaries []string
	appendRecordsForType := func(name string, recs []config.LocalRecord, wantType uint16) {
		for _, rec := range recs {
			ttl := rec.TTL
			if ttl == 0 {
				ttl = 300
			}
			switch {
			case wantType == dns.TypeA && rec.Type == "A":
				if ip := net.ParseIP(rec.Value).To4(); ip != nil {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
						A:   ip,
					})
					summaries = append(summaries, ip.String())
				}
			case wantType == dns.TypeAAAA && rec.Type == "AAAA":
				if ip := net.ParseIP(rec.Value); ip != nil && ip.To4() == nil {
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
						AAAA: ip,
					})
					summaries = append(summaries, ip.String())
				}
			case wantType == dns.TypeCNAME && rec.Type == "CNAME":
				target := dns.Fqdn(rec.Value)
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
					Target: target,
				})
				summaries = append(summaries, rec.Value)
			}
		}
	}

	appendRecordsForType(q.Name, matchedForDomain, q.Qtype)

	// If no direct A/AAAA matched, check if a local CNAME exists and follow local target if present.
	if len(resp.Answer) == 0 && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) {
		for _, rec := range matchedForDomain {
			if rec.Type == "CNAME" {
				ttl := rec.TTL
				if ttl == 0 {
					ttl = 300
				}
				targetFQDN := dns.Fqdn(rec.Value)
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
					Target: targetFQDN,
				})
				summaries = append(summaries, "CNAME "+rec.Value)

				targetNorm := config.NormalizeDomain(rec.Value)
				var targetRecs []config.LocalRecord
				for _, candidate := range records {
					if config.NormalizeDomain(candidate.Domain) == targetNorm {
						targetRecs = append(targetRecs, candidate)
					}
				}
				appendRecordsForType(targetFQDN, targetRecs, q.Qtype)
				break
			}
		}
	}

	summary := "NODATA"
	if len(summaries) > 0 {
		summary = strings.Join(summaries, ", ")
	}
	return resp, summary, true
}

// parseReversePTRIP parses an IPv4 (.in-addr.arpa) or IPv6 (.ip6.arpa) reverse-lookup name into a netip.Addr.
func parseReversePTRIP(domain string) (netip.Addr, bool) {
	d := strings.TrimSuffix(config.NormalizeDomain(domain), ".")
	if strings.HasSuffix(d, ".in-addr.arpa") {
		prefix := strings.TrimSuffix(d, ".in-addr.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		ipStr := parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is4() {
			return netip.Addr{}, false
		}
		return addr, true
	}
	if strings.HasSuffix(d, ".ip6.arpa") {
		prefix := strings.TrimSuffix(d, ".ip6.arpa")
		nibbles := strings.Split(prefix, ".")
		if len(nibbles) != 32 {
			return netip.Addr{}, false
		}
		var b strings.Builder
		b.Grow(39)
		for i := 31; i >= 0; i-- {
			n := nibbles[i]
			if len(n) != 1 {
				return netip.Addr{}, false
			}
			b.WriteByte(n[0])
			if i > 0 && i%4 == 0 {
				b.WriteByte(':')
			}
		}
		addr, err := netip.ParseAddr(b.String())
		if err != nil || !addr.Is6() {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

func isOwnInterfaceIP(target netip.Addr) bool {
	if target.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if parsed, ok := netip.AddrFromSlice(ip); ok && parsed.Unmap() == target {
			return true
		}
	}
	return false
}

func resolveSelfPTR(r *dns.Msg, q dns.Question, domain string, cfg config.Config) (*dns.Msg, string, bool) {
	ptrIP, ok := parseReversePTRIP(domain)
	if !ok || !isOwnInterfaceIP(ptrIP) {
		return nil, "", false
	}
	host := ""
	for _, cand := range []string{cfg.RemoteDNS.BaseDomain, cfg.TLS.PrimaryHost()} {
		c := config.NormalizeDomain(cand)
		if c != "" && !strings.HasPrefix(c, "*.") {
			host = c
			break
		}
	}
	if host == "" {
		if h, err := os.Hostname(); err == nil {
			h = config.NormalizeDomain(h)
			if h != "" && !strings.ContainsAny(h, " \t") {
				host = h
			}
		}
	}
	if host == "" {
		host = "local-dns"
	}

	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{
		&dns.PTR{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 300},
			Ptr: dns.Fqdn(host),
		},
	}
	return resp, host, true
}

var currentBlockPageIP atomic.Value

// SetBlockPageIP configures the IPv4 address returned when block_mode == "page".
func SetBlockPageIP(ip string) {
	currentBlockPageIP.Store(strings.TrimSpace(ip))
}

func buildBlockedResponse(r *dns.Msg, q dns.Question, blockMode string) (*dns.Msg, string) {
	resp := new(dns.Msg)
	if blockMode == config.BlockModeNXDomain {
		resp.SetRcode(r, dns.RcodeNameError)
		resp.RecursionAvailable = true
		return resp, "NXDOMAIN"
	}
	if blockMode == config.BlockModePage {
		if raw, _ := currentBlockPageIP.Load().(string); raw != "" {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil && ip.To4() != nil {
				if q.Qtype == dns.TypeA {
					resp.SetReply(r)
					resp.RecursionAvailable = true
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{
							Name:   q.Name,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    blockTTL,
						},
						A: ip.To4(),
					})
					return resp, ip.To4().String()
				}
				if q.Qtype == dns.TypeAAAA {
					// Return empty NOERROR (NODATA) instead of :: so dual-stack browsers connect to the IPv4 block page.
					resp.SetReply(r)
					resp.RecursionAvailable = true
					return resp, "NODATA"
				}
			}
		}
	}

	// NULL-Blocking (Pi-hole default): 0.0.0.0 for A, :: for AAAA, empty NOERROR for others.
	resp.SetReply(r)
	resp.RecursionAvailable = true

	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    blockTTL,
			},
			A: net.IPv4zero.To4(),
		})
		return resp, "0.0.0.0"
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeAAAA,
				Class:  dns.ClassINET,
				Ttl:    blockTTL,
			},
			AAAA: net.IPv6zero,
		})
		return resp, "::"
	default:
		return resp, "NULL"
	}
}

func summarizeAnswers(msg *dns.Msg) string {
	if msg == nil {
		return ""
	}
	if msg.Rcode != dns.RcodeSuccess {
		if name, ok := dns.RcodeToString[msg.Rcode]; ok {
			return name
		}
		return fmt.Sprintf("RCODE_%d", msg.Rcode)
	}
	if len(msg.Answer) == 0 {
		return "NODATA"
	}

	parts := make([]string, 0, 2)
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *dns.A:
			parts = append(parts, v.A.String())
		case *dns.AAAA:
			parts = append(parts, v.AAAA.String())
		case *dns.CNAME:
			parts = append(parts, strings.TrimSuffix(v.Target, "."))
		case *dns.MX:
			parts = append(parts, strings.TrimSuffix(v.Mx, "."))
		case *dns.TXT:
			if len(v.Txt) > 0 {
				txt := v.Txt[0]
				if len(txt) > 40 {
					txt = txt[:40] + "…"
				}
				parts = append(parts, txt)
			}
		case *dns.PTR:
			parts = append(parts, strings.TrimSuffix(v.Ptr, "."))
		}
		if len(parts) >= 2 {
			break
		}
	}

	if len(parts) == 0 {
		return fmt.Sprintf("%d RR", len(msg.Answer))
	}
	if len(msg.Answer) > len(parts) {
		return fmt.Sprintf("%s (+%d)", strings.Join(parts, ", "), len(msg.Answer)-len(parts))
	}
	return strings.Join(parts, ", ")
}

func extractClientIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	if parsed, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return parsed.Unmap().String()
	}
	return host
}

func queryTypeName(qtype uint16) string {
	if name, ok := dns.TypeToString[qtype]; ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", qtype)
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
