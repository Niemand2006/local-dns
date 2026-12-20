package dnsserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	dohMaxResponseBytes      = 64 * 1024
	encryptedTimeout         = 4 * time.Second
	bootstrapCacheTTL        = 5 * time.Minute
	maxBootstrapCacheEntries = 256
)

var bootstrapServers = []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"}

type cachedHostIP struct {
	ip        string
	expiresAt time.Time
}

// UpstreamHealth reports measured latency and health metrics for a single upstream DNS resolver.
type UpstreamHealth struct {
	Address             string  `json:"address"`
	Protocol            string  `json:"protocol"` // "udp", "dot", "doh"
	Healthy             bool    `json:"healthy"`
	Preferred           bool    `json:"preferred"`
	AvgLatencyMs        float64 `json:"avg_latency_ms"`
	LastLatencyMs       float64 `json:"last_latency_ms"`
	MinLatencyMs        float64 `json:"min_latency_ms"`
	MaxLatencyMs        float64 `json:"max_latency_ms"`
	SuccessCount        uint64  `json:"success_count"`
	ErrorCount          uint64  `json:"error_count"`
	ConsecutiveFailures int     `json:"consecutive_failures"`
	LastChecked         string  `json:"last_checked,omitempty"`
	LastError           string  `json:"last_error,omitempty"`
}

type upstreamStat struct {
	avgMs       float64
	lastMs      float64
	minMs       float64
	maxMs       float64
	successes   uint64
	errors      uint64
	consecFails int
	lastChecked time.Time
	lastError   string
}

func upstreamProtocol(addr string) string {
	lower := strings.ToLower(strings.TrimSpace(addr))
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "doh"
	case strings.HasPrefix(lower, "tls://"):
		return "dot"
	default:
		return "udp"
	}
}

// upstreamResolver handles plain UDP/TCP, DNS-over-TLS (DoT), and DNS-over-HTTPS (DoH)
// with a self-contained bootstrap cache so hostname-based DoH/DoT upstreams never loop back into LocalDNS,
// plus live EWMA latency monitoring and Smart-Fastest-Upstream selection.
type upstreamResolver struct {
	udpClient *dns.Client
	tcpClient *dns.Client
	dohClient *http.Client

	bootMu    sync.RWMutex
	bootCache map[string]cachedHostIP

	statsMu sync.RWMutex
	stats   map[string]*upstreamStat
}

func newUpstreamResolver() *upstreamResolver {
	r := &upstreamResolver{
		udpClient: &dns.Client{
			Net:     "udp",
			Timeout: upstreamTimeout,
		},
		tcpClient: &dns.Client{
			Net:     "tcp",
			Timeout: upstreamTimeout,
		},
		bootCache: make(map[string]cachedHostIP),
		stats:     make(map[string]*upstreamStat),
	}

	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return dialer.DialContext(ctx, network, addr)
			}
			if net.ParseIP(host) != nil {
				return dialer.DialContext(ctx, network, addr)
			}
			ip, err := r.bootstrapResolve(ctx, host)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
	}

	r.dohClient = &http.Client{
		Transport: transport,
		Timeout:   encryptedTimeout,
	}

	return r
}

func (r *upstreamResolver) Exchange(msg *dns.Msg, upstreams []string, preferTCP bool) (*dns.Msg, string, error) {
	return r.ExchangeSmart(msg, upstreams, preferTCP, false)
}

func (r *upstreamResolver) ExchangeSmart(msg *dns.Msg, upstreams []string, preferTCP bool, smart bool) (*dns.Msg, string, error) {
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53"}
	}

	candidates := upstreams
	if smart && len(upstreams) > 1 {
		candidates = r.orderUpstreams(upstreams)
	}

	var lastErr error
	for _, upstream := range candidates {
		start := time.Now()
		reply, err := r.exchangeSingle(msg, upstream, preferTCP)
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		if err == nil && reply != nil {
			r.recordOutcome(upstream, elapsedMs, nil)
			return reply, upstream, nil
		}
		if err == nil {
			err = errors.New("leere DNS-Antwort")
		}
		r.recordOutcome(upstream, elapsedMs, err)
		lastErr = err
	}

	if lastErr == nil {
		lastErr = errors.New("keine Antwort von Upstream-Servern")
	}
	return nil, "", lastErr
}

func (r *upstreamResolver) exchangeSingle(msg *dns.Msg, upstream string, preferTCP bool) (*dns.Msg, error) {
	lower := strings.ToLower(upstream)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return r.exchangeDoH(msg, upstream)
	case strings.HasPrefix(lower, "tls://"):
		return r.exchangeDoT(msg, upstream)
	default:
		return r.exchangePlain(msg, upstream, preferTCP)
	}
}

func (r *upstreamResolver) recordOutcome(upstream string, elapsedMs float64, err error) {
	r.statsMu.Lock()
	defer r.statsMu.Unlock()
	st, ok := r.stats[upstream]
	if !ok {
		st = &upstreamStat{}
		r.stats[upstream] = st
	}
	st.lastChecked = time.Now().UTC()
	st.lastMs = elapsedMs
	if err != nil {
		st.errors++
		st.consecFails++
		st.lastError = err.Error()
		return
	}
	st.successes++
	st.consecFails = 0
	st.lastError = ""
	if st.successes == 1 {
		st.avgMs = elapsedMs
		st.minMs = elapsedMs
		st.maxMs = elapsedMs
		return
	}
	const alpha = 0.25
	st.avgMs = alpha*elapsedMs + (1-alpha)*st.avgMs
	if elapsedMs < st.minMs {
		st.minMs = elapsedMs
	}
	if elapsedMs > st.maxMs {
		st.maxMs = elapsedMs
	}
}

func (r *upstreamResolver) orderUpstreams(upstreams []string) []string {
	type scored struct {
		addr   string
		idx    int
		tier   int // 0 = healthy measured, 1 = unmeasured, 2 = degraded (1 fail), 3 = down (>=2 fails)
		avgMs  float64
	}
	now := time.Now().UTC()
	items := make([]scored, len(upstreams))
	r.statsMu.RLock()
	for i, u := range upstreams {
		s := scored{addr: u, idx: i, tier: 1}
		if st, ok := r.stats[u]; ok {
			if st.consecFails >= 2 && now.Sub(st.lastChecked) < 30*time.Second {
				s.tier = 3
				s.avgMs = st.avgMs
			} else if st.consecFails == 1 && now.Sub(st.lastChecked) < 30*time.Second {
				s.tier = 2
				s.avgMs = st.avgMs
			} else if st.successes > 0 {
				s.tier = 0
				s.avgMs = st.avgMs
			}
		}
		items[i] = s
	}
	r.statsMu.RUnlock()

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].tier != items[j].tier {
			return items[i].tier < items[j].tier
		}
		if items[i].tier == 0 {
			return items[i].avgMs < items[j].avgMs
		}
		return items[i].idx < items[j].idx
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.addr
	}
	return out
}

// HealthStats returns live latency and health snapshots for all configured upstreams.
func (r *upstreamResolver) HealthStats(upstreams []string, smart bool) []UpstreamHealth {
	if len(upstreams) == 0 {
		return []UpstreamHealth{}
	}
	preferredAddr := upstreams[0]
	if smart && len(upstreams) > 1 {
		ordered := r.orderUpstreams(upstreams)
		if len(ordered) > 0 {
			preferredAddr = ordered[0]
		}
	}

	r.statsMu.RLock()
	defer r.statsMu.RUnlock()
	out := make([]UpstreamHealth, 0, len(upstreams))
	for _, u := range upstreams {
		h := UpstreamHealth{
			Address:   u,
			Protocol:  upstreamProtocol(u),
			Healthy:   true,
			Preferred: u == preferredAddr,
		}
		if st, ok := r.stats[u]; ok {
			h.AvgLatencyMs = st.avgMs
			h.LastLatencyMs = st.lastMs
			h.MinLatencyMs = st.minMs
			h.MaxLatencyMs = st.maxMs
			h.SuccessCount = st.successes
			h.ErrorCount = st.errors
			h.ConsecutiveFailures = st.consecFails
			h.Healthy = st.consecFails == 0
			h.LastError = st.lastError
			if !st.lastChecked.IsZero() {
				h.LastChecked = st.lastChecked.Format(time.RFC3339)
			}
		}
		out = append(out, h)
	}
	return out
}

// ProbeAll actively sends a lightweight DNS query to each upstream concurrently and returns updated health stats.
func (r *upstreamResolver) ProbeAll(upstreams []string, smart bool) []UpstreamHealth {
	if len(upstreams) == 0 {
		return []UpstreamHealth{}
	}
	var wg sync.WaitGroup
	for _, u := range upstreams {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			q := new(dns.Msg)
			q.SetQuestion("one.one.one.one.", dns.TypeA)
			q.RecursionDesired = true
			start := time.Now()
			reply, err := r.exchangeSingle(q, addr, false)
			elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
			if err == nil && reply == nil {
				err = errors.New("leere DNS-Antwort")
			}
			r.recordOutcome(addr, elapsedMs, err)
		}(u)
	}
	wg.Wait()
	return r.HealthStats(upstreams, smart)
}

func (r *upstreamResolver) exchangePlain(msg *dns.Msg, upstream string, preferTCP bool) (*dns.Msg, error) {
	if preferTCP {
		reply, _, err := r.tcpClient.Exchange(msg.Copy(), upstream)
		return reply, err
	}
	reply, _, err := r.udpClient.Exchange(msg.Copy(), upstream)
	if err == nil && reply != nil && reply.Truncated {
		reply, _, err = r.tcpClient.Exchange(msg.Copy(), upstream)
	}
	return reply, err
}

func (r *upstreamResolver) exchangeDoH(msg *dns.Msg, endpoint string) (*dns.Msg, error) {
	fwd := msg.Copy()
	// RFC 8484 recommends ID 0 for DoH queries.
	fwd.Id = 0

	wire, err := fwd.Pack()
	if err != nil {
		return nil, fmt.Errorf("DoH pack: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), encryptedTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("DoH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.dohClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s HTTP %d", endpoint, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("DoH read: %w", err)
	}

	reply := new(dns.Msg)
	if err := reply.Unpack(body); err != nil {
		return nil, fmt.Errorf("DoH unpack: %w", err)
	}
	return reply, nil
}

func (r *upstreamResolver) exchangeDoT(msg *dns.Msg, endpoint string) (*dns.Msg, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("ungültiger DoT-Upstream %q", endpoint)
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "853"
	}

	dialHost := host
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ip, berr := r.bootstrapResolve(ctx, host)
		cancel()
		if berr != nil {
			return nil, fmt.Errorf("DoT bootstrap %s: %w", host, berr)
		}
		dialHost = ip
	}

	tlsClient := &dns.Client{
		Net:     "tcp-tls",
		Timeout: encryptedTimeout,
		TLSConfig: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
	}

	reply, _, err := tlsClient.Exchange(msg.Copy(), net.JoinHostPort(dialHost, port))
	if err != nil {
		return nil, fmt.Errorf("DoT %s: %w", endpoint, err)
	}
	return reply, nil
}

// bootstrapResolve resolves a DoH/DoT server hostname directly via public bootstrap resolvers
// so that LocalDNS never creates a recursive lookup loop when set as the host's own DNS server.
func (r *upstreamResolver) bootstrapResolve(ctx context.Context, host string) (string, error) {
	now := time.Now()
	r.bootMu.RLock()
	if entry, ok := r.bootCache[host]; ok && now.Before(entry.expiresAt) {
		r.bootMu.RUnlock()
		return entry.ip, nil
	}
	r.bootMu.RUnlock()

	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(host), dns.TypeA)
	q.RecursionDesired = true

	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, bs := range bootstrapServers {
		resp, _, err := client.ExchangeContext(ctx, q.Copy(), bs)
		if err != nil || resp == nil {
			continue
		}
		for _, ans := range resp.Answer {
			if a, ok := ans.(*dns.A); ok && a.A != nil {
				ip := a.A.String()
				r.bootMu.Lock()
				if len(r.bootCache) >= maxBootstrapCacheEntries {
					for k, v := range r.bootCache {
						if now.After(v.expiresAt) {
							delete(r.bootCache, k)
						}
					}
					if len(r.bootCache) >= maxBootstrapCacheEntries {
						for k := range r.bootCache {
							delete(r.bootCache, k)
							break
						}
					}
				}
				r.bootCache[host] = cachedHostIP{
					ip:        ip,
					expiresAt: now.Add(bootstrapCacheTTL),
				}
				r.bootMu.Unlock()
				return ip, nil
			}
		}
	}

	return "", fmt.Errorf("Bootstrap-Auflösung für %q fehlgeschlagen", host)
}
