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

// upstreamResolver handles plain UDP/TCP, DNS-over-TLS (DoT), and DNS-over-HTTPS (DoH)
// with a self-contained bootstrap cache so hostname-based DoH/DoT upstreams never loop back into LocalDNS.
type upstreamResolver struct {
	udpClient *dns.Client
	tcpClient *dns.Client
	dohClient *http.Client

	bootMu    sync.RWMutex
	bootCache map[string]cachedHostIP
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
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53"}
	}

	var lastErr error
	for _, upstream := range upstreams {
		var (
			reply *dns.Msg
			err   error
		)
		lower := strings.ToLower(upstream)
		switch {
		case strings.HasPrefix(lower, "https://"):
			reply, err = r.exchangeDoH(msg, upstream)
		case strings.HasPrefix(lower, "tls://"):
			reply, err = r.exchangeDoT(msg, upstream)
		default:
			reply, err = r.exchangePlain(msg, upstream, preferTCP)
		}
		if err == nil && reply != nil {
			return reply, upstream, nil
		}
		lastErr = err
	}

	if lastErr == nil {
		lastErr = errors.New("keine Antwort von Upstream-Servern")
	}
	return nil, "", lastErr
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
