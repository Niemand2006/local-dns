package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

// Router provides the IP/CIDR blocklist firewall (e.g. IPv64), GeoIP country filtering,
// per-IP rate limiting, and temporary Auto-Ban (Mini-Fail2Ban) protecting public DoH (:443),
// DoT (:853), mobile QR setup, and HTTPS endpoints.
type Router struct {
	store    *config.Store
	blocker  *IPBlocker
	fail2ban *Fail2Ban
	geoip    *GeoIPFilter
}

// New creates a new IP protection / firewall guard backed by store.
func New(store *config.Store, notifier *notify.Manager) *Router {
	blocker := NewIPBlocker(store)
	r := &Router{
		store:    store,
		blocker:  blocker,
		fail2ban: newFail2Ban(store, blocker, notifier),
		geoip:    newGeoIPFilter(store, blocker),
	}
	r.Rebuild()
	return r
}

// Start initializes cached IP blocklists, GeoIP country zones, and starts background syncing.
func (r *Router) Start(ctx context.Context) error {
	if r.geoip != nil {
		r.geoip.Startup(ctx)
	}
	return r.blocker.Startup(ctx)
}

// Blocker returns the underlying IP/CIDR blocklist manager.
func (r *Router) Blocker() *IPBlocker {
	return r.blocker
}

// Fail2Ban returns the rate limiter and automatic IP ban manager.
func (r *Router) Fail2Ban() *Fail2Ban {
	return r.fail2ban
}

// GeoIP returns the country-based GeoIP filter.
func (r *Router) GeoIP() *GeoIPFilter {
	return r.geoip
}

// Rebuild recompiles IP blocklists and GeoIP zones after configuration updates.
func (r *Router) Rebuild() {
	if r.blocker != nil {
		r.blocker.Rebuild()
	}
	if r.geoip != nil {
		r.geoip.Rebuild()
	}
}

// CheckIPBlocked evaluates IPv64/manual blocklists, active Auto-Bans, GeoIP rules, and per-IP rate limits
// without HTTP side effects. Used to protect non-HTTP listeners such as DNS-over-TLS (port 853).
func (r *Router) CheckIPBlocked(remoteAddr string) (bool, string) {
	if r.blocker != nil {
		if blocked, rule, source, _ := r.blocker.IsBlocked(remoteAddr); blocked {
			return true, fmt.Sprintf("%s (%s)", source, rule)
		}
	}
	if r.fail2ban != nil {
		if banned, reason, _ := r.fail2ban.CheckBan(remoteAddr); banned {
			return true, reason
		}
	}
	if r.geoip != nil {
		if blocked, reason := r.geoip.Check(remoteAddr); blocked {
			return true, reason
		}
	}
	if r.fail2ban != nil {
		if allowed, rpm := r.fail2ban.AllowRate(remoteAddr); !allowed {
			newlyBanned, _ := r.fail2ban.RecordSuspicious(remoteAddr, "dot", http.StatusTooManyRequests)
			reason := fmt.Sprintf("Rate-Limit (>%d Req/Min)", rpm)
			if newlyBanned {
				reason += " · Auto-Ban ausgelöst"
			}
			if r.blocker != nil {
				r.blocker.RecordBlocked(remoteAddr, "dot", ":853", "Rate-Limit", reason)
			}
			return true, reason
		}
	}
	return false, ""
}

// RecordSuspicious records an unauthorized or malformed DoT/DoH attempt into Mini-Fail2Ban
// so scanners probing tokens on port 853 or /dns-query/<token> are automatically banned.
func (r *Router) RecordSuspicious(remoteAddr, host string, statusCode int) {
	if r == nil || r.fail2ban == nil {
		return
	}
	newlyBanned, _ := r.fail2ban.RecordSuspicious(remoteAddr, host, statusCode)
	if newlyBanned && r.blocker != nil {
		r.blocker.RecordBlocked(remoteAddr, host, "remote-dns", "Auto-Ban", "Auto-Ban nach verdächtigen DoT/DoH-Anfragen")
	}
}

// CheckAndBlock evaluates IP blocklists, active Auto-Bans (Mini-Fail2Ban), GeoIP country rules,
// and per-IP rate limiting. If blocked, it records the blocked event, rejects/drops the connection, and returns true.
func (r *Router) CheckAndBlock(w http.ResponseWriter, req *http.Request) bool {
	host := extractHost(req.Host)
	action := r.store.Snapshot().Proxy.IPBlockAction
	if action != config.IPBlockActionDrop {
		action = config.IPBlockAction403
	}

	// 1. Static / IPv64 IP/CIDR blocklists
	if r.blocker != nil {
		if blocked, rule, source, act := r.blocker.IsBlocked(req.RemoteAddr); blocked {
			r.blocker.RecordBlocked(req.RemoteAddr, host, req.URL.Path, rule, source)
			rejectBlocked(w, act)
			return true
		}
	}

	// 2. Active temporary Auto-Ban (Mini-Fail2Ban)
	if r.fail2ban != nil {
		if banned, banReason, _ := r.fail2ban.CheckBan(req.RemoteAddr); banned {
			if r.blocker != nil {
				r.blocker.RecordBlocked(req.RemoteAddr, host, req.URL.Path, "Auto-Ban", banReason)
			}
			rejectBlocked(w, action)
			return true
		}
	}

	// 3. GeoIP country filter
	if r.geoip != nil {
		if blocked, geoReason := r.geoip.Check(req.RemoteAddr); blocked {
			if r.blocker != nil {
				r.blocker.RecordBlocked(req.RemoteAddr, host, req.URL.Path, "GeoIP", geoReason)
			}
			rejectBlocked(w, action)
			return true
		}
	}

	// 4. Per-IP Rate Limiter
	if r.fail2ban != nil {
		if allowed, rpm := r.fail2ban.AllowRate(req.RemoteAddr); !allowed {
			newlyBanned, _ := r.fail2ban.RecordSuspicious(req.RemoteAddr, host, http.StatusTooManyRequests)
			if r.blocker != nil {
				reason := fmt.Sprintf("Rate-Limit (>%d Req/Min)", rpm)
				if newlyBanned {
					reason += " · Auto-Ban ausgelöst"
				}
				r.blocker.RecordBlocked(req.RemoteAddr, host, req.URL.Path, "Rate-Limit", reason)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("429 Too Many Requests\n"))
			return true
		}
	}

	return false
}

func rejectBlocked(w http.ResponseWriter, action string) {
	if action == config.IPBlockActionDrop {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("403 Forbidden\n"))
}

// DetectLocalIP returns the host's primary non-loopback IPv4 address for convenience in DNS/QR setup.
func DetectLocalIP() string {
	if conn, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil && !addr.IP.IsLoopback() {
			return addr.IP.String()
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
					return ip4.String()
				}
			}
		}
	}
	return ""
}

func extractHost(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	return config.NormalizeDomain(h)
}
