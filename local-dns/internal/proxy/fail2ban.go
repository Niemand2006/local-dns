package proxy

import (
	"fmt"
	"log"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

const maxTrackedGuardIPs = 8192

// ActiveBan represents a temporarily auto-banned IP address.
type ActiveBan struct {
	IP           string    `json:"ip"`
	Reason       string    `json:"reason"`
	Host         string    `json:"host,omitempty"`
	Hits         int       `json:"hits"`
	BannedAt     time.Time `json:"banned_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	RemainingSec int       `json:"remaining_sec"`
}

// Fail2BanStatus summarizes live rate-limiting and auto-ban metrics for the UI.
type Fail2BanStatus struct {
	RateLimitEnabled   bool        `json:"rate_limit_enabled"`
	RateLimitRPM       int         `json:"rate_limit_rpm"`
	AutoBanEnabled     bool        `json:"auto_ban_enabled"`
	AutoBanThreshold   int         `json:"auto_ban_threshold"`
	AutoBanWindowSec   int         `json:"auto_ban_window_sec"`
	AutoBanDurationMin int         `json:"auto_ban_duration_min"`
	AutoBanNotify      bool        `json:"auto_ban_notify"`
	ActiveBans         []ActiveBan `json:"active_bans"`
	RateLimitedTotal   uint64      `json:"rate_limited_total"`
	AutoBannedTotal    uint64      `json:"auto_banned_total"`
}

type rateCounter struct {
	windowStart time.Time
	count       int
}

type strikeCounter struct {
	windowStart time.Time
	count       int
}

type banRecord struct {
	ip        string
	reason    string
	host      string
	hits      int
	bannedAt  time.Time
	expiresAt time.Time
}

// Fail2Ban provides per-IP rate limiting and automatic temporary IP banning (Mini-Fail2Ban)
// for the reverse proxy, respecting private LAN and IP whitelist exemptions.
type Fail2Ban struct {
	store    *config.Store
	blocker  *IPBlocker
	notifier *notify.Manager

	mu      sync.Mutex
	rates   map[string]*rateCounter
	strikes map[string]*strikeCounter
	bans    map[string]*banRecord

	rateLimitedTotal atomic.Uint64
	autoBannedTotal  atomic.Uint64
}

func newFail2Ban(store *config.Store, blocker *IPBlocker, notifier *notify.Manager) *Fail2Ban {
	return &Fail2Ban{
		store:    store,
		blocker:  blocker,
		notifier: notifier,
		rates:    make(map[string]*rateCounter),
		strikes:  make(map[string]*strikeCounter),
		bans:     make(map[string]*banRecord),
	}
}

func (f *Fail2Ban) isExempt(addr netip.Addr) bool {
	if addr.IsLoopback() {
		return true
	}
	if f.blocker != nil {
		return f.blocker.IsExempt(addr)
	}
	return false
}

// CheckBan reports whether remoteAddr is currently auto-banned.
func (f *Fail2Ban) CheckBan(remoteAddr string) (banned bool, reason string, remaining time.Duration) {
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok || f.isExempt(addr) {
		return false, "", 0
	}
	ip := addr.String()
	now := time.Now().UTC()

	f.mu.Lock()
	defer f.mu.Unlock()
	rec, exists := f.bans[ip]
	if !exists {
		return false, "", 0
	}
	if !now.Before(rec.expiresAt) {
		delete(f.bans, ip)
		return false, "", 0
	}
	return true, rec.reason, rec.expiresAt.Sub(now)
}

// AllowRate checks the per-IP request-per-minute limit. Returns false if the client exceeded RateLimitRPM.
func (f *Fail2Ban) AllowRate(remoteAddr string) (allowed bool, rpm int) {
	cfg := f.store.Snapshot().Proxy
	if !cfg.RateLimitEnabled || cfg.RateLimitRPM <= 0 {
		return true, 0
	}
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok || f.isExempt(addr) {
		return true, cfg.RateLimitRPM
	}

	ip := addr.String()
	now := time.Now().UTC()

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.rates) >= maxTrackedGuardIPs {
		for k, v := range f.rates {
			if now.Sub(v.windowStart) >= time.Minute {
				delete(f.rates, k)
			}
		}
		if len(f.rates) >= maxTrackedGuardIPs {
			for k := range f.rates {
				delete(f.rates, k)
				break
			}
		}
	}

	rc, exists := f.rates[ip]
	if !exists || now.Sub(rc.windowStart) >= time.Minute {
		f.rates[ip] = &rateCounter{windowStart: now, count: 1}
		return true, cfg.RateLimitRPM
	}
	rc.count++
	if rc.count > cfg.RateLimitRPM {
		f.rateLimitedTotal.Add(1)
		return false, cfg.RateLimitRPM
	}
	return true, cfg.RateLimitRPM
}

// RecordSuspicious records a suspicious HTTP response (401/403/404/429) for Mini-Fail2Ban.
// If the IP reaches AutoBanThreshold within AutoBanWindowSec, it is automatically banned for AutoBanDurationMin.
func (f *Fail2Ban) RecordSuspicious(remoteAddr, host string, statusCode int) (newlyBanned bool, banReason string) {
	cfg := f.store.Snapshot().Proxy
	if !cfg.AutoBanEnabled || cfg.AutoBanThreshold <= 0 {
		return false, ""
	}
	if statusCode != 401 && statusCode != 403 && statusCode != 404 && statusCode != 429 {
		return false, ""
	}
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok || f.isExempt(addr) {
		return false, ""
	}

	ip := addr.String()
	now := time.Now().UTC()
	window := time.Duration(cfg.AutoBanWindowSec) * time.Second
	if window <= 0 {
		window = 2 * time.Minute
	}
	dur := time.Duration(cfg.AutoBanDurationMin) * time.Minute
	if dur <= 0 {
		dur = 30 * time.Minute
	}

	f.mu.Lock()
	if existing, banned := f.bans[ip]; banned && now.Before(existing.expiresAt) {
		f.mu.Unlock()
		return false, ""
	}

	if len(f.strikes) >= maxTrackedGuardIPs {
		for k, v := range f.strikes {
			if now.Sub(v.windowStart) >= window {
				delete(f.strikes, k)
			}
		}
		if len(f.strikes) >= maxTrackedGuardIPs {
			for k := range f.strikes {
				delete(f.strikes, k)
				break
			}
		}
	}

	sc, exists := f.strikes[ip]
	if !exists || now.Sub(sc.windowStart) >= window {
		f.strikes[ip] = &strikeCounter{windowStart: now, count: 1}
		sc = f.strikes[ip]
	} else {
		sc.count++
	}

	if sc.count < cfg.AutoBanThreshold {
		f.mu.Unlock()
		return false, ""
	}

	reason := fmt.Sprintf("Auto-Ban: %d Fehler (%d) in %ds", sc.count, statusCode, int(window.Seconds()))
	f.bans[ip] = &banRecord{
		ip:        ip,
		reason:    reason,
		host:      host,
		hits:      sc.count,
		bannedAt:  now,
		expiresAt: now.Add(dur),
	}
	delete(f.strikes, ip)
	f.autoBannedTotal.Add(1)
	f.mu.Unlock()

	log.Printf("[proxy-fail2ban] IP %s automatisch für %d Min. gesperrt (%s, Host: %s)", ip, cfg.AutoBanDurationMin, reason, host)

	if cfg.AutoBanNotify && f.notifier != nil {
		f.notifier.NotifyAsync(notify.Message{
			Event: notify.EventBackendDown,
			Level: notify.LevelWarning,
			Title: fmt.Sprintf("Reverse Proxy Auto-Ban: %s", ip),
			Body:  fmt.Sprintf("IP %s wurde für %d Minuten gesperrt (%s auf %s).", ip, cfg.AutoBanDurationMin, reason, host),
		})
	}
	return true, reason
}

// Unban removes an active ban for ip.
func (f *Fail2Ban) Unban(rawIP string) bool {
	ip := rawIP
	if addr, ok := parseRemoteAddr(rawIP); ok {
		ip = addr.String()
	}
	f.mu.Lock()
	_, existed := f.bans[ip]
	delete(f.bans, ip)
	delete(f.strikes, ip)
	delete(f.rates, ip)
	f.mu.Unlock()
	return existed
}

// ClearBans removes all active temporary bans.
func (f *Fail2Ban) ClearBans() int {
	f.mu.Lock()
	n := len(f.bans)
	f.bans = make(map[string]*banRecord)
	f.strikes = make(map[string]*strikeCounter)
	f.mu.Unlock()
	return n
}

// ActiveBans returns all non-expired bans sorted by newest first.
func (f *Fail2Ban) ActiveBans() []ActiveBan {
	now := time.Now().UTC()
	f.mu.Lock()
	out := make([]ActiveBan, 0, len(f.bans))
	for k, rec := range f.bans {
		if !now.Before(rec.expiresAt) {
			delete(f.bans, k)
			continue
		}
		rem := int(rec.expiresAt.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		out = append(out, ActiveBan{
			IP:           rec.ip,
			Reason:       rec.reason,
			Host:         rec.host,
			Hits:         rec.hits,
			BannedAt:     rec.bannedAt,
			ExpiresAt:    rec.expiresAt,
			RemainingSec: rem,
		})
	}
	f.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].BannedAt.After(out[j].BannedAt)
	})
	return out
}

// Status returns the current rate-limiting and auto-ban configuration + live counters.
func (f *Fail2Ban) Status() Fail2BanStatus {
	cfg := f.store.Snapshot().Proxy
	return Fail2BanStatus{
		RateLimitEnabled:   cfg.RateLimitEnabled,
		RateLimitRPM:       cfg.RateLimitRPM,
		AutoBanEnabled:     cfg.AutoBanEnabled,
		AutoBanThreshold:   cfg.AutoBanThreshold,
		AutoBanWindowSec:   cfg.AutoBanWindowSec,
		AutoBanDurationMin: cfg.AutoBanDurationMin,
		AutoBanNotify:      cfg.AutoBanNotify,
		ActiveBans:         f.ActiveBans(),
		RateLimitedTotal:   f.rateLimitedTotal.Load(),
		AutoBannedTotal:    f.autoBannedTotal.Load(),
	}
}
