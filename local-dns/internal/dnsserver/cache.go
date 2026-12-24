package dnsserver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	minCacheTTL        = 5 * time.Second
	maxCacheTTL        = 3600 * time.Second
	negativeCacheTTL   = 30 * time.Second
	serveStaleReplyTTL = 30
	prefetchMinTTL     = 30 * time.Second
	prefetchMinHits    = 2
)

// CacheStats reports live DNS cache usage and efficiency.
type CacheStats struct {
	Enabled           bool    `json:"enabled"`
	PrefetchEnabled   bool    `json:"prefetch_enabled"`
	ServeStaleEnabled bool    `json:"serve_stale_enabled"`
	Entries           int     `json:"entries"`
	MaxEntries        int     `json:"max_entries"`
	Hits              uint64  `json:"hits"`
	Misses            uint64  `json:"misses"`
	HitRatio          float64 `json:"hit_ratio"`
	PrefetchCount     uint64  `json:"prefetch_count"`
	StaleHits         uint64  `json:"stale_hits"`
}

// CacheEntryInfo describes one cached DNS record for the DNS Cache Inspector UI.
type CacheEntryInfo struct {
	Domain       string `json:"domain"`
	Type         string `json:"type"`
	TTLRemaining int    `json:"ttl_remaining"`
	Hits         uint32 `json:"hits"`
	Stale        bool   `json:"stale"`
}

// Entries returns matching cache entries sorted by hit count descending.
func (c *dnsCache) Entries(filter string, limit int) []CacheEntryInfo {
	if limit <= 0 {
		limit = 100
	}
	f := strings.ToLower(strings.TrimSpace(filter))
	now := time.Now()

	c.mu.Lock()
	out := make([]CacheEntryInfo, 0, min(len(c.entries), limit))
	for k, e := range c.entries {
		if now.After(e.staleUntil) {
			continue
		}
		if f != "" && !strings.Contains(strings.ToLower(k.domain), f) {
			continue
		}
		rem := int(e.expiresAt.Sub(now).Seconds())
		stale := rem <= 0
		if rem < 0 {
			rem = 0
		}
		qtype := dns.TypeToString[k.qtype]
		if qtype == "" {
			qtype = fmt.Sprintf("TYPE%d", k.qtype)
		}
		out = append(out, CacheEntryInfo{
			Domain:       k.domain,
			Type:         qtype,
			TTLRemaining: rem,
			Hits:         e.hits,
			Stale:        stale,
		})
	}
	c.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].Domain < out[j].Domain
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// DeleteDomain removes all cached entries matching the given domain (exact match, case-insensitive).
func (c *dnsCache) DeleteDomain(domain string) int {
	target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if target == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	deleted := 0
	for k := range c.entries {
		dom := strings.TrimSuffix(strings.ToLower(k.domain), ".")
		if dom == target {
			delete(c.entries, k)
			deleted++
		}
	}
	return deleted
}

type cacheKey struct {
	domain string
	qtype  uint16
	qclass uint16
}

type cacheEntry struct {
	msg           *dns.Msg
	expiresAt     time.Time
	staleUntil    time.Time
	storedAt      time.Time
	ttl           time.Duration
	hits          uint32
	isConditional bool
}

type cacheLookup struct {
	reply         *dns.Msg
	remTTL        uint32
	hit           bool
	needPrefetch  bool
	staleReply    *dns.Msg
	isConditional bool
}

// dnsCache is a thread-safe bounded in-memory DNS response cache respecting record TTLs,
// supporting single-flight background prefetching and RFC 8767 Serve-Stale.
type dnsCache struct {
	mu            sync.Mutex
	entries       map[cacheKey]*cacheEntry
	inFlight      map[cacheKey]struct{}
	hits          uint64
	misses        uint64
	prefetchCount uint64
	staleHits     uint64
	generation    uint64
	minTTL        time.Duration
	maxTTL        time.Duration
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries:  make(map[cacheKey]*cacheEntry, 512),
		inFlight: make(map[cacheKey]struct{}, 16),
		minTTL:   minCacheTTL,
		maxTTL:   maxCacheTTL,
	}
}

// SetTTLBounds updates the runtime minimum and maximum TTL clamping bounds for cached responses.
func (c *dnsCache) SetTTLBounds(minTTL, maxTTL time.Duration) {
	if minTTL <= 0 {
		minTTL = minCacheTTL
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}
	c.mu.Lock()
	c.minTTL = minTTL
	c.maxTTL = maxTTL
	c.mu.Unlock()
}

// Lookup retrieves a fresh cached copy (with optional prefetch trigger) or a stale fallback copy (RFC 8767).
func (c *dnsCache) Lookup(domain string, qtype, qclass uint16, now time.Time, allowStale bool, prefetchEnabled bool) cacheLookup {
	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}

	c.mu.Lock()
	entry, ok := c.entries[key]
	if !ok {
		c.misses++
		c.mu.Unlock()
		return cacheLookup{}
	}

	if now.Before(entry.expiresAt) {
		c.hits++
		entry.hits++

		remDur := entry.expiresAt.Sub(now)
		remaining := uint32(remDur.Seconds())
		if remaining < 1 {
			remaining = 1
		}

		needPrefetch := false
		if prefetchEnabled &&
			entry.hits >= prefetchMinHits &&
			entry.ttl >= prefetchMinTTL &&
			entry.msg != nil &&
			entry.msg.Rcode == dns.RcodeSuccess &&
			len(entry.msg.Answer) > 0 {
			threshold := entry.ttl / 10
			if threshold < 5*time.Second {
				threshold = 5 * time.Second
			}
			if remDur <= threshold {
				if _, running := c.inFlight[key]; !running {
					c.inFlight[key] = struct{}{}
					needPrefetch = true
				}
			}
		}

		reply := entry.msg.Copy()
		elapsed := uint32(now.Sub(entry.storedAt).Seconds())
		isCond := entry.isConditional
		c.mu.Unlock()

		adjustSliceTTL(reply.Answer, elapsed)
		adjustSliceTTL(reply.Ns, elapsed)
		adjustSliceTTL(reply.Extra, elapsed)

		return cacheLookup{
			reply:         reply,
			remTTL:        remaining,
			hit:           true,
			needPrefetch:  needPrefetch,
			isConditional: isCond,
		}
	}

	// Entry is expired: keep it for RFC 8767 Serve-Stale if within staleUntil window.
	if allowStale && now.Before(entry.staleUntil) {
		c.misses++
		staleCopy := entry.msg.Copy()
		isCond := entry.isConditional
		c.mu.Unlock()

		clampSliceTTL(staleCopy.Answer, serveStaleReplyTTL)
		clampSliceTTL(staleCopy.Ns, serveStaleReplyTTL)
		clampSliceTTL(staleCopy.Extra, serveStaleReplyTTL)

		return cacheLookup{
			staleReply:    staleCopy,
			isConditional: isCond,
		}
	}

	delete(c.entries, key)
	c.misses++
	c.mu.Unlock()
	return cacheLookup{}
}

// Get preserves the simple cache lookup helper for callers/tests not using prefetch/stale.
func (c *dnsCache) Get(domain string, qtype, qclass uint16, now time.Time) (*dns.Msg, uint32, bool) {
	res := c.Lookup(domain, qtype, qclass, now, false, false)
	return res.reply, res.remTTL, res.hit
}

// FinishPrefetch clears the single-flight marker for a completed background prefetch.
func (c *dnsCache) FinishPrefetch(domain string, qtype, qclass uint16) {
	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}
	c.mu.Lock()
	delete(c.inFlight, key)
	c.mu.Unlock()
}

// RecordPrefetch increments the successful background prefetch counter.
func (c *dnsCache) RecordPrefetch() {
	c.mu.Lock()
	c.prefetchCount++
	c.mu.Unlock()
}

// RecordStaleHit increments the RFC 8767 Serve-Stale fallback counter.
func (c *dnsCache) RecordStaleHit() {
	c.mu.Lock()
	c.staleHits++
	c.mu.Unlock()
}

// Put stores an upstream DNS response using its minimum TTL bounded to [minCacheTTL, maxCacheTTL].
func (c *dnsCache) Put(domain string, qtype, qclass uint16, reply *dns.Msg, maxEntries int, now time.Time) {
	c.PutWithOptions(domain, qtype, qclass, reply, maxEntries, 24*time.Hour, false, now)
}

// PutWithOptions stores an upstream DNS response with stale retention window and conditional-forward metadata.
func (c *dnsCache) PutWithOptions(domain string, qtype, qclass uint16, reply *dns.Msg, maxEntries int, staleMaxAge time.Duration, isConditional bool, now time.Time) {
	if reply == nil || reply.Truncated {
		return
	}
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return
	}

	c.mu.Lock()
	minBound, maxBound := c.minTTL, c.maxTTL
	c.mu.Unlock()

	ttl := computeCacheTTLBounded(reply, minBound, maxBound)
	if ttl <= 0 {
		return
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	if staleMaxAge < 0 {
		staleMaxAge = 0
	}

	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}
	stored := reply.Copy()
	applyMinTTLFloor(stored.Answer, uint32(ttl.Seconds()))

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= maxEntries {
		c.evictLocked(now, maxEntries)
	}

	exp := now.Add(ttl)
	c.entries[key] = &cacheEntry{
		msg:           stored,
		expiresAt:     exp,
		staleUntil:    exp.Add(staleMaxAge),
		storedAt:      now,
		ttl:           ttl,
		hits:          0, // reset on fresh Put so idle domains expire naturally
		isConditional: isConditional,
	}
}

// Generation returns the cache's current clear generation (incremented on Clear).
func (c *dnsCache) Generation() uint64 {
	c.mu.Lock()
	g := c.generation
	c.mu.Unlock()
	return g
}

// PutIfGeneration stores a prefetched response only if Clear() has not run since expectedGen.
func (c *dnsCache) PutIfGeneration(expectedGen uint64, domain string, qtype, qclass uint16, reply *dns.Msg, maxEntries int, staleMaxAge time.Duration, isConditional bool, now time.Time) bool {
	if reply == nil || reply.Truncated {
		return false
	}
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return false
	}
	c.mu.Lock()
	minBound, maxBound := c.minTTL, c.maxTTL
	c.mu.Unlock()

	ttl := computeCacheTTLBounded(reply, minBound, maxBound)
	if ttl <= 0 {
		return false
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	if staleMaxAge < 0 {
		staleMaxAge = 0
	}

	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}
	stored := reply.Copy()
	applyMinTTLFloor(stored.Answer, uint32(ttl.Seconds()))

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.generation != expectedGen {
		return false
	}
	if len(c.entries) >= maxEntries {
		c.evictLocked(now, maxEntries)
	}
	exp := now.Add(ttl)
	c.entries[key] = &cacheEntry{
		msg:           stored,
		expiresAt:     exp,
		staleUntil:    exp.Add(staleMaxAge),
		storedAt:      now,
		ttl:           ttl,
		hits:          0,
		isConditional: isConditional,
	}
	return true
}

// Clear removes all cached DNS entries and resets cache counters.
func (c *dnsCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	c.entries = make(map[cacheKey]*cacheEntry, 512)
	c.inFlight = make(map[cacheKey]struct{}, 16)
	c.hits = 0
	c.misses = 0
	c.prefetchCount = 0
	c.staleHits = 0
}

// SeedStats restores persisted cache hit/miss counters on startup.
func (c *dnsCache) SeedStats(hits, misses uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits = hits
	c.misses = misses
}

// Counters returns the live cache hit and miss counters.
func (c *dnsCache) Counters() (hits, misses uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

type persistedCacheEntry struct {
	Domain        string    `json:"d"`
	QType         uint16    `json:"t"`
	QClass        uint16    `json:"c"`
	MsgWire       []byte    `json:"m"`
	ExpiresAt     time.Time `json:"e"`
	StaleUntil    time.Time `json:"s"`
	StoredAt      time.Time `json:"a"`
	TTLSec        int64     `json:"l"`
	IsConditional bool      `json:"x,omitempty"`
}

type persistedCacheFile struct {
	Version int                   `json:"version"`
	SavedAt time.Time             `json:"saved_at"`
	Entries []persistedCacheEntry `json:"entries"`
}

// SaveToFile atomically persists all still-valid (non-expired) DNS cache entries for warm restarts.
func (c *dnsCache) SaveToFile(path string) error {
	if path == "" {
		return nil
	}
	now := time.Now()
	c.mu.Lock()
	items := make([]persistedCacheEntry, 0, len(c.entries))
	for k, e := range c.entries {
		if e == nil || e.msg == nil || !now.Before(e.staleUntil) {
			continue
		}
		wire, err := e.msg.Pack()
		if err != nil {
			continue
		}
		items = append(items, persistedCacheEntry{
			Domain:        k.domain,
			QType:         k.qtype,
			QClass:        k.qclass,
			MsgWire:       wire,
			ExpiresAt:     e.expiresAt.UTC(),
			StaleUntil:    e.staleUntil.UTC(),
			StoredAt:      e.storedAt.UTC(),
			TTLSec:        int64(e.ttl.Seconds()),
			IsConditional: e.isConditional,
		})
	}
	c.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedCacheFile{
		Version: 1,
		SavedAt: now.UTC(),
		Entries: items,
	})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadFromFile restores still-valid DNS cache entries saved before a restart.
func (c *dnsCache) LoadFromFile(path string, maxEntries int) (int, error) {
	if path == "" {
		return 0, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var disk persistedCacheFile
	if err := json.Unmarshal(raw, &disk); err != nil {
		return 0, err
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	loaded := 0
	for _, it := range disk.Entries {
		if maxEntries > 0 && len(c.entries) >= maxEntries {
			break
		}
		if !now.Before(it.StaleUntil) || len(it.MsgWire) == 0 {
			continue
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(it.MsgWire); err != nil {
			continue
		}
		key := cacheKey{domain: it.Domain, qtype: it.QType, qclass: it.QClass}
		c.entries[key] = &cacheEntry{
			msg:           msg,
			expiresAt:     it.ExpiresAt,
			staleUntil:    it.StaleUntil,
			storedAt:      it.StoredAt,
			ttl:           time.Duration(it.TTLSec) * time.Second,
			isConditional: it.IsConditional,
		}
		loaded++
	}
	return loaded, nil
}

// Stats returns current cache statistics.
func (c *dnsCache) Stats(enabled bool, maxEntries int, prefetchEnabled bool, serveStaleEnabled bool) CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()

	total := c.hits + c.misses
	var ratio float64
	if total > 0 {
		ratio = float64(c.hits) / float64(total) * 100.0
	}
	return CacheStats{
		Enabled:           enabled,
		PrefetchEnabled:   prefetchEnabled,
		ServeStaleEnabled: serveStaleEnabled,
		Entries:           len(c.entries),
		MaxEntries:        maxEntries,
		Hits:              c.hits,
		Misses:            c.misses,
		HitRatio:          ratio,
		PrefetchCount:     c.prefetchCount,
		StaleHits:         c.staleHits,
	}
}

// evictLocked frees capacity in strict 3-tier order:
// 1) truly expired (past staleUntil), 2) stale-only (expired but still within staleUntil), 3) live entries.
func (c *dnsCache) evictLocked(now time.Time, maxEntries int) {
	// Tier 1: remove truly expired entries.
	for k, e := range c.entries {
		if !now.Before(e.staleUntil) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < maxEntries {
		return
	}

	// Tier 2: remove stale-only entries before touching live records.
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < maxEntries {
		return
	}

	// Tier 3: evict ~10% of live entries.
	toRemove := maxEntries / 10
	if toRemove < 1 {
		toRemove = 1
	}
	for k := range c.entries {
		delete(c.entries, k)
		toRemove--
		if toRemove == 0 {
			break
		}
	}
}

func computeCacheTTL(msg *dns.Msg) time.Duration {
	return computeCacheTTLBounded(msg, minCacheTTL, maxCacheTTL)
}

func computeCacheTTLBounded(msg *dns.Msg, minBound, maxBound time.Duration) time.Duration {
	if minBound <= 0 {
		minBound = minCacheTTL
	}
	if maxBound < minBound {
		maxBound = maxCacheTTL
	}
	if msg.Rcode == dns.RcodeNameError || len(msg.Answer) == 0 {
		return negativeCacheTTL
	}

	var minTTL uint32
	found := false
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr == nil {
			continue
		}
		if !found || hdr.Ttl < minTTL {
			minTTL = hdr.Ttl
			found = true
		}
	}
	if !found || minTTL == 0 {
		return minBound
	}

	d := time.Duration(minTTL) * time.Second
	if d < minBound {
		return minBound
	}
	if d > maxBound {
		return maxBound
	}
	return d
}

func applyMinTTLFloor(rrs []dns.RR, floor uint32) {
	if floor == 0 {
		return
	}
	for _, rr := range rrs {
		hdr := rr.Header()
		if hdr == nil || hdr.Rrtype == dns.TypeOPT {
			continue
		}
		if hdr.Ttl < floor {
			hdr.Ttl = floor
		}
	}
}

func adjustSliceTTL(rrs []dns.RR, elapsed uint32) {
	for _, rr := range rrs {
		hdr := rr.Header()
		if hdr == nil || hdr.Rrtype == dns.TypeOPT {
			continue
		}
		if hdr.Ttl > elapsed {
			hdr.Ttl -= elapsed
		} else {
			hdr.Ttl = 1
		}
	}
}

func clampSliceTTL(rrs []dns.RR, maxTTL uint32) {
	for _, rr := range rrs {
		hdr := rr.Header()
		if hdr == nil || hdr.Rrtype == dns.TypeOPT {
			continue
		}
		hdr.Ttl = maxTTL
	}
}

func formatCacheReason(ttl uint32) string {
	return fmt.Sprintf("Cache (TTL %ds)", ttl)
}
