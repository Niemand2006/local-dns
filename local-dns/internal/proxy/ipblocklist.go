package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"local-dns/internal/config"
)

const (
	ipMaxDownloadBytes  = 64 << 20 // 64 MiB safety cap
	ipDownloadTimeout   = 30 * time.Second
	ipMaxConcurrency    = 4
	blockedLogCapacity  = 100
)

// IPCheckResult reports how a specific IP address is evaluated by the reverse proxy firewall.
type IPCheckResult struct {
	IP           string `json:"ip"`
	Blocked      bool   `json:"blocked"`
	Whitelisted  bool   `json:"whitelisted"`
	PrivateAllow bool   `json:"private_allow,omitempty"`
	MatchedRule  string `json:"matched_rule,omitempty"`
	Source       string `json:"source,omitempty"`
}

// BlockedEvent records a single blocked incoming reverse proxy connection.
type BlockedEvent struct {
	Timestamp time.Time `json:"timestamp"`
	ClientIP  string    `json:"client_ip"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	Rule      string    `json:"rule"`
	Source    string    `json:"source"`
}

// RefreshResult holds the outcome of downloading a single IP blocklist.
type RefreshResult struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	EntryCount int    `json:"entry_count"`
	Error      string `json:"error,omitempty"`
}

// ipSet provides ultra-fast O(1)/O(unique_prefix_lengths) matching for IPv4 & IPv6 addresses and CIDRs.
type ipSet struct {
	exact     map[netip.Addr]string
	v4ByBits  map[int]map[netip.Prefix]string
	v6ByBits  map[int]map[netip.Prefix]string
	v4BitList []int
	v6BitList []int
	total     int
}

func newIPSet() *ipSet {
	return &ipSet{
		exact:    make(map[netip.Addr]string),
		v4ByBits: make(map[int]map[netip.Prefix]string),
		v6ByBits: make(map[int]map[netip.Prefix]string),
	}
}

func (s *ipSet) Add(raw string, source string) bool {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return false
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
		}
		if p.IsSingleIP() {
			return s.addExact(p.Addr(), source)
		}
		bits := p.Bits()
		if p.Addr().Is4() {
			bucket := s.v4ByBits[bits]
			if bucket == nil {
				bucket = make(map[netip.Prefix]string)
				s.v4ByBits[bits] = bucket
				s.v4BitList = append(s.v4BitList, bits)
			}
			if _, exists := bucket[p]; !exists {
				bucket[p] = source
				s.total++
				return true
			}
			return false
		}
		bucket := s.v6ByBits[bits]
		if bucket == nil {
			bucket = make(map[netip.Prefix]string)
			s.v6ByBits[bits] = bucket
			s.v6BitList = append(s.v6BitList, bits)
		}
		if _, exists := bucket[p]; !exists {
			bucket[p] = source
			s.total++
			return true
		}
		return false
	}

	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	return s.addExact(addr.Unmap(), source)
}

func (s *ipSet) addExact(addr netip.Addr, source string) bool {
	if _, exists := s.exact[addr]; exists {
		return false
	}
	s.exact[addr] = source
	s.total++
	return true
}

func (s *ipSet) Match(addr netip.Addr) (matchedRule string, source string, ok bool) {
	if s == nil {
		return "", "", false
	}
	addr = addr.Unmap()
	if src, exists := s.exact[addr]; exists {
		return addr.String(), src, true
	}
	if addr.Is4() {
		for _, bits := range s.v4BitList {
			if p, err := addr.Prefix(bits); err == nil {
				if src, exists := s.v4ByBits[bits][p]; exists {
					return p.String(), src, true
				}
			}
		}
	} else {
		for _, bits := range s.v6BitList {
			if p, err := addr.Prefix(bits); err == nil {
				if src, exists := s.v6ByBits[bits][p]; exists {
					return p.String(), src, true
				}
			}
		}
	}
	return "", "", false
}

// IPBlocker manages downloadable IP/CIDR blocklists (e.g. IPv64.net), local caching,
// auto-updates, manual IP rules, and recent blocked event tracking.
type IPBlocker struct {
	store      *config.Store
	httpClient *http.Client

	opMu         sync.Mutex
	dataMu       sync.RWMutex
	enabled      bool
	blockAction  string
	allowPrivate bool
	blocked      *ipSet
	whitelist    *ipSet

	blockedTotal atomic.Uint64
	logMu        sync.RWMutex
	events       []BlockedEvent
	eventHead    int
	eventCount   int
}

// NewIPBlocker creates a new thread-safe IP/CIDR blocklist manager for the reverse proxy.
func NewIPBlocker(store *config.Store) *IPBlocker {
	return &IPBlocker{
		store:      store,
		httpClient: &http.Client{Timeout: ipDownloadTimeout},
		blocked:    newIPSet(),
		whitelist:  newIPSet(),
		events:     make([]BlockedEvent, blockedLogCapacity),
	}
}

// Startup immediately loads cached IP blocklists and downloads any enabled uncached lists in the background.
func (b *IPBlocker) Startup(ctx context.Context) error {
	cfg := b.store.Snapshot()
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return fmt.Errorf("create cache dir %s: %w", cfg.CacheDir, err)
	}

	b.Rebuild()

	var missing []string
	for _, bl := range cfg.Proxy.IPBlocklists {
		if !bl.Enabled {
			continue
		}
		if _, err := os.Stat(b.cachePath(cfg.CacheDir, bl.ID)); errors.Is(err, os.ErrNotExist) {
			missing = append(missing, bl.ID)
		}
	}

	if len(missing) > 0 {
		go func() {
			log.Printf("[proxy-ipbl] Lade %d noch nicht gecachte IP-Blocklist(en) herunter...", len(missing))
			results := b.refreshIDs(ctx, missing)
			for _, res := range results {
				if res.Error != "" {
					log.Printf("[proxy-ipbl] Fehler bei %q: %s", res.Name, res.Error)
				} else {
					log.Printf("[proxy-ipbl] %q geladen (%d IPs/CIDRs)", res.Name, res.EntryCount)
				}
			}
		}()
	}

	go b.autoUpdateLoop(ctx)
	return nil
}

func (b *IPBlocker) autoUpdateLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := b.store.Snapshot()
			if cfg.AutoUpdateHours <= 0 {
				continue
			}
			maxAge := time.Duration(cfg.AutoUpdateHours) * time.Hour
			now := time.Now().UTC()
			var due []string
			for _, bl := range cfg.Proxy.IPBlocklists {
				if !bl.Enabled {
					continue
				}
				if bl.LastUpdated == "" {
					due = append(due, bl.ID)
					continue
				}
				ts, err := time.Parse(time.RFC3339, bl.LastUpdated)
				if err != nil || now.Sub(ts) >= maxAge {
					due = append(due, bl.ID)
				}
			}
			if len(due) > 0 {
				log.Printf("[proxy-ipbl] Auto-Update: aktualisiere %d IP-Blocklist(en)...", len(due))
				b.refreshIDs(ctx, due)
			}
		}
	}
}

// Rebuild reloads all enabled cached IP blocklists and manual IP rules into memory.
func (b *IPBlocker) Rebuild() {
	b.opMu.Lock()
	defer b.opMu.Unlock()
	b.rebuildLocked()
}

func (b *IPBlocker) rebuildLocked() {
	cfg := b.store.Snapshot()
	newBlocked := newIPSet()
	newWhitelist := newIPSet()

	for _, raw := range cfg.Proxy.IPWhitelist {
		newWhitelist.Add(raw, "IP-Whitelist")
	}

	updatedCounts := make(map[string]int)
	for _, bl := range cfg.Proxy.IPBlocklists {
		if !bl.Enabled {
			continue
		}
		f, err := os.Open(b.cachePath(cfg.CacheDir, bl.ID))
		if err != nil {
			continue
		}
		entries := ParseIPList(f)
		_ = f.Close()

		updatedCounts[bl.ID] = len(entries)
		for _, item := range entries {
			newBlocked.Add(item, bl.Name)
		}
	}

	// Manual IP blacklist entries override source label cleanly.
	for _, raw := range cfg.Proxy.IPBlacklist {
		newBlocked.Add(raw, "Eigene IP-Sperrliste")
	}

	action := cfg.Proxy.IPBlockAction
	if action != config.IPBlockActionDrop {
		action = config.IPBlockAction403
	}

	b.dataMu.Lock()
	b.enabled = cfg.Proxy.IPBlockingEnabled
	b.blockAction = action
	b.allowPrivate = cfg.Proxy.AllowPrivateIPs
	b.blocked = newBlocked
	b.whitelist = newWhitelist
	b.dataMu.Unlock()

	changed := false
	for _, bl := range cfg.Proxy.IPBlocklists {
		if cnt, ok := updatedCounts[bl.ID]; ok && cnt != bl.EntryCount {
			changed = true
			break
		}
	}
	if changed {
		_ = b.store.Update(func(c *config.Config) error {
			for i := range c.Proxy.IPBlocklists {
				if cnt, ok := updatedCounts[c.Proxy.IPBlocklists[i].ID]; ok {
					c.Proxy.IPBlocklists[i].EntryCount = cnt
				}
			}
			return nil
		})
	}
}

// IsBlocked checks whether rawRemoteAddr (IP or IP:port) should be blocked by the reverse proxy.
func (b *IPBlocker) IsBlocked(rawRemoteAddr string) (blocked bool, rule string, source string, action string) {
	addr, ok := parseRemoteAddr(rawRemoteAddr)
	if !ok {
		return false, "", "", ""
	}

	b.dataMu.RLock()
	enabled := b.enabled
	allowPriv := b.allowPrivate
	act := b.blockAction
	wl := b.whitelist
	bl := b.blocked
	b.dataMu.RUnlock()

	if !enabled {
		return false, "", "", ""
	}
	if addr.IsLoopback() {
		return false, "", "", ""
	}
	if _, _, isWL := wl.Match(addr); isWL {
		return false, "", "", ""
	}
	if allowPriv && (addr.IsPrivate() || addr.IsLinkLocalUnicast()) {
		return false, "", "", ""
	}
	if matchedRule, src, isBL := bl.Match(addr); isBL {
		return true, matchedRule, src, act
	}
	return false, "", "", ""
}

// IsExempt reports whether addr is exempt from IP/GeoIP/AutoBan/RateLimit restrictions
// (loopback, explicitly whitelisted, or private LAN when AllowPrivateIPs is enabled).
func (b *IPBlocker) IsExempt(addr netip.Addr) bool {
	if addr.IsLoopback() {
		return true
	}
	b.dataMu.RLock()
	allowPriv := b.allowPrivate
	wl := b.whitelist
	b.dataMu.RUnlock()

	if _, _, isWL := wl.Match(addr); isWL {
		return true
	}
	if allowPriv && (addr.IsPrivate() || addr.IsLinkLocalUnicast()) {
		return true
	}
	return false
}

// CheckIP evaluates an arbitrary IPv4/IPv6 address for diagnostic testing in the UI.
func (b *IPBlocker) CheckIP(rawIP string) (IPCheckResult, error) {
	addr, ok := parseRemoteAddr(rawIP)
	if !ok {
		return IPCheckResult{}, fmt.Errorf("ungültige IP-Adresse %q", rawIP)
	}

	b.dataMu.RLock()
	allowPriv := b.allowPrivate
	wl := b.whitelist
	bl := b.blocked
	b.dataMu.RUnlock()

	res := IPCheckResult{IP: addr.String()}
	if addr.IsLoopback() {
		res.PrivateAllow = true
		res.Source = "Loopback (immer erlaubt)"
		return res, nil
	}
	if rule, src, ok := wl.Match(addr); ok {
		res.Whitelisted = true
		res.MatchedRule = rule
		res.Source = src
		return res, nil
	}
	if allowPriv && (addr.IsPrivate() || addr.IsLinkLocalUnicast()) {
		res.PrivateAllow = true
		res.Source = "Lokales LAN (geschützt)"
		return res, nil
	}
	if rule, src, ok := bl.Match(addr); ok {
		res.Blocked = true
		res.MatchedRule = rule
		res.Source = src
		return res, nil
	}
	return res, nil
}

// RecordBlocked increments the blocked connection counter and appends to the recent events ring buffer.
func (b *IPBlocker) RecordBlocked(rawRemoteAddr, host, path, rule, source string) {
	b.blockedTotal.Add(1)
	clientIP := rawRemoteAddr
	if addr, ok := parseRemoteAddr(rawRemoteAddr); ok {
		clientIP = addr.String()
	}

	b.logMu.Lock()
	b.events[b.eventHead] = BlockedEvent{
		Timestamp: time.Now().UTC(),
		ClientIP:  clientIP,
		Host:      host,
		Path:      path,
		Rule:      rule,
		Source:    source,
	}
	b.eventHead = (b.eventHead + 1) % blockedLogCapacity
	if b.eventCount < blockedLogCapacity {
		b.eventCount++
	}
	b.logMu.Unlock()
}

// RecentBlocked returns recent blocked connection attempts in newest-first order.
func (b *IPBlocker) RecentBlocked(limit int) []BlockedEvent {
	b.logMu.RLock()
	defer b.logMu.RUnlock()

	if limit <= 0 || limit > b.eventCount {
		limit = b.eventCount
	}
	if limit == 0 {
		return []BlockedEvent{}
	}
	out := make([]BlockedEvent, 0, limit)
	for i := 0; i < limit; i++ {
		idx := (b.eventHead - 1 - i + blockedLogCapacity) % blockedLogCapacity
		out = append(out, b.events[idx])
	}
	return out
}

// EntryCount returns the total number of unique blocked IPs/CIDRs currently loaded in memory.
func (b *IPBlocker) EntryCount() int {
	b.dataMu.RLock()
	defer b.dataMu.RUnlock()
	if b.blocked == nil {
		return 0
	}
	return b.blocked.total
}

// BlockedTotal returns the total number of connections blocked since server start.
func (b *IPBlocker) BlockedTotal() uint64 {
	return b.blockedTotal.Load()
}

// ToggleList enables or disables an IP blocklist by ID, downloading immediately if not cached yet.
func (b *IPBlocker) ToggleList(ctx context.Context, id string, enabled bool) (config.IPBlocklistEntry, error) {
	var target config.IPBlocklistEntry
	err := b.store.Update(func(c *config.Config) error {
		for i := range c.Proxy.IPBlocklists {
			if c.Proxy.IPBlocklists[i].ID == id {
				c.Proxy.IPBlocklists[i].Enabled = enabled
				if !enabled {
					c.Proxy.IPBlocklists[i].LastError = ""
				}
				target = c.Proxy.IPBlocklists[i]
				return nil
			}
		}
		return fmt.Errorf("IP-Blocklist %q nicht gefunden", id)
	})
	if err != nil {
		return config.IPBlocklistEntry{}, err
	}

	if enabled {
		cfg := b.store.Snapshot()
		if _, statErr := os.Stat(b.cachePath(cfg.CacheDir, id)); errors.Is(statErr, os.ErrNotExist) {
			return b.RefreshList(ctx, id)
		}
	}

	b.Rebuild()
	for _, bl := range b.store.Snapshot().Proxy.IPBlocklists {
		if bl.ID == id {
			return bl, nil
		}
	}
	return target, nil
}

// RefreshList downloads a fresh copy of a single IP blocklist and rebuilds the index.
func (b *IPBlocker) RefreshList(ctx context.Context, id string) (config.IPBlocklistEntry, error) {
	results := b.refreshIDs(ctx, []string{id})
	if len(results) == 0 {
		return config.IPBlocklistEntry{}, fmt.Errorf("IP-Blocklist %q nicht gefunden", id)
	}
	var updated config.IPBlocklistEntry
	for _, bl := range b.store.Snapshot().Proxy.IPBlocklists {
		if bl.ID == id {
			updated = bl
			break
		}
	}
	if results[0].Error != "" {
		return updated, errors.New(results[0].Error)
	}
	return updated, nil
}

// RefreshAllEnabled downloads fresh copies of all currently enabled IP blocklists concurrently.
func (b *IPBlocker) RefreshAllEnabled(ctx context.Context) []RefreshResult {
	cfg := b.store.Snapshot()
	var ids []string
	for _, bl := range cfg.Proxy.IPBlocklists {
		if bl.Enabled {
			ids = append(ids, bl.ID)
		}
	}
	return b.refreshIDs(ctx, ids)
}

// RemoveCache deletes the cached file for an IP blocklist.
func (b *IPBlocker) RemoveCache(id string) {
	cfg := b.store.Snapshot()
	_ = os.Remove(b.cachePath(cfg.CacheDir, id))
}

func (b *IPBlocker) refreshIDs(ctx context.Context, ids []string) []RefreshResult {
	if len(ids) == 0 {
		return []RefreshResult{}
	}

	cfg := b.store.Snapshot()
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return []RefreshResult{{Error: fmt.Sprintf("Cache-Ordner erstellen: %v", err)}}
	}

	byID := make(map[string]config.IPBlocklistEntry, len(cfg.Proxy.IPBlocklists))
	for _, bl := range cfg.Proxy.IPBlocklists {
		byID[bl.ID] = bl
	}

	targets := make([]config.IPBlocklistEntry, 0, len(ids))
	for _, id := range ids {
		if bl, ok := byID[id]; ok {
			targets = append(targets, bl)
		}
	}

	type outcome struct {
		id        string
		name      string
		count     int
		updatedAt string
		err       error
	}

	outcomes := make([]outcome, len(targets))
	sem := make(chan struct{}, ipMaxConcurrency)
	var wg sync.WaitGroup

	for i, bl := range targets {
		wg.Add(1)
		go func(idx int, entry config.IPBlocklistEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			count, err := b.downloadAndCache(ctx, cfg.CacheDir, entry)
			outcomes[idx] = outcome{
				id:        entry.ID,
				name:      entry.Name,
				count:     count,
				updatedAt: time.Now().UTC().Format(time.RFC3339),
				err:       err,
			}
		}(i, bl)
	}
	wg.Wait()

	results := make([]RefreshResult, 0, len(outcomes))
	byOutID := make(map[string]outcome, len(outcomes))
	for _, o := range outcomes {
		byOutID[o.id] = o
		r := RefreshResult{ID: o.id, Name: o.name, EntryCount: o.count}
		if o.err != nil {
			r.Error = o.err.Error()
		}
		results = append(results, r)
	}

	_ = b.store.Update(func(c *config.Config) error {
		for i := range c.Proxy.IPBlocklists {
			if o, ok := byOutID[c.Proxy.IPBlocklists[i].ID]; ok {
				if o.err != nil {
					c.Proxy.IPBlocklists[i].LastError = o.err.Error()
				} else {
					c.Proxy.IPBlocklists[i].EntryCount = o.count
					c.Proxy.IPBlocklists[i].LastUpdated = o.updatedAt
					c.Proxy.IPBlocklists[i].LastError = ""
				}
			}
		}
		return nil
	})

	b.Rebuild()
	return results
}

func (b *IPBlocker) downloadAndCache(ctx context.Context, cacheDir string, entry config.IPBlocklistEntry) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, entry.URL, nil)
	if err != nil {
		return 0, fmt.Errorf("ungültige URL: %w", err)
	}
	req.Header.Set("User-Agent", "LocalDNS-IPBlocklistFetcher/1.0")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("Download fehlgeschlagen: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d von %s", resp.StatusCode, entry.URL)
	}

	entries := ParseIPList(io.LimitReader(resp.Body, ipMaxDownloadBytes))
	if len(entries) == 0 {
		return 0, errors.New("keine gültigen IP-Adressen oder CIDRs in der Liste gefunden")
	}

	targetPath := b.cachePath(cacheDir, entry.ID)
	tmpPath := targetPath + ".tmp"

	f, err := os.Create(tmpPath)
	if err != nil {
		return 0, fmt.Errorf("Cache-Datei erstellen: %w", err)
	}

	bw := bufio.NewWriterSize(f, 64*1024)
	for _, item := range entries {
		if _, err := bw.WriteString(item); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return 0, err
		}
		if err := bw.WriteByte('\n'); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return 0, err
		}
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(targetPath)
		if err2 := os.Rename(tmpPath, targetPath); err2 != nil {
			_ = os.Remove(tmpPath)
			return 0, fmt.Errorf("Cache-Datei speichern: %w", err2)
		}
	}

	return len(entries), nil
}

func (b *IPBlocker) cachePath(cacheDir, id string) string {
	var sb strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('_')
		}
	}
	safe := sb.String()
	if safe == "" {
		safe = "list"
	}
	return filepath.Join(cacheDir, "ipbl_"+safe+".txt")
}

// ParseIPList parses plain text IPv4/IPv6 & CIDR blocklists (IPv64.net, FireHOL, Spamhaus DROP, Blocklist.de).
func ParseIPList(r io.Reader) []string {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)

	seen := make(map[string]struct{}, 2048)
	out := make([]string, 0, 2048)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		line = strings.TrimPrefix(line, "\ufeff")
		if line == "" {
			continue
		}
		if line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		// Strip inline comments (e.g. Spamhaus DROP: "1.10.16.0/20 ; SBL256894").
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		// Take first whitespace-delimited token in case a list has extra columns.
		token := line
		if fields := strings.Fields(line); len(fields) > 0 {
			token = fields[0]
		}

		norm, err := config.NormalizeIPOrCIDR(token)
		if err != nil {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func parseRemoteAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	// Strip IPv6 zone identifier if present (e.g. fe80::1%eth0).
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
