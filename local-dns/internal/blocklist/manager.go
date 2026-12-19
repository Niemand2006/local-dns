package blocklist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
)

const (
	maxDownloadBytes = 64 << 20 // 64 MiB safety limit per blocklist
	downloadTimeout  = 30 * time.Second
	maxConcurrency   = 4
)

// DomainCheckResult provides diagnostic details for testing a single domain.
type DomainCheckResult struct {
	Domain      string `json:"domain"`
	Whitelisted bool   `json:"whitelisted"`
	Blocked     bool   `json:"blocked"`
	MatchedRule string `json:"matched_rule,omitempty"`
	Source      string `json:"source,omitempty"`
}

// RefreshResult holds the outcome of refreshing a single blocklist.
type RefreshResult struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DomainCount int    `json:"domain_count"`
	Error       string `json:"error,omitempty"`
}

type compiledRegex struct {
	pattern string
	re      *regexp.Regexp
}

// Manager handles downloading, caching, parsing, regex rules, and fast subdomain matching for blocklists.
type Manager struct {
	store      *config.Store
	httpClient *http.Client

	opMu       sync.Mutex
	dataMu     sync.RWMutex
	blocked    map[string]string
	whitelist  map[string]struct{}
	regexRules []compiledRegex
}

// NewManager creates a new thread-safe blocklist manager.
func NewManager(store *config.Store) *Manager {
	return &Manager{
		store: store,
		httpClient: &http.Client{
			Timeout: downloadTimeout,
		},
		blocked:   make(map[string]string),
		whitelist: make(map[string]struct{}),
	}
}

// Startup immediately loads all cached blocklists into memory so restarts work instantly,
// and fetches any enabled lists that do not yet exist in the cache directory.
func (m *Manager) Startup(ctx context.Context) error {
	cfg := m.store.Snapshot()
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return fmt.Errorf("create cache dir %s: %w", cfg.CacheDir, err)
	}

	// Instant load from local cache first.
	m.Rebuild()

	// Find enabled lists missing from cache and download them in the background.
	var missing []string
	for _, bl := range cfg.Blocklists {
		if !bl.Enabled {
			continue
		}
		if _, err := os.Stat(m.cachePath(cfg.CacheDir, bl.ID)); errors.Is(err, os.ErrNotExist) {
			missing = append(missing, bl.ID)
		}
	}

	if len(missing) > 0 {
		go func() {
			log.Printf("[blocklist] Lade %d noch nicht gecachte Blocklist(en) herunter...", len(missing))
			results := m.refreshIDs(ctx, missing)
			for _, res := range results {
				if res.Error != "" {
					log.Printf("[blocklist] Fehler bei %q: %s", res.Name, res.Error)
				} else {
					log.Printf("[blocklist] %q geladen (%d Domains)", res.Name, res.DomainCount)
				}
			}
		}()
	}

	// Start periodic auto-updater for enabled blocklists.
	go m.autoUpdateLoop(ctx)

	return nil
}

func (m *Manager) autoUpdateLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := m.store.Snapshot()
			if cfg.AutoUpdateHours <= 0 {
				continue
			}
			maxAge := time.Duration(cfg.AutoUpdateHours) * time.Hour
			now := time.Now().UTC()
			var due []string
			for _, bl := range cfg.Blocklists {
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
				log.Printf("[blocklist] Auto-Update: aktualisiere %d Blocklist(en)...", len(due))
				results := m.refreshIDs(ctx, due)
				for _, res := range results {
					if res.Error != "" {
						log.Printf("[blocklist] Auto-Update Fehler bei %q: %s", res.Name, res.Error)
					} else {
						log.Printf("[blocklist] Auto-Update: %q aktualisiert (%d Domains)", res.Name, res.DomainCount)
					}
				}
			}
		}
	}
}

// IsWhitelisted reports whether domain (or any of its parent domains) is explicitly whitelisted.
func (m *Manager) IsWhitelisted(domain string) bool {
	norm := config.NormalizeDomain(domain)
	if norm == "" {
		return false
	}
	m.dataMu.RLock()
	defer m.dataMu.RUnlock()
	_, ok := matchParentSet(m.whitelist, norm)
	return ok
}

// IsBlocked checks whether domain (or any of its parent domains) is blocked.
// Whitelisted domains (including parent domains) always take precedence.
func (m *Manager) IsBlocked(domain string) (bool, string) {
	norm := config.NormalizeDomain(domain)
	if norm == "" {
		return false, ""
	}

	m.dataMu.RLock()
	defer m.dataMu.RUnlock()

	if _, ok := matchParentSet(m.whitelist, norm); ok {
		return false, ""
	}
	if _, src, ok := matchParentMap(m.blocked, norm); ok {
		return true, src
	}
	for _, rx := range m.regexRules {
		if rx.re.MatchString(norm) {
			return true, "Regex: " + rx.pattern
		}
	}
	return false, ""
}

// CheckDomain inspects how a domain would be evaluated against whitelist, blocklists, and regex rules.
func (m *Manager) CheckDomain(domain string) DomainCheckResult {
	norm := config.NormalizeDomain(domain)
	res := DomainCheckResult{Domain: norm}
	if norm == "" {
		return res
	}

	m.dataMu.RLock()
	defer m.dataMu.RUnlock()

	if matched, ok := matchParentSet(m.whitelist, norm); ok {
		res.Whitelisted = true
		res.MatchedRule = matched
		res.Source = "Whitelist"
		return res
	}
	if matched, src, ok := matchParentMap(m.blocked, norm); ok {
		res.Blocked = true
		res.MatchedRule = matched
		res.Source = src
		return res
	}
	for _, rx := range m.regexRules {
		if rx.re.MatchString(norm) {
			res.Blocked = true
			res.MatchedRule = rx.pattern
			res.Source = "Regex-Sperrregel"
			return res
		}
	}
	return res
}

// BlockedCount returns the total number of unique blocked domains currently loaded in memory.
func (m *Manager) BlockedCount() int {
	m.dataMu.RLock()
	defer m.dataMu.RUnlock()
	return len(m.blocked)
}

// Rebuild reloads all enabled cached blocklists, custom blacklist, and whitelist into memory.
func (m *Manager) Rebuild() {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.rebuildLocked()
}

func (m *Manager) rebuildLocked() {
	cfg := m.store.Snapshot()
	newBlocked := make(map[string]string, 65536)
	newWhitelist := make(map[string]struct{}, len(cfg.Whitelist))

	for _, d := range cfg.Whitelist {
		norm := config.NormalizeDomain(d)
		if norm != "" {
			newWhitelist[norm] = struct{}{}
		}
	}

	// Load enabled cached blocklists.
	updatedCounts := make(map[string]int)
	for _, bl := range cfg.Blocklists {
		if !bl.Enabled {
			continue
		}
		path := m.cachePath(cfg.CacheDir, bl.ID)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		domains := ParseDomains(f)
		_ = f.Close()

		updatedCounts[bl.ID] = len(domains)
		for _, d := range domains {
			if _, exists := newBlocked[d]; !exists {
				newBlocked[d] = bl.Name
			}
		}
	}

	// Custom blacklist entries always override source label for clarity.
	for _, d := range cfg.Blacklist {
		norm := config.NormalizeDomain(d)
		if norm != "" {
			newBlocked[norm] = "Eigene Sperrliste"
		}
	}

	// Compile regex blacklist patterns (case-insensitive against normalized lowercase domains).
	newRegexes := make([]compiledRegex, 0, len(cfg.RegexBlacklist))
	for _, pat := range cfg.RegexBlacklist {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			continue
		}
		newRegexes = append(newRegexes, compiledRegex{pattern: pat, re: re})
	}

	// Swap in-memory maps atomically under write lock.
	m.dataMu.Lock()
	m.blocked = newBlocked
	m.whitelist = newWhitelist
	m.regexRules = newRegexes
	m.dataMu.Unlock()

	// Persist refreshed domain counts only if any actually changed.
	changed := false
	for _, bl := range cfg.Blocklists {
		if cnt, ok := updatedCounts[bl.ID]; ok && cnt != bl.DomainCount {
			changed = true
			break
		}
	}
	if changed {
		_ = m.store.Update(func(c *config.Config) error {
			for i := range c.Blocklists {
				if cnt, ok := updatedCounts[c.Blocklists[i].ID]; ok {
					c.Blocklists[i].DomainCount = cnt
				}
			}
			return nil
		})
	}
}

// ToggleList enables or disables a blocklist by ID.
// If enabling a list that has no local cache yet, it is downloaded immediately.
func (m *Manager) ToggleList(ctx context.Context, id string, enabled bool) (config.BlocklistEntry, error) {
	var target config.BlocklistEntry
	var found bool

	err := m.store.Update(func(c *config.Config) error {
		for i := range c.Blocklists {
			if c.Blocklists[i].ID == id {
				c.Blocklists[i].Enabled = enabled
				if !enabled {
					c.Blocklists[i].LastError = ""
				}
				target = c.Blocklists[i]
				found = true
				return nil
			}
		}
		return fmt.Errorf("Blocklist %q nicht gefunden", id)
	})
	if err != nil {
		return config.BlocklistEntry{}, err
	}
	if !found {
		return config.BlocklistEntry{}, fmt.Errorf("Blocklist %q nicht gefunden", id)
	}

	if enabled {
		cfg := m.store.Snapshot()
		if _, statErr := os.Stat(m.cachePath(cfg.CacheDir, id)); errors.Is(statErr, os.ErrNotExist) {
			return m.RefreshList(ctx, id)
		}
	}

	m.Rebuild()

	// Return freshest entry metadata.
	for _, bl := range m.store.Snapshot().Blocklists {
		if bl.ID == id {
			return bl, nil
		}
	}
	return target, nil
}

// RefreshList downloads a single blocklist from its URL, caches it, and rebuilds the index.
func (m *Manager) RefreshList(ctx context.Context, id string) (config.BlocklistEntry, error) {
	results := m.refreshIDs(ctx, []string{id})
	if len(results) == 0 {
		return config.BlocklistEntry{}, fmt.Errorf("Blocklist %q nicht gefunden", id)
	}

	var updated config.BlocklistEntry
	for _, bl := range m.store.Snapshot().Blocklists {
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

// RefreshAllEnabled downloads fresh copies of all currently enabled blocklists concurrently.
func (m *Manager) RefreshAllEnabled(ctx context.Context) []RefreshResult {
	cfg := m.store.Snapshot()
	var ids []string
	for _, bl := range cfg.Blocklists {
		if bl.Enabled {
			ids = append(ids, bl.ID)
		}
	}
	return m.refreshIDs(ctx, ids)
}

// RemoveCache deletes the local cache file for a blocklist ID.
func (m *Manager) RemoveCache(id string) {
	cfg := m.store.Snapshot()
	_ = os.Remove(m.cachePath(cfg.CacheDir, id))
}

func (m *Manager) refreshIDs(ctx context.Context, ids []string) []RefreshResult {
	if len(ids) == 0 {
		return []RefreshResult{}
	}

	cfg := m.store.Snapshot()
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return []RefreshResult{{Error: fmt.Sprintf("Cache-Ordner konnte nicht erstellt werden: %v", err)}}
	}

	byID := make(map[string]config.BlocklistEntry, len(cfg.Blocklists))
	for _, bl := range cfg.Blocklists {
		byID[bl.ID] = bl
	}

	type downloadOutcome struct {
		id          string
		name        string
		domainCount int
		updatedAt   string
		err         error
	}

	targets := make([]config.BlocklistEntry, 0, len(ids))
	for _, id := range ids {
		if bl, ok := byID[id]; ok {
			targets = append(targets, bl)
		}
	}

	outcomes := make([]downloadOutcome, len(targets))
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup

	for i, bl := range targets {
		wg.Add(1)
		go func(idx int, entry config.BlocklistEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			count, err := m.downloadAndCache(ctx, cfg.CacheDir, entry)
			outcomes[idx] = downloadOutcome{
				id:          entry.ID,
				name:        entry.Name,
				domainCount: count,
				updatedAt:   time.Now().UTC().Format(time.RFC3339),
				err:         err,
			}
		}(i, bl)
	}
	wg.Wait()

	results := make([]RefreshResult, 0, len(outcomes))
	outcomeByID := make(map[string]downloadOutcome, len(outcomes))
	for _, o := range outcomes {
		outcomeByID[o.id] = o
		res := RefreshResult{
			ID:          o.id,
			Name:        o.name,
			DomainCount: o.domainCount,
		}
		if o.err != nil {
			res.Error = o.err.Error()
		}
		results = append(results, res)
	}

	_ = m.store.Update(func(c *config.Config) error {
		for i := range c.Blocklists {
			if o, ok := outcomeByID[c.Blocklists[i].ID]; ok {
				if o.err != nil {
					c.Blocklists[i].LastError = o.err.Error()
				} else {
					c.Blocklists[i].DomainCount = o.domainCount
					c.Blocklists[i].LastUpdated = o.updatedAt
					c.Blocklists[i].LastError = ""
				}
			}
		}
		return nil
	})

	m.Rebuild()
	return results
}

func (m *Manager) downloadAndCache(ctx context.Context, cacheDir string, entry config.BlocklistEntry) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, entry.URL, nil)
	if err != nil {
		return 0, fmt.Errorf("ungültige URL: %w", err)
	}
	req.Header.Set("User-Agent", "LocalDNS-BlocklistFetcher/1.0")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("Download fehlgeschlagen: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d von %s", resp.StatusCode, entry.URL)
	}

	limited := io.LimitReader(resp.Body, maxDownloadBytes)
	domains := ParseDomains(limited)
	if len(domains) == 0 {
		return 0, errors.New("keine gültigen Domains in der heruntergeladenen Liste gefunden")
	}

	// Write normalized domain list to cache so subsequent restarts parse ultra-fast.
	targetPath := m.cachePath(cacheDir, entry.ID)
	tmpPath := targetPath + ".tmp"

	f, err := os.Create(tmpPath)
	if err != nil {
		return 0, fmt.Errorf("Cache-Datei erstellen: %w", err)
	}

	bw := bufio.NewWriterSize(f, 64*1024)
	for _, d := range domains {
		if _, err := bw.WriteString(d); err != nil {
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

	return len(domains), nil
}

func (m *Manager) cachePath(cacheDir, id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	safe := b.String()
	if safe == "" {
		safe = "list"
	}
	return filepath.Join(cacheDir, safe+".txt")
}

// ParseDomains parses hosts files, plain domain lists, wildcard lists (*.example.com),
// and AdGuard/AdBlock Plus DNS filter rules (||example.com^) into unique normalized domains.
func ParseDomains(r io.Reader) []string {
	scanner := bufio.NewScanner(r)
	// Support long lines (e.g. hosts files with many entries on one line).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	seen := make(map[string]struct{}, 4096)
	domains := make([]string, 0, 4096)

	add := func(raw string) {
		d := normalizeParsedDomain(raw)
		if d == "" {
			return
		}
		if _, exists := seen[d]; exists {
			return
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Strip UTF-8 BOM if present on the first line.
		line = strings.TrimPrefix(line, "\ufeff")

		// Skip comment lines and ABP exception / cosmetic lines.
		switch line[0] {
		case '#', '!', ';', '[', '/':
			continue
		}
		if strings.HasPrefix(line, "@@") {
			continue
		}

		// Strip inline comments.
		if idx := strings.IndexAny(line, "#!"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}

		// Handle AdGuard / AdBlock Plus domain rule syntax: ||example.com^ or ||example.com^$...
		if strings.HasPrefix(line, "||") {
			rest := line[2:]
			// Ignore rules with URL paths or query strings.
			if strings.ContainsAny(rest, "/?=") {
				continue
			}
			if idx := strings.IndexAny(rest, "^$"); idx >= 0 {
				rest = rest[:idx]
			}
			add(rest)
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		// Hosts format: <IP> <domain1> [<domain2> ...]
		if isHostsIP(fields[0]) {
			for _, f := range fields[1:] {
				add(f)
			}
			continue
		}

		// Plain domain or wildcard domain (*.example.com)
		if len(fields) == 1 {
			token := strings.TrimPrefix(fields[0], "*.")
			add(token)
		}
	}

	return domains
}

func isHostsIP(token string) bool {
	if token == "0.0.0.0" || token == "127.0.0.1" || token == "::" || token == "::1" {
		return true
	}
	return net.ParseIP(token) != nil
}

var ignoredHostnames = map[string]struct{}{
	"localhost":             {},
	"localhost.localdomain": {},
	"local":                 {},
	"broadcasthost":         {},
	"ip6-localhost":         {},
	"ip6-loopback":          {},
	"ip6-localnet":          {},
	"ip6-mcastprefix":       {},
	"ip6-allnodes":          {},
	"ip6-allrouters":        {},
	"ip6-allhosts":          {},
	"0.0.0.0":               {},
}

func normalizeParsedDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	if d == "" || len(d) > 253 {
		return ""
	}
	if _, ignored := ignoredHostnames[d]; ignored {
		return ""
	}
	if !strings.Contains(d, ".") {
		return ""
	}
	if net.ParseIP(d) != nil {
		return ""
	}
	// Quick character validation without allocations.
	prevDot := true
	for i := 0; i < len(d); i++ {
		c := d[i]
		if c == '.' {
			if prevDot {
				return ""
			}
			prevDot = true
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			prevDot = false
			continue
		}
		return ""
	}
	if prevDot {
		return ""
	}
	return d
}

// matchParentSet checks domain and all parent suffixes against a set without allocating.
func matchParentSet(set map[string]struct{}, domain string) (string, bool) {
	cur := domain
	for {
		if _, ok := set[cur]; ok {
			return cur, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			return "", false
		}
		cur = cur[idx+1:]
	}
}

// matchParentMap checks domain and all parent suffixes against a map without allocating.
func matchParentMap(m map[string]string, domain string) (string, string, bool) {
	cur := domain
	for {
		if src, ok := m[cur]; ok {
			return cur, src, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			return "", "", false
		}
		cur = cur[idx+1:]
	}
}
