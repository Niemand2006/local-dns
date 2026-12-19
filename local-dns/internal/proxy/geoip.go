package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"local-dns/internal/config"
)

const (
	geoIPv4URLTemplate = "https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone"
	geoIPv6URLTemplate = "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/%s-aggregated.zone"
	geoDownloadTimeout = 25 * time.Second
	geoMaxZoneBytes    = 8 << 20
)

// GeoIPStatus reports live status of the Reverse Proxy GeoIP country filter.
type GeoIPStatus struct {
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"` // "allow" or "block"
	Countries       []string `json:"countries"`
	LoadedCountries []string `json:"loaded_countries"`
	PrefixCount     int      `json:"prefix_count"`
	BlockedTotal    uint64   `json:"blocked_total"`
	LastUpdated     string   `json:"last_updated,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
}

// GeoIPFilter matches incoming client IPs against cached IPv4 & IPv6 country CIDR zones.
type GeoIPFilter struct {
	store   *config.Store
	blocker *IPBlocker

	opMu   sync.Mutex
	dataMu sync.RWMutex

	enabled         bool
	mode            string
	countries       []string
	loadedCountries []string
	zones           *ipSet
	lastUpdated     string
	lastError       string
	blockedTotal    atomic.Uint64

	// Overridable URL builders for unit tests.
	v4URL func(cc string) string
	v6URL func(cc string) string
}

func newGeoIPFilter(store *config.Store, blocker *IPBlocker) *GeoIPFilter {
	g := &GeoIPFilter{
		store:   store,
		blocker: blocker,
		zones:   newIPSet(),
		v4URL:   func(cc string) string { return fmt.Sprintf(geoIPv4URLTemplate, strings.ToLower(cc)) },
		v6URL:   func(cc string) string { return fmt.Sprintf(geoIPv6URLTemplate, strings.ToLower(cc)) },
	}
	g.Rebuild()
	return g
}

// Startup reloads cached GeoIP country zones and downloads any missing selected countries in the background.
func (g *GeoIPFilter) Startup(ctx context.Context) {
	g.Rebuild()
	cfg := g.store.Snapshot()
	if !cfg.Proxy.GeoIPEnabled || len(cfg.Proxy.GeoIPCountries) == 0 {
		return
	}

	var missing []string
	for _, cc := range cfg.Proxy.GeoIPCountries {
		if _, err := os.Stat(g.zonePath(cfg.CacheDir, cc, false)); errors.Is(err, os.ErrNotExist) {
			missing = append(missing, cc)
		}
	}
	if len(missing) > 0 {
		go func() {
			log.Printf("[proxy-geoip] Lade %d noch nicht gecachte Länder-Zonen (%s)...", len(missing), strings.Join(missing, ", "))
			if err := g.Refresh(ctx); err != nil {
				log.Printf("[proxy-geoip] Fehler beim Laden der GeoIP-Zonen: %v", err)
			}
		}()
	}
}

func (g *GeoIPFilter) zoneDir(cacheDir string) string {
	return filepath.Join(cacheDir, "geoip")
}

func (g *GeoIPFilter) zonePath(cacheDir, cc string, ipv6 bool) string {
	name := strings.ToLower(cc) + ".zone"
	if ipv6 {
		name = strings.ToLower(cc) + "-v6.zone"
	}
	return filepath.Join(g.zoneDir(cacheDir), name)
}

// Rebuild loads all cached zone files for the currently selected GeoIPCountries into RAM.
func (g *GeoIPFilter) Rebuild() {
	cfg := g.store.Snapshot()
	pcfg := cfg.Proxy

	nextSet := newIPSet()
	loaded := make([]string, 0, len(pcfg.GeoIPCountries))
	var newestMod time.Time

	for _, cc := range pcfg.GeoIPCountries {
		countBefore := nextSet.total
		for _, isV6 := range []bool{false, true} {
			path := g.zonePath(cfg.CacheDir, cc, isV6)
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			if info.ModTime().After(newestMod) {
				newestMod = info.ModTime()
			}
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				nextSet.Add(line, cc)
			}
			_ = f.Close()
		}
		if nextSet.total > countBefore {
			loaded = append(loaded, cc)
		}
	}

	g.dataMu.Lock()
	g.enabled = pcfg.GeoIPEnabled
	g.mode = pcfg.GeoIPMode
	g.countries = append([]string(nil), pcfg.GeoIPCountries...)
	g.loadedCountries = loaded
	g.zones = nextSet
	if !newestMod.IsZero() && g.lastUpdated == "" {
		g.lastUpdated = newestMod.UTC().Format(time.RFC3339)
	}
	g.dataMu.Unlock()
}

// Refresh downloads fresh IPv4 and IPv6 CIDR zone files for all selected GeoIPCountries and rebuilds the in-memory table.
func (g *GeoIPFilter) Refresh(ctx context.Context) error {
	g.opMu.Lock()
	defer g.opMu.Unlock()

	cfg := g.store.Snapshot()
	countries := config.NormalizeCountryCodes(cfg.Proxy.GeoIPCountries)
	if len(countries) == 0 {
		g.Rebuild()
		return errors.New("keine Länder für GeoIP ausgewählt")
	}

	dir := g.zoneDir(cfg.CacheDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("GeoIP Cache-Ordner erstellen: %w", err)
	}

	client := &http.Client{Timeout: geoDownloadTimeout}
	var errs []string
	okCount := 0

	for _, cc := range countries {
		v4Err := downloadZoneFile(ctx, client, g.v4URL(cc), g.zonePath(cfg.CacheDir, cc, false))
		if v4Err != nil {
			errs = append(errs, fmt.Sprintf("%s (IPv4): %v", cc, v4Err))
		} else {
			okCount++
		}
		// IPv6 zone is best-effort (some tiny territories have no aggregated v6 zone).
		_ = downloadZoneFile(ctx, client, g.v6URL(cc), g.zonePath(cfg.CacheDir, cc, true))
	}

	g.Rebuild()

	nowStr := time.Now().UTC().Format(time.RFC3339)
	g.dataMu.Lock()
	if okCount > 0 {
		g.lastUpdated = nowStr
	}
	if len(errs) > 0 {
		g.lastError = strings.Join(errs, "; ")
	} else {
		g.lastError = ""
	}
	g.dataMu.Unlock()

	if okCount == 0 && len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func downloadZoneFile(ctx context.Context, client *http.Client, urlStr, dstPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "LocalDNS-GeoIP/1.11")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	entries := ParseIPList(io.LimitReader(resp.Body, geoMaxZoneBytes))
	if len(entries) == 0 {
		return errors.New("leere Zonen-Datei")
	}

	var buf strings.Builder
	for _, e := range entries {
		buf.WriteString(e)
		buf.WriteByte('\n')
	}
	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(buf.String()), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		_ = os.Remove(dstPath)
		if err2 := os.Rename(tmp, dstPath); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

// Check evaluates whether remoteAddr should be blocked by GeoIP country rules.
// Fail-safe: if enabled in allow-mode but no zone data has been loaded yet, traffic is NOT falsely locked out.
func (g *GeoIPFilter) Check(remoteAddr string) (blocked bool, reason string) {
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok {
		return false, ""
	}
	if g.blocker != nil && g.blocker.IsExempt(addr) {
		return false, ""
	}
	if addr.IsLoopback() {
		return false, ""
	}

	g.dataMu.RLock()
	enabled := g.enabled
	mode := g.mode
	countries := g.countries
	loaded := g.loadedCountries
	zones := g.zones
	g.dataMu.RUnlock()

	if !enabled || len(loaded) == 0 || zones == nil || zones.total == 0 {
		return false, ""
	}

	_, matchedCC, found := zones.Match(addr)

	if mode == config.GeoIPModeAllow {
		if !found {
			g.blockedTotal.Add(1)
			return true, fmt.Sprintf("GeoIP (nur %s erlaubt)", strings.Join(countries, ", "))
		}
		return false, ""
	}

	// Block mode: block if IP matches any selected country.
	if found {
		g.blockedTotal.Add(1)
		return true, fmt.Sprintf("GeoIP (Land %s gesperrt)", matchedCC)
	}
	return false, ""
}

// TestIP evaluates an IP address against the currently loaded GeoIP country zones without mutating counters.
func (g *GeoIPFilter) TestIP(rawIP string) (matchedCC string, blocked bool, reason string, err error) {
	addr, ok := parseRemoteAddr(rawIP)
	if !ok {
		return "", false, "", fmt.Errorf("ungültige IP-Adresse %q", rawIP)
	}
	if g.blocker != nil && g.blocker.IsExempt(addr) {
		return "", false, "Ausgenommen (LAN / Whitelist)", nil
	}

	g.dataMu.RLock()
	mode := g.mode
	countries := g.countries
	loaded := g.loadedCountries
	zones := g.zones
	g.dataMu.RUnlock()

	if len(loaded) == 0 || zones == nil || zones.total == 0 {
		return "", false, "Noch keine GeoIP-Länderdaten geladen", nil
	}

	_, cc, found := zones.Match(addr)
	if mode == config.GeoIPModeAllow {
		if found {
			return cc, false, fmt.Sprintf("Erlaubt (Land: %s)", cc), nil
		}
		return "", true, fmt.Sprintf("Blockiert (nicht in erlaubten Ländern: %s)", strings.Join(countries, ", ")), nil
	}
	if found {
		return cc, true, fmt.Sprintf("Blockiert (gesperrtes Land: %s)", cc), nil
	}
	return "", false, "Erlaubt (nicht in gesperrten Ländern)", nil
}

// Status returns a snapshot of the current GeoIP filter state.
func (g *GeoIPFilter) Status() GeoIPStatus {
	g.dataMu.RLock()
	defer g.dataMu.RUnlock()
	loadedCopy := append([]string(nil), g.loadedCountries...)
	sort.Strings(loadedCopy)
	return GeoIPStatus{
		Enabled:         g.enabled,
		Mode:            g.mode,
		Countries:       append([]string(nil), g.countries...),
		LoadedCountries: loadedCopy,
		PrefixCount:     g.zones.total,
		BlockedTotal:    g.blockedTotal.Load(),
		LastUpdated:     g.lastUpdated,
		LastError:       g.lastError,
	}
}
