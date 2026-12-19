package querylog

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxRetainedDays    = 35
	historyFlushPeriod = 2 * time.Minute
)

// DailyBucket holds aggregated DNS query counters for a single calendar day (YYYY-MM-DD, local time).
type DailyBucket struct {
	Date    string `json:"date"`
	Total   uint64 `json:"total"`
	Blocked uint64 `json:"blocked"`
	Cached  uint64 `json:"cached"`
	Local   uint64 `json:"local"`
	Errors  uint64 `json:"errors"`
}

// HistorySnapshot is a complete N-day timeline with totals and block ratio for the dashboard & CSV export.
type HistorySnapshot struct {
	Days       int           `json:"days"`
	Total      uint64        `json:"total"`
	Blocked    uint64        `json:"blocked"`
	Cached     uint64        `json:"cached"`
	Local      uint64        `json:"local"`
	Errors     uint64        `json:"errors"`
	BlockRatio float64       `json:"block_ratio"`
	Daily      []DailyBucket `json:"daily"`
}

type persistedTotals struct {
	StartedAt      time.Time `json:"started_at"`
	TotalQueries   uint64    `json:"total_queries"`
	BlockedQueries uint64    `json:"blocked_queries"`
	CachedQueries  uint64    `json:"cached_queries"`
	LocalQueries   uint64    `json:"local_queries"`
	ErrorQueries   uint64    `json:"error_queries"`
	CacheHits      uint64    `json:"cache_hits,omitempty"`
	CacheMisses    uint64    `json:"cache_misses,omitempty"`
}

type persistedHistory struct {
	Version    int                    `json:"version"`
	SavedAt    time.Time              `json:"saved_at"`
	Totals     *persistedTotals       `json:"totals,omitempty"`
	TopDomains []DomainCount          `json:"top_domains,omitempty"`
	TopBlocked []DomainCount          `json:"top_blocked,omitempty"`
	TopClients []ClientCount          `json:"top_clients,omitempty"`
	Daily      map[string]DailyBucket `json:"daily"`
	Hourly     map[int64]HourlyBucket `json:"hourly,omitempty"`
}

// SetCacheCountersProvider registers a callback returning live DNS cache hits and misses
// so they are persisted alongside query statistics across restarts.
func (l *Log) SetCacheCountersProvider(fn func() (hits, misses uint64)) {
	l.mu.Lock()
	l.cacheCountersFn = fn
	l.mu.Unlock()
}

// PersistedCacheCounters returns the cache hit/miss counters restored from stats-history.json.
func (l *Log) PersistedCacheCounters() (hits, misses uint64) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.persistedCacheHits, l.persistedCacheMisses
}

// EnablePersistence loads any existing 30-day stats history from filePath and starts
// a periodic background flusher (every 2 minutes if dirty).
func (l *Log) EnablePersistence(ctx context.Context, filePath string) {
	if strings.TrimSpace(filePath) == "" {
		return
	}
	l.mu.Lock()
	l.historyPath = filePath
	if l.daily == nil {
		l.daily = make(map[string]*DailyBucket, maxRetainedDays)
	}
	l.loadHistoryLocked(filePath)
	l.mu.Unlock()

	if ctx == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(historyFlushPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = l.Flush()
				return
			case <-ticker.C:
				if err := l.Flush(); err != nil {
					log.Printf("[stats] Langzeit-Statistik konnte nicht gespeichert werden: %v", err)
				}
			}
		}
	}()
}

func (l *Log) loadHistoryLocked(filePath string) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return
	}
	var disk persistedHistory
	if err := json.Unmarshal(raw, &disk); err != nil {
		log.Printf("[stats] Warnung: konnte %s nicht laden: %v", filePath, err)
		return
	}
	cutoffDay := time.Now().Local().AddDate(0, 0, -maxRetainedDays).Format("2006-01-02")
	for day, b := range disk.Daily {
		if day < cutoffDay {
			continue
		}
		cp := b
		cp.Date = day
		l.daily[day] = &cp
	}
	cutoffHour := time.Now().Local().Truncate(time.Hour).Unix() - 48*3600
	for hk, hb := range disk.Hourly {
		if hk < cutoffHour {
			continue
		}
		l.hourly[hk] = &hourCounters{
			total:   hb.Total,
			blocked: hb.Blocked,
			cached:  hb.Cached,
		}
	}

	if disk.Totals != nil {
		l.totalQueries = disk.Totals.TotalQueries
		l.blockedQueries = disk.Totals.BlockedQueries
		l.cachedQueries = disk.Totals.CachedQueries
		l.localQueries = disk.Totals.LocalQueries
		l.errorQueries = disk.Totals.ErrorQueries
		l.persistedCacheHits = disk.Totals.CacheHits
		l.persistedCacheMisses = disk.Totals.CacheMisses
		if !disk.Totals.StartedAt.IsZero() {
			l.startedAt = disk.Totals.StartedAt
		}
	} else if len(disk.Daily) > 0 {
		// Seamless upgrade from v1 stats-history.json: backfill lifetime totals from daily buckets.
		var earliest string
		for day, b := range disk.Daily {
			if earliest == "" || day < earliest {
				earliest = day
			}
			l.totalQueries += b.Total
			l.blockedQueries += b.Blocked
			l.cachedQueries += b.Cached
			l.localQueries += b.Local
			l.errorQueries += b.Errors
		}
		l.persistedCacheHits = l.cachedQueries
		nonCacheable := l.blockedQueries + l.localQueries + l.cachedQueries
		if l.totalQueries > nonCacheable {
			l.persistedCacheMisses = l.totalQueries - nonCacheable
		}
		if t, err := time.ParseInLocation("2006-01-02", earliest, time.Local); err == nil {
			l.startedAt = t.UTC()
		}
		l.historyDirty = true
	}

	for _, dc := range disk.TopDomains {
		if dc.Domain != "" && dc.Count > 0 {
			l.domainCounts[dc.Domain] = dc.Count
		}
	}
	for _, dc := range disk.TopBlocked {
		if dc.Domain != "" && dc.Count > 0 {
			l.blockedCounts[dc.Domain] = dc.Count
		}
	}
	for _, cc := range disk.TopClients {
		if cc.Client != "" && cc.Count > 0 {
			l.clientCounts[cc.Client] = cc.Count
		}
	}
}

// Flush atomically writes dirty 30-day statistics, lifetime KPI counters, and top lists to disk.
func (l *Log) Flush() error {
	l.mu.Lock()
	if l.historyPath == "" || !l.historyDirty {
		l.mu.Unlock()
		return nil
	}
	path := l.historyPath
	cacheFn := l.cacheCountersFn
	cacheHits := l.persistedCacheHits
	cacheMisses := l.persistedCacheMisses
	if cacheFn != nil {
		// Release lock around callback just in case, or snapshot after below; grab live counters safely.
		l.mu.Unlock()
		cacheHits, cacheMisses = cacheFn()
		l.mu.Lock()
		if l.historyPath == "" {
			l.mu.Unlock()
			return nil
		}
		l.persistedCacheHits = cacheHits
		l.persistedCacheMisses = cacheMisses
	}
	payload := persistedHistory{
		Version: 2,
		SavedAt: time.Now().UTC(),
		Totals: &persistedTotals{
			StartedAt:      l.startedAt,
			TotalQueries:   l.totalQueries,
			BlockedQueries: l.blockedQueries,
			CachedQueries:  l.cachedQueries,
			LocalQueries:   l.localQueries,
			ErrorQueries:   l.errorQueries,
			CacheHits:      cacheHits,
			CacheMisses:    cacheMisses,
		},
		TopDomains: topDomainCounts(l.domainCounts, 200),
		TopBlocked: topDomainCounts(l.blockedCounts, 200),
		TopClients: topClientCounts(l.clientCounts, 200),
		Daily:      make(map[string]DailyBucket, len(l.daily)),
		Hourly:     make(map[int64]HourlyBucket, len(l.hourly)),
	}
	for k, v := range l.daily {
		payload.Daily[k] = *v
	}
	for k, v := range l.hourly {
		payload.Hourly[k] = HourlyBucket{
			Total:   v.total,
			Blocked: v.blocked,
			Cached:  v.cached,
		}
	}
	l.historyDirty = false
	l.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (l *Log) recordDailyLocked(entry Entry) {
	if l.daily == nil {
		l.daily = make(map[string]*DailyBucket, maxRetainedDays)
	}
	dayKey := entry.Timestamp.Local().Format("2006-01-02")
	b, ok := l.daily[dayKey]
	if !ok {
		b = &DailyBucket{Date: dayKey}
		l.daily[dayKey] = b
		cutoff := entry.Timestamp.Local().AddDate(0, 0, -maxRetainedDays).Format("2006-01-02")
		for k := range l.daily {
			if k < cutoff {
				delete(l.daily, k)
			}
		}
	}
	b.Total++
	if entry.Cached {
		b.Cached++
	}
	switch entry.Status {
	case StatusBlocked:
		b.Blocked++
	case StatusLocal:
		b.Local++
	case StatusError:
		b.Errors++
	}
	l.historyDirty = true
}

// DailyHistory returns a continuous N-day history (e.g. 7 or 30 days) ending today.
func (l *Log) DailyHistory(days int) HistorySnapshot {
	if days < 1 {
		days = 7
	}
	if days > 30 {
		days = 30
	}
	l.mu.RLock()
	dailyCopy := make(map[string]DailyBucket, len(l.daily))
	for k, v := range l.daily {
		dailyCopy[k] = *v
	}
	l.mu.RUnlock()

	return buildHistorySnapshot(days, []map[string]DailyBucket{dailyCopy})
}

// ExportDailyBuckets returns non-empty daily buckets for the last N days (for compact Cluster heartbeat stats).
func (l *Log) ExportDailyBuckets(days int) []DailyBucket {
	if days < 1 {
		days = 30
	}
	if days > 30 {
		days = 30
	}
	cutoff := time.Now().Local().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]DailyBucket, 0, len(l.daily))
	for k, v := range l.daily {
		if k >= cutoff && v.Total > 0 {
			out = append(out, *v)
		}
	}
	return out
}

// MergeDailyHistories merges daily buckets from multiple cluster nodes into a combined Multi-Site timeline.
func MergeDailyHistories(days int, sources [][]DailyBucket) HistorySnapshot {
	if days < 1 {
		days = 7
	}
	if days > 30 {
		days = 30
	}
	maps := make([]map[string]DailyBucket, 0, len(sources))
	for _, src := range sources {
		m := make(map[string]DailyBucket, len(src))
		for _, b := range src {
			if b.Date == "" {
				continue
			}
			m[b.Date] = b
		}
		maps = append(maps, m)
	}
	return buildHistorySnapshot(days, maps)
}

func buildHistorySnapshot(days int, sources []map[string]DailyBucket) HistorySnapshot {
	now := time.Now().Local()
	snap := HistorySnapshot{
		Days:  days,
		Daily: make([]DailyBucket, 0, days),
	}
	for i := days - 1; i >= 0; i-- {
		dayKey := now.AddDate(0, 0, -i).Format("2006-01-02")
		agg := DailyBucket{Date: dayKey}
		for _, src := range sources {
			if b, ok := src[dayKey]; ok {
				agg.Total += b.Total
				agg.Blocked += b.Blocked
				agg.Cached += b.Cached
				agg.Local += b.Local
				agg.Errors += b.Errors
			}
		}
		snap.Daily = append(snap.Daily, agg)
		snap.Total += agg.Total
		snap.Blocked += agg.Blocked
		snap.Cached += agg.Cached
		snap.Local += agg.Local
		snap.Errors += agg.Errors
	}
	if snap.Total > 0 {
		snap.BlockRatio = float64(snap.Blocked) / float64(snap.Total) * 100.0
	}
	return snap
}

// FormatHistoryCSV renders a HistorySnapshot as a semicolon-separated UTF-8 CSV (Excel-friendly in DE locale).
func FormatHistoryCSV(snap HistorySnapshot) string {
	var b strings.Builder
	b.WriteString("\xEF\xBB\xBF") // UTF-8 BOM for Excel
	b.WriteString("Datum;Gesamt;Geblockt;Blockrate_Prozent;Cache;Lokal;Fehler\r\n")
	for _, d := range snap.Daily {
		ratio := 0.0
		if d.Total > 0 {
			ratio = float64(d.Blocked) / float64(d.Total) * 100.0
		}
		fmt.Fprintf(&b, "%s;%d;%d;%.2f;%d;%d;%d\r\n",
			d.Date, d.Total, d.Blocked, ratio, d.Cached, d.Local, d.Errors)
	}
	return b.String()
}
