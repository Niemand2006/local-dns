package querylog

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultCapacity      = 2000
	maxTrackedKeys       = 10000
	maxStreamSubscribers = 16
	streamBufferSize     = 128

	StatusAllowed = "allowed"
	StatusBlocked = "blocked"
	StatusLocal   = "local"
	StatusError   = "error"
)

// ErrTooManySubscribers is returned when the SSE live-stream subscriber limit is reached.
var ErrTooManySubscribers = errors.New("zu viele aktive Live-Stream-Verbindungen")

// Entry represents a single DNS query logged by the server.
type Entry struct {
	ID         uint64    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	ClientIP   string    `json:"client_ip"`
	ClientMAC  string    `json:"client_mac,omitempty"`
	ClientName string    `json:"client_name,omitempty"`
	Groups     []string  `json:"groups,omitempty"`
	Remote     bool      `json:"remote,omitempty"`
	Domain     string    `json:"domain"`
	QueryType  string    `json:"query_type"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	Answer     string    `json:"answer,omitempty"`
	DurationMs float64   `json:"duration_ms"`
	Cached     bool      `json:"cached,omitempty"`
}

// HourlyBucket holds aggregated query metrics for a single clock hour.
type HourlyBucket struct {
	Hour    string `json:"hour"`
	Total   uint64 `json:"total"`
	Blocked uint64 `json:"blocked"`
	Cached  uint64 `json:"cached"`
}

// DomainCount represents a domain and its query count.
type DomainCount struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

// ClientCount represents a client IP and its query count.
type ClientCount struct {
	Client string `json:"client"`
	Count  uint64 `json:"count"`
}

// Stats aggregates overall query metrics, top leaderboards, and 24-hour history.
type Stats struct {
	TotalQueries   uint64         `json:"total_queries"`
	BlockedQueries uint64         `json:"blocked_queries"`
	CachedQueries  uint64         `json:"cached_queries"`
	LocalQueries   uint64         `json:"local_queries"`
	ErrorQueries   uint64         `json:"error_queries"`
	BlockRatio     float64        `json:"block_ratio"`
	TopDomains     []DomainCount  `json:"top_domains"`
	TopBlocked     []DomainCount  `json:"top_blocked"`
	TopClients     []ClientCount  `json:"top_clients"`
	Hourly         []HourlyBucket `json:"hourly"`
	StartedAt      time.Time      `json:"started_at"`
}

type hourCounters struct {
	total   uint64
	blocked uint64
	cached  uint64
}

// Log is a thread-safe fixed-capacity ring buffer with live query statistics.
type Log struct {
	mu       sync.RWMutex
	capacity int
	entries  []Entry
	head     int
	count    int
	nextID   uint64

	startedAt      time.Time
	totalQueries   uint64
	blockedQueries uint64
	cachedQueries  uint64
	localQueries   uint64
	errorQueries   uint64
	domainCounts   map[string]uint64
	blockedCounts  map[string]uint64
	clientCounts   map[string]uint64
	lastSeenByIP   map[string]time.Time
	lastSeenByMAC  map[string]time.Time
	hourly         map[int64]*hourCounters
	daily          map[string]*DailyBucket
	historyPath    string
	historyDirty   bool

	persistedCacheHits   uint64
	persistedCacheMisses uint64
	cacheCountersFn      func() (hits, misses uint64)

	disk      *diskStore
	subMu     sync.RWMutex
	subs      map[uint64]chan Entry
	nextSubID uint64
}

// New creates a new query log ring buffer with the given capacity (defaults to 2000).
func New(capacity int) *Log {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Log{
		capacity:      capacity,
		entries:       make([]Entry, capacity),
		startedAt:     time.Now().UTC(),
		domainCounts:  make(map[string]uint64),
		blockedCounts: make(map[string]uint64),
		clientCounts:  make(map[string]uint64),
		lastSeenByIP:  make(map[string]time.Time),
		lastSeenByMAC: make(map[string]time.Time),
		hourly:        make(map[int64]*hourCounters, 24),
		daily:         make(map[string]*DailyBucket, maxRetainedDays),
		subs:          make(map[uint64]chan Entry),
	}
}

// EnableDiskLog activates daily rotated JSONL query log persistence under dir and hydrates the ring buffer.
func (l *Log) EnableDiskLog(ctx context.Context, dir string, retentionDays int) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	ds := newDiskStore(dir, retentionDays)
	if retentionDays > 0 {
		hydrated, maxID := ds.loadRecentEntries(l.capacity)
		if len(hydrated) > 0 {
			l.mu.Lock()
			for _, e := range hydrated {
				l.entries[l.head] = e
				l.head = (l.head + 1) % l.capacity
				if l.count < l.capacity {
					l.count++
				}
				l.recordLastSeenLocked(e)
			}
			if maxID > l.nextID {
				l.nextID = maxID
			}
			l.mu.Unlock()
		}
	}
	l.mu.Lock()
	l.disk = ds
	l.mu.Unlock()
	go ds.runWriter(ctx)
}

// SetRetentionDays dynamically updates disk query log retention (0 disables disk writes).
func (l *Log) SetRetentionDays(days int) {
	l.mu.RLock()
	ds := l.disk
	l.mu.RUnlock()
	if ds != nil {
		ds.SetRetentionDays(days)
	}
}

// FlushDisk blocks until all queued disk log entries are flushed to disk (useful in tests/shutdown).
func (l *Log) FlushDisk(ctx context.Context) {
	l.mu.RLock()
	ds := l.disk
	l.mu.RUnlock()
	if ds != nil {
		ds.Flush(ctx)
	}
}

// WaitDiskStopped blocks until the background disk writer goroutine has flushed and closed its file handle.
func (l *Log) WaitDiskStopped() {
	l.mu.RLock()
	ds := l.disk
	l.mu.RUnlock()
	if ds != nil {
		<-ds.stoppedCh
	}
}

// Subscribe opens a bounded live-stream channel receiving newly recorded DNS queries.
func (l *Log) Subscribe() (<-chan Entry, func(), error) {
	l.subMu.Lock()
	defer l.subMu.Unlock()
	if len(l.subs) >= maxStreamSubscribers {
		return nil, nil, ErrTooManySubscribers
	}
	l.nextSubID++
	id := l.nextSubID
	ch := make(chan Entry, streamBufferSize)
	l.subs[id] = ch
	cancel := func() {
		l.subMu.Lock()
		if existing, ok := l.subs[id]; ok {
			delete(l.subs, id)
			close(existing)
		}
		l.subMu.Unlock()
	}
	return ch, cancel, nil
}

// Record stores a new DNS query entry in the ring buffer, updates statistics,
// enqueues async disk persistence, and notifies live-stream subscribers without holding l.mu.
func (l *Log) Record(entry Entry) {
	l.mu.Lock()
	l.nextID++
	entry.ID = l.nextID
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	if len(entry.Groups) > 0 {
		entry.Groups = append([]string(nil), entry.Groups...)
	}

	l.entries[l.head] = entry
	l.head = (l.head + 1) % l.capacity
	if l.count < l.capacity {
		l.count++
	}

	l.totalQueries++
	l.recordLastSeenLocked(entry)
	if entry.Cached {
		l.cachedQueries++
	}
	switch entry.Status {
	case StatusBlocked:
		l.blockedQueries++
		incrementBounded(l.blockedCounts, entry.Domain)
	case StatusLocal:
		l.localQueries++
	case StatusError:
		l.errorQueries++
	}

	// Update 24-hour rolling bucket keyed by local clock hour.
	l.recordDailyLocked(entry)
	hourKey := entry.Timestamp.Local().Truncate(time.Hour).Unix()
	hc, ok := l.hourly[hourKey]
	if !ok {
		hc = &hourCounters{}
		l.hourly[hourKey] = hc
		// Prune buckets older than 48h to keep map tiny.
		cutoff := hourKey - 48*3600
		for k := range l.hourly {
			if k < cutoff {
				delete(l.hourly, k)
			}
		}
	}
	hc.total++
	if entry.Status == StatusBlocked {
		hc.blocked++
	}
	if entry.Cached {
		hc.cached++
	}

	if entry.Domain != "" {
		incrementBounded(l.domainCounts, entry.Domain)
	}
	if entry.ClientIP != "" {
		clientKey := entry.ClientIP
		if entry.ClientName != "" {
			clientKey = entry.ClientName + " (" + entry.ClientIP + ")"
		}
		incrementBounded(l.clientCounts, clientKey)
	}
	ds := l.disk
	l.mu.Unlock()

	if ds != nil {
		ds.Enqueue(entry)
	}

	l.subMu.RLock()
	for _, ch := range l.subs {
		select {
		case ch <- entry:
		default:
			// Drop for slow consumers so DNS query workers never block.
		}
	}
	l.subMu.RUnlock()
}

// Recent returns recent query entries in newest-first order with optional search and status filters.
func (l *Log) Recent(limit int, search string, status string) []Entry {
	res := l.Query(context.Background(), QueryFilter{
		Search: search,
		Status: status,
		Limit:  limit,
	})
	return res.Entries
}

// ClientRecentDomains collects up to maxPerClient distinct queried domains per ClientIP and ClientMAC
// from the in-memory ring buffer (for fast offline DNS device fingerprinting).
func (l *Log) ClientRecentDomains(maxPerClient int) (byIP map[string][]string, byMAC map[string][]string) {
	if maxPerClient <= 0 {
		maxPerClient = 30
	}
	byIP = make(map[string][]string)
	byMAC = make(map[string][]string)
	seenIP := make(map[string]map[string]struct{})
	seenMAC := make(map[string]map[string]struct{})

	l.mu.RLock()
	defer l.mu.RUnlock()

	for i := 0; i < l.count; i++ {
		idx := (l.head - 1 - i + l.capacity) % l.capacity
		e := l.entries[idx]
		if e.Domain == "" {
			continue
		}
		if ip := strings.TrimSpace(e.ClientIP); ip != "" {
			if len(byIP[ip]) < maxPerClient {
				if seenIP[ip] == nil {
					seenIP[ip] = make(map[string]struct{})
				}
				if _, dup := seenIP[ip][e.Domain]; !dup {
					seenIP[ip][e.Domain] = struct{}{}
					byIP[ip] = append(byIP[ip], e.Domain)
				}
			}
		}
		if mac := strings.ToLower(strings.TrimSpace(e.ClientMAC)); mac != "" {
			if len(byMAC[mac]) < maxPerClient {
				if seenMAC[mac] == nil {
					seenMAC[mac] = make(map[string]struct{})
				}
				if _, dup := seenMAC[mac][e.Domain]; !dup {
					seenMAC[mac][e.Domain] = struct{}{}
					byMAC[mac] = append(byMAC[mac], e.Domain)
				}
			}
		}
	}
	return byIP, byMAC
}

// Query searches the RAM ring buffer and, when needed, persisted daily JSONL files.
func (l *Log) Query(ctx context.Context, f QueryFilter) QueryResult {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}

	l.mu.RLock()
	ds := l.disk
	ramCount := l.count
	var oldestRAM time.Time
	if ramCount > 0 {
		oldestIdx := (l.head - ramCount + l.capacity) % l.capacity
		oldestRAM = l.entries[oldestIdx].Timestamp
	}

	diskEnabled := ds != nil && ds.RetentionDays() > 0
	retentionDays := 0
	if ds != nil {
		retentionDays = ds.RetentionDays()
	}

	// Fast path: check RAM ring buffer first.
	ramMatches := make([]Entry, 0, min(limit, ramCount))
	for i := 0; i < ramCount && len(ramMatches) < limit; i++ {
		idx := (l.head - 1 - i + l.capacity) % l.capacity
		e := l.entries[idx]
		if !f.From.IsZero() && e.Timestamp.Before(f.From) {
			break
		}
		if !f.To.IsZero() && e.Timestamp.After(f.To) {
			continue
		}
		if matchEntryFilter(e, f) {
			ramMatches = append(ramMatches, e)
		}
	}
	l.mu.RUnlock()

	needDisk := false
	if diskEnabled {
		// Fall back to disk if caller explicitly asked for a range older than RAM or RAM didn't fill limit with filters/range.
		if !f.From.IsZero() && (ramCount == 0 || f.From.Before(oldestRAM)) && len(ramMatches) < limit {
			needDisk = true
		} else if !f.To.IsZero() && (ramCount == 0 || f.To.Before(oldestRAM)) {
			needDisk = true
		} else if (f.Search != "" || f.Client != "" || f.Group != "" || f.Status != "" || f.QueryType != "") && len(ramMatches) < limit && ramCount >= l.capacity {
			needDisk = true
		}
	}

	if !needDisk {
		return QueryResult{
			Entries:       ramMatches,
			FromDisk:      false,
			RetentionDays: retentionDays,
			DiskEnabled:   diskEnabled,
		}
	}

	// Flush pending RAM writes so newest entries are visible on disk too.
	ds.Flush(ctx)
	entries, truncated := ds.searchDisk(ctx, f, limit)
	return QueryResult{
		Entries:       entries,
		FromDisk:      true,
		Truncated:     truncated,
		RetentionDays: retentionDays,
		DiskEnabled:   diskEnabled,
	}
}

// Stats returns aggregated counters and the top-N domains, blocked domains, and clients.
func (l *Log) Stats(topN int) Stats {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if topN <= 0 {
		topN = 10
	}

	var ratio float64
	if l.totalQueries > 0 {
		ratio = float64(l.blockedQueries) / float64(l.totalQueries) * 100.0
	}

	// Build continuous 24-hour history ending at the current local hour.
	nowHour := time.Now().Local().Truncate(time.Hour)
	hourly := make([]HourlyBucket, 24)
	for i := 0; i < 24; i++ {
		t := nowHour.Add(time.Duration(i-23) * time.Hour)
		b := HourlyBucket{Hour: t.Format("15:00")}
		if hc, ok := l.hourly[t.Unix()]; ok {
			b.Total = hc.total
			b.Blocked = hc.blocked
			b.Cached = hc.cached
		}
		hourly[i] = b
	}

	return Stats{
		TotalQueries:   l.totalQueries,
		BlockedQueries: l.blockedQueries,
		CachedQueries:  l.cachedQueries,
		LocalQueries:   l.localQueries,
		ErrorQueries:   l.errorQueries,
		BlockRatio:     ratio,
		TopDomains:     topDomainCounts(l.domainCounts, topN),
		TopBlocked:     topDomainCounts(l.blockedCounts, topN),
		TopClients:     topClientCounts(l.clientCounts, topN),
		Hourly:         hourly,
		StartedAt:      l.startedAt,
	}
}

// Clear resets the ring buffer, all accumulated statistics, and rotated JSONL disk logs.
func (l *Log) Clear() {
	l.mu.Lock()
	l.entries = make([]Entry, l.capacity)
	l.head = 0
	l.count = 0
	l.totalQueries = 0
	l.blockedQueries = 0
	l.cachedQueries = 0
	l.localQueries = 0
	l.errorQueries = 0
	l.domainCounts = make(map[string]uint64)
	l.blockedCounts = make(map[string]uint64)
	l.clientCounts = make(map[string]uint64)
	l.lastSeenByIP = make(map[string]time.Time)
	l.lastSeenByMAC = make(map[string]time.Time)
	l.hourly = make(map[int64]*hourCounters, 24)
	l.daily = make(map[string]*DailyBucket, maxRetainedDays)
	l.persistedCacheHits = 0
	l.persistedCacheMisses = 0
	l.historyDirty = true
	l.startedAt = time.Now().UTC()
	ds := l.disk
	l.mu.Unlock()

	_ = l.Flush()
	if ds != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ds.ClearFiles(ctx)
	}
}

func (l *Log) recordLastSeenLocked(entry Entry) {
	ts := entry.Timestamp
	if ts.IsZero() {
		return
	}
	if ip := strings.TrimSpace(entry.ClientIP); ip != "" {
		if prev, exists := l.lastSeenByIP[ip]; exists {
			if ts.After(prev) {
				l.lastSeenByIP[ip] = ts
			}
		} else if len(l.lastSeenByIP) < maxTrackedKeys {
			l.lastSeenByIP[ip] = ts
		}
	}
	if mac := strings.ToLower(strings.TrimSpace(entry.ClientMAC)); mac != "" {
		if prev, exists := l.lastSeenByMAC[mac]; exists {
			if ts.After(prev) {
				l.lastSeenByMAC[mac] = ts
			}
		} else if len(l.lastSeenByMAC) < maxTrackedKeys {
			l.lastSeenByMAC[mac] = ts
		}
	}
}

// ClientLastSeen returns snapshots of the most recent DNS query timestamp per client IP and MAC.
func (l *Log) ClientLastSeen() (byIP map[string]time.Time, byMAC map[string]time.Time) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	byIP = make(map[string]time.Time, len(l.lastSeenByIP))
	for k, v := range l.lastSeenByIP {
		byIP[k] = v
	}
	byMAC = make(map[string]time.Time, len(l.lastSeenByMAC))
	for k, v := range l.lastSeenByMAC {
		byMAC[k] = v
	}
	return byIP, byMAC
}

func incrementBounded(m map[string]uint64, key string) {
	if _, exists := m[key]; exists {
		m[key]++
		return
	}
	if len(m) >= maxTrackedKeys {
		return
	}
	m[key] = 1
}

func topDomainCounts(m map[string]uint64, n int) []DomainCount {
	if len(m) == 0 {
		return []DomainCount{}
	}
	items := make([]DomainCount, 0, len(m))
	for k, v := range m {
		items = append(items, DomainCount{Domain: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Domain < items[j].Domain
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}

func topClientCounts(m map[string]uint64, n int) []ClientCount {
	if len(m) == 0 {
		return []ClientCount{}
	}
	items := make([]ClientCount, 0, len(m))
	for k, v := range m {
		items = append(items, ClientCount{Client: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Client < items[j].Client
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}
