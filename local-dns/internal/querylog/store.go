package querylog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	diskWriteQueueSize   = 2048
	diskFlushInterval    = 1 * time.Second
	maxDiskScanLines     = 100000
	maxDiskScanBytes     = 32 * 1024 * 1024 // 32 MiB hard safety cap
	reverseReadChunkSize = 64 * 1024
	defaultQueryLimit    = 200
	maxQueryLimit        = 500
)

// QueryFilter controls searching across RAM and persisted daily JSONL query logs.
type QueryFilter struct {
	Search    string
	Status    string // "", "all", "blocked", "allowed", "local", "error", "cached"
	Client    string
	Group     string
	QueryType string
	From      time.Time
	To        time.Time
	Limit     int
}

// QueryResult bundles matched query log entries with metadata for the UI.
type QueryResult struct {
	Entries       []Entry `json:"entries"`
	FromDisk      bool    `json:"from_disk"`
	Truncated     bool    `json:"truncated,omitempty"`
	RetentionDays int     `json:"retention_days"`
	DiskEnabled   bool    `json:"disk_enabled"`
}

type diskStore struct {
	dir           string
	mu            sync.RWMutex
	retentionDays int

	writeCh     chan Entry
	clearCh     chan chan struct{}
	flushCh     chan chan struct{}
	retentionCh chan int
	stopOnce    sync.Once
	stoppedCh   chan struct{}
}

func newDiskStore(dir string, retentionDays int) *diskStore {
	if retentionDays < 0 {
		retentionDays = 0
	}
	return &diskStore{
		dir:           dir,
		retentionDays: retentionDays,
		writeCh:       make(chan Entry, diskWriteQueueSize),
		clearCh:       make(chan chan struct{}, 4),
		flushCh:       make(chan chan struct{}, 4),
		retentionCh:   make(chan int, 4),
		stoppedCh:     make(chan struct{}),
	}
}

func (d *diskStore) RetentionDays() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.retentionDays
}

func (d *diskStore) SetRetentionDays(days int) {
	if days < 0 {
		days = 0
	}
	if days > 90 {
		days = 90
	}
	d.mu.Lock()
	d.retentionDays = days
	d.mu.Unlock()
	select {
	case d.retentionCh <- days:
	default:
	}
}

func (d *diskStore) Enqueue(e Entry) {
	if d.RetentionDays() <= 0 {
		return
	}
	select {
	case d.writeCh <- e:
	default:
		// Never stall DNS workers if disk writer lags behind.
	}
}

func (d *diskStore) Flush(ctx context.Context) {
	done := make(chan struct{})
	select {
	case d.flushCh <- done:
	case <-d.stoppedCh:
		return
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-d.stoppedCh:
	case <-ctx.Done():
	}
}

func (d *diskStore) ClearFiles(ctx context.Context) {
	done := make(chan struct{})
	select {
	case d.clearCh <- done:
	case <-d.stoppedCh:
		return
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-d.stoppedCh:
	case <-ctx.Done():
	}
}

func (d *diskStore) runWriter(ctx context.Context) {
	defer close(d.stoppedCh)

	var (
		curDate string
		curFile *os.File
		curBuf  *bufio.Writer
	)

	closeCurrent := func() {
		if curBuf != nil {
			_ = curBuf.Flush()
			curBuf = nil
		}
		if curFile != nil {
			_ = curFile.Close()
			curFile = nil
		}
		curDate = ""
	}
	defer closeCurrent()

	openForDate := func(dateStr string) bool {
		if curDate == dateStr && curFile != nil && curBuf != nil {
			return true
		}
		closeCurrent()
		if err := os.MkdirAll(d.dir, 0o755); err != nil {
			log.Printf("[querylog] Ordner %s konnte nicht erstellt werden: %v", d.dir, err)
			return false
		}
		path := filepath.Join(d.dir, dateStr+".jsonl")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Printf("[querylog] Datei %s konnte nicht geöffnet werden: %v", path, err)
			return false
		}
		curDate = dateStr
		curFile = f
		curBuf = bufio.NewWriterSize(f, 32*1024)
		d.pruneOldFiles()
		return true
	}

	writeEntry := func(e Entry) {
		if d.RetentionDays() <= 0 {
			return
		}
		dateStr := e.Timestamp.Local().Format("2006-01-02")
		if !openForDate(dateStr) {
			return
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return
		}
		_, _ = curBuf.Write(raw)
		_ = curBuf.WriteByte('\n')
	}

	drainWrites := func() {
		for {
			select {
			case e := <-d.writeCh:
				writeEntry(e)
			default:
				if curBuf != nil {
					_ = curBuf.Flush()
				}
				return
			}
		}
	}

	d.pruneOldFiles()
	ticker := time.NewTicker(diskFlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			drainWrites()
			return
		case e := <-d.writeCh:
			writeEntry(e)
			// Batch any already queued entries before flushing.
			for i := 0; i < 64; i++ {
				select {
				case next := <-d.writeCh:
					writeEntry(next)
				default:
					i = 64
				}
			}
			if curBuf != nil {
				_ = curBuf.Flush()
			}
		case <-ticker.C:
			if curBuf != nil {
				_ = curBuf.Flush()
			}
		case done := <-d.flushCh:
			drainWrites()
			close(done)
		case days := <-d.retentionCh:
			if days <= 0 {
				closeCurrent()
			} else {
				d.pruneOldFiles()
			}
		case done := <-d.clearCh:
			// Discard pending queued writes before removing files.
		drainLoop:
			for {
				select {
				case <-d.writeCh:
				default:
					break drainLoop
				}
			}
			closeCurrent()
			d.removeAllJSONL()
			close(done)
		}
	}
}

func (d *diskStore) listDateFilesDesc() []string {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return nil
	}
	files := make([]string, 0, len(entries))
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if len(name) == len("2006-01-02.jsonl") && strings.HasSuffix(name, ".jsonl") {
			if _, err := time.ParseInLocation("2006-01-02", strings.TrimSuffix(name, ".jsonl"), time.Local); err == nil {
				files = append(files, name)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	return files
}

func (d *diskStore) pruneOldFiles() {
	days := d.RetentionDays()
	if days <= 0 {
		return
	}
	cutoff := time.Now().Local().AddDate(0, 0, -(days - 1))
	cutoffKey := cutoff.Format("2006-01-02")
	for _, name := range d.listDateFilesDesc() {
		dayKey := strings.TrimSuffix(name, ".jsonl")
		if dayKey < cutoffKey {
			_ = os.Remove(filepath.Join(d.dir, name))
		}
	}
}

func (d *diskStore) removeAllJSONL() {
	for _, name := range d.listDateFilesDesc() {
		_ = os.Remove(filepath.Join(d.dir, name))
	}
}

// loadRecentEntries reads up to maxEntries newest entries across daily JSONL files (returned oldest-first for ring hydration).
func (d *diskStore) loadRecentEntries(maxEntries int) ([]Entry, uint64) {
	if maxEntries <= 0 {
		return nil, 0
	}
	files := d.listDateFilesDesc()
	if len(files) == 0 {
		return nil, 0
	}

	collected := make([]Entry, 0, maxEntries)
	var maxID uint64
	scannedLines := 0
	var scannedBytes int64

	for _, name := range files {
		if len(collected) >= maxEntries {
			break
		}
		path := filepath.Join(d.dir, name)
		_ = scanFileReverse(context.Background(), path, &scannedLines, &scannedBytes, func(line []byte) bool {
			var e Entry
			if err := json.Unmarshal(line, &e); err != nil {
				return true
			}
			if e.ID > maxID {
				maxID = e.ID
			}
			collected = append(collected, e)
			return len(collected) < maxEntries
		})
	}

	// Reverse so caller can insert oldest -> newest into ring buffer.
	for i, j := 0, len(collected)-1; i < j; i, j = i+1, j-1 {
		collected[i], collected[j] = collected[j], collected[i]
	}
	return collected, maxID
}

// searchDisk scans matching daily JSONL files in newest-first order with hard safety bounds.
func (d *diskStore) searchDisk(ctx context.Context, f QueryFilter, limit int) ([]Entry, bool) {
	files := d.listDateFilesDesc()
	if len(files) == 0 {
		return []Entry{}, false
	}

	fromKey := ""
	toKey := ""
	if !f.From.IsZero() {
		fromKey = f.From.Local().Format("2006-01-02")
	}
	if !f.To.IsZero() {
		toKey = f.To.Local().Format("2006-01-02")
	}

	out := make([]Entry, 0, limit)
	scannedLines := 0
	var scannedBytes int64
	truncated := false

	for _, name := range files {
		if len(out) >= limit {
			break
		}
		if ctx.Err() != nil {
			truncated = true
			break
		}
		dayKey := strings.TrimSuffix(name, ".jsonl")
		if toKey != "" && dayKey > toKey {
			continue
		}
		if fromKey != "" && dayKey < fromKey {
			break // files are sorted descending; older files cannot match
		}

		path := filepath.Join(d.dir, name)
		hitCap := scanFileReverse(ctx, path, &scannedLines, &scannedBytes, func(line []byte) bool {
			var e Entry
			if err := json.Unmarshal(line, &e); err != nil {
				return true
			}
			if !f.From.IsZero() && e.Timestamp.Before(f.From) {
				return false // earlier lines in this day file are also older
			}
			if !f.To.IsZero() && e.Timestamp.After(f.To) {
				return true
			}
			if matchEntryFilter(e, f) {
				out = append(out, e)
				if len(out) >= limit {
					return false
				}
			}
			return true
		})
		if hitCap {
			truncated = true
			break
		}
	}
	return out, truncated
}

// scanFileReverse reads lines from EOF backwards in 64KB chunks, invoking fn for each non-empty line.
// Returns true if the hard safety limit (lines/bytes) was reached.
func scanFileReverse(ctx context.Context, path string, scannedLines *int, scannedBytes *int64, fn func(line []byte) bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return false
	}

	pos := st.Size()
	var carry []byte
	buf := make([]byte, reverseReadChunkSize)

	for pos > 0 {
		if ctx.Err() != nil {
			return true
		}
		readSize := int64(reverseReadChunkSize)
		if pos < readSize {
			readSize = pos
		}
		pos -= readSize
		n, err := f.ReadAt(buf[:readSize], pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return false
		}
		*scannedBytes += int64(n)
		if *scannedBytes > maxDiskScanBytes {
			return true
		}

		chunk := make([]byte, n+len(carry))
		copy(chunk, buf[:n])
		copy(chunk[n:], carry)

		end := len(chunk)
		for i := len(chunk) - 1; i >= 0; i-- {
			if chunk[i] == '\n' {
				line := bytes.TrimSpace(chunk[i+1 : end])
				end = i
				if len(line) == 0 {
					continue
				}
				*scannedLines++
				if *scannedLines > maxDiskScanLines {
					return true
				}
				if !fn(line) {
					return false
				}
			}
		}
		carry = append([]byte(nil), chunk[:end]...)
	}

	if len(carry) > 0 {
		line := bytes.TrimSpace(carry)
		if len(line) > 0 {
			*scannedLines++
			if *scannedLines > maxDiskScanLines {
				return true
			}
			fn(line)
		}
	}
	return false
}

func matchEntryFilter(e Entry, f QueryFilter) bool {
	statusLower := strings.ToLower(strings.TrimSpace(f.Status))
	if statusLower == "all" {
		statusLower = ""
	}
	if statusLower != "" {
		if statusLower == "cached" {
			if !e.Cached {
				return false
			}
		} else if e.Status != statusLower {
			return false
		}
	}

	if qtype := strings.ToUpper(strings.TrimSpace(f.QueryType)); qtype != "" && qtype != "ALL" {
		if strings.ToUpper(e.QueryType) != qtype {
			return false
		}
	}

	if client := strings.ToLower(strings.TrimSpace(f.Client)); client != "" {
		if !strings.Contains(strings.ToLower(e.ClientIP), client) &&
			!strings.Contains(strings.ToLower(e.ClientName), client) &&
			!strings.Contains(strings.ToLower(e.ClientMAC), client) {
			return false
		}
	}

	if grp := strings.ToLower(strings.TrimSpace(f.Group)); grp != "" {
		matched := false
		for _, g := range e.Groups {
			if strings.EqualFold(g, grp) || strings.Contains(strings.ToLower(g), grp) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if search := strings.ToLower(strings.TrimSpace(f.Search)); search != "" {
		if !strings.Contains(strings.ToLower(e.Domain), search) &&
			!strings.Contains(strings.ToLower(e.ClientIP), search) &&
			!strings.Contains(strings.ToLower(e.ClientMAC), search) &&
			!strings.Contains(strings.ToLower(e.ClientName), search) &&
			!strings.Contains(strings.ToLower(e.Reason), search) &&
			!strings.Contains(strings.ToLower(e.Answer), search) {
			return false
		}
	}
	return true
}

// ClientDetailStats aggregates per-device/client query metrics ("Wer funkt wohin?").
type ClientDetailStats struct {
	Client       string        `json:"client"`
	ClientIP     string        `json:"client_ip,omitempty"`
	ClientMAC    string        `json:"client_mac,omitempty"`
	ClientName   string        `json:"client_name,omitempty"`
	Groups       []string      `json:"groups"`
	Total        uint64        `json:"total"`
	Blocked      uint64        `json:"blocked"`
	Allowed      uint64        `json:"allowed"`
	Cached       uint64        `json:"cached"`
	Local        uint64        `json:"local"`
	Errors       uint64        `json:"errors"`
	BlockRatio   float64       `json:"block_ratio"`
	LastSeen     time.Time     `json:"last_seen,omitempty"`
	TopDomains   []DomainCount `json:"top_domains"`
	TopBlocked   []DomainCount `json:"top_blocked"`
	Recent       []Entry       `json:"recent"`
	FromDisk     bool          `json:"from_disk"`
}

// ClientStats aggregates query statistics, top domains, and recent entries for a single client
// (matched by IP, MAC, or device name) across RAM and persisted disk logs.
func (l *Log) ClientStats(ctx context.Context, clientQuery string, from time.Time) ClientDetailStats {
	needle := strings.TrimSpace(clientQuery)
	out := ClientDetailStats{
		Client:     needle,
		Groups:     []string{},
		TopDomains: []DomainCount{},
		TopBlocked: []DomainCount{},
		Recent:     []Entry{},
	}
	if needle == "" {
		return out
	}

	// Pull up to 500 matching entries for this client (automatically uses disk when range extends past RAM).
	qRes := l.Query(ctx, QueryFilter{
		Client: needle,
		From:   from,
		Limit:  maxQueryLimit,
	})
	out.FromDisk = qRes.FromDisk

	domCounts := make(map[string]uint64)
	blkCounts := make(map[string]uint64)
	groupSet := make(map[string]struct{})

	for _, e := range qRes.Entries {
		out.Total++
		if out.LastSeen.IsZero() || e.Timestamp.After(out.LastSeen) {
			out.LastSeen = e.Timestamp
		}
		if out.ClientIP == "" && e.ClientIP != "" {
			out.ClientIP = e.ClientIP
		}
		if out.ClientMAC == "" && e.ClientMAC != "" {
			out.ClientMAC = e.ClientMAC
		}
		if out.ClientName == "" && e.ClientName != "" {
			out.ClientName = e.ClientName
		}
		for _, g := range e.Groups {
			groupSet[g] = struct{}{}
		}
		if e.Cached {
			out.Cached++
		}
		switch e.Status {
		case StatusBlocked:
			out.Blocked++
			if e.Domain != "" {
				blkCounts[e.Domain]++
			}
		case StatusLocal:
			out.Local++
		case StatusError:
			out.Errors++
		default:
			out.Allowed++
		}
		if e.Domain != "" {
			domCounts[e.Domain]++
		}
		if len(out.Recent) < 30 {
			out.Recent = append(out.Recent, e)
		}
	}

	if out.Total > 0 {
		out.BlockRatio = float64(out.Blocked) / float64(out.Total) * 100.0
	}
	for g := range groupSet {
		out.Groups = append(out.Groups, g)
	}
	sort.Strings(out.Groups)
	out.TopDomains = topDomainCounts(domCounts, 15)
	out.TopBlocked = topDomainCounts(blkCounts, 15)
	return out
}
