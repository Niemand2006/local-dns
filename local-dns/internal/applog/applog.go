package applog

import (
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultCapacity = 1000

	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// Entry represents a single captured application log line.
type Entry struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Category  string `json:"category"`
	Message   string `json:"message"`
}

// Summary contains aggregate counts across all buffered entries.
type Summary struct {
	Total      int      `json:"total"`
	Capacity   int      `json:"capacity"`
	Errors     int      `json:"errors"`
	Warnings   int      `json:"warnings"`
	Info       int      `json:"info"`
	Categories []string `json:"categories"`
}

// Buffer is a thread-safe in-memory ring buffer that implements io.Writer
// so Go's standard logger can mirror every log line directly into it.
type Buffer struct {
	mu       sync.RWMutex
	capacity int
	entries  []Entry
	head     int
	count    int
	seq      uint64
}

var (
	reStdLogPrefix   = regexp.MustCompile(`^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+`)
	reCategoryTag    = regexp.MustCompile(`^\[([a-zA-Z0-9._-]{1,24})\]\s*(.*)$`)
	reAuthScheme     = regexp.MustCompile(`(?i)((?:Bearer|Basic|Token)\s+)[^\s"',;]+`)
	reHeaderSecret   = regexp.MustCompile(`(?i)((?:Authorization|Auth-API-Token|X-API-Key|X-Auth-Token)\s*[:=]\s*(?:(?:Bearer|Basic|Token)\s+)?)[^\s"',;]+`)
	reURLUserInfo    = regexp.MustCompile(`(://[^:@/\s]+:)[^@/\s]+(@)`)
	reTelegramBotURL = regexp.MustCompile(`(?i)(/bot)[^/\s"']+(/|$)`)
	reWebhookPathTok = regexp.MustCompile(`(?i)(/webhooks/\d+/)[^\s/"']+`)
	reTokenPath      = regexp.MustCompile(`(?i)(/(?:dns-query|setup)/)[a-zA-Z0-9_-]{8,}`)
	reQuerySecret    = regexp.MustCompile(`(?i)([?&](?:token|access_token|password|pass|secret|api_key|apikey|key|auth|sid)=)[^&\s"'#]+`)
	reKeyValSecret   = regexp.MustCompile(`(?i)("?(?:password|passwd|secret|shared_secret|token|api_token|dns_token|bot_token|webhook_token|failover_token|access_token)"?\s*[:=]\s*)(?:"[^"]*"|[^\s,;]+)`)
)

// New creates a new ring buffer holding up to capacity log entries.
func New(capacity int) *Buffer {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Buffer{
		capacity: capacity,
		entries:  make([]Entry, capacity),
	}
}

// InstallStandardLogger tees Go's standard logger output to both os.Stderr and a new Buffer.
func InstallStandardLogger(capacity int) *Buffer {
	buf := New(capacity)
	log.SetOutput(io.MultiWriter(os.Stderr, buf))
	return buf
}

// Write parses incoming log bytes line-by-line and appends them to the ring buffer.
// Always returns (len(p), nil) so logging never fails.
func (b *Buffer) Write(p []byte) (int, error) {
	if b == nil || len(p) == 0 {
		return len(p), nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	lines := strings.Split(string(p), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		line = reStdLogPrefix.ReplaceAllString(line, "")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		category := "system"
		msg := line
		if m := reCategoryTag.FindStringSubmatch(line); len(m) == 3 {
			category = strings.ToLower(strings.TrimSpace(m[1]))
			msg = strings.TrimSpace(m[2])
			if msg == "" {
				msg = line
			}
		}

		msg = sanitizeLine(msg)
		level := classifyLevel(msg)
		b.appendEntry(now, level, category, msg)
	}
	return len(p), nil
}

// Add writes an explicit structured entry into the log buffer.
func (b *Buffer) Add(level, category, msg string) {
	if b == nil {
		return
	}
	lvl := strings.ToLower(strings.TrimSpace(level))
	if lvl != LevelError && lvl != LevelWarn && lvl != LevelInfo {
		lvl = classifyLevel(msg)
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "" {
		cat = "system"
	}
	clean := sanitizeLine(strings.TrimSpace(msg))
	if clean == "" {
		return
	}
	b.appendEntry(time.Now().UTC().Format(time.RFC3339), lvl, cat, clean)
}

func (b *Buffer) appendEntry(ts, level, category, msg string) {
	b.mu.Lock()
	b.seq++
	b.entries[b.head] = Entry{
		Seq:       b.seq,
		Timestamp: ts,
		Level:     level,
		Category:  category,
		Message:   msg,
	}
	b.head = (b.head + 1) % b.capacity
	if b.count < b.capacity {
		b.count++
	}
	b.mu.Unlock()
}

// Clear empties all currently stored log entries.
func (b *Buffer) Clear() {
	if b == nil {
		return
	}
	b.mu.Lock()
	for i := range b.entries {
		b.entries[i] = Entry{}
	}
	b.head = 0
	b.count = 0
	b.mu.Unlock()
}

// Summary returns aggregate counts across all currently buffered entries.
func (b *Buffer) Summary() Summary {
	if b == nil {
		return Summary{Categories: []string{}}
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.summaryLocked()
}

func (b *Buffer) summaryLocked() Summary {
	sum := Summary{
		Total:    b.count,
		Capacity: b.capacity,
	}
	catSet := make(map[string]struct{}, 12)
	start := (b.head - b.count + b.capacity) % b.capacity
	for i := 0; i < b.count; i++ {
		e := b.entries[(start+i)%b.capacity]
		switch e.Level {
		case LevelError:
			sum.Errors++
		case LevelWarn:
			sum.Warnings++
		default:
			sum.Info++
		}
		if e.Category != "" {
			catSet[e.Category] = struct{}{}
		}
	}
	cats := make([]string, 0, len(catSet))
	for c := range catSet {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	sum.Categories = cats
	return sum
}

// Recent returns filtered entries newest-first together with the overall buffer summary.
func (b *Buffer) Recent(limit int, level, category, search string) ([]Entry, Summary) {
	if b == nil {
		return []Entry{}, Summary{Categories: []string{}}
	}
	if limit <= 0 {
		limit = 300
	}
	if limit > b.capacity {
		limit = b.capacity
	}
	lvl := strings.ToLower(strings.TrimSpace(level))
	if lvl == "all" {
		lvl = ""
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "all" {
		cat = ""
	}
	needle := strings.ToLower(strings.TrimSpace(search))

	b.mu.RLock()
	defer b.mu.RUnlock()

	sum := b.summaryLocked()
	out := make([]Entry, 0, min(limit, b.count))
	for i := 0; i < b.count && len(out) < limit; i++ {
		idx := (b.head - 1 - i + b.capacity) % b.capacity
		e := b.entries[idx]
		if !matchesFilter(e, lvl, cat, needle) {
			continue
		}
		out = append(out, e)
	}
	return out, sum
}

// ExportText formats all matching entries in chronological order for .log file download.
func (b *Buffer) ExportText(level, category, search string) string {
	if b == nil {
		return ""
	}
	lvl := strings.ToLower(strings.TrimSpace(level))
	if lvl == "all" {
		lvl = ""
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "all" {
		cat = ""
	}
	needle := strings.ToLower(strings.TrimSpace(search))

	b.mu.RLock()
	defer b.mu.RUnlock()

	var sb strings.Builder
	start := (b.head - b.count + b.capacity) % b.capacity
	for i := 0; i < b.count; i++ {
		e := b.entries[(start+i)%b.capacity]
		if !matchesFilter(e, lvl, cat, needle) {
			continue
		}
		fmt.Fprintf(&sb, "%s [%-5s] [%s] %s\n", e.Timestamp, strings.ToUpper(e.Level), e.Category, e.Message)
	}
	return sb.String()
}

func matchesFilter(e Entry, level, category, needle string) bool {
	if level != "" && e.Level != level {
		return false
	}
	if category != "" && e.Category != category {
		return false
	}
	if needle != "" {
		if !strings.Contains(strings.ToLower(e.Message), needle) &&
			!strings.Contains(strings.ToLower(e.Category), needle) &&
			!strings.Contains(strings.ToLower(e.Level), needle) {
			return false
		}
	}
	return true
}

func classifyLevel(msg string) string {
	lower := strings.ToLower(msg)
	for _, kw := range []string{
		"fehler", "fehlgeschlagen", "error", "failed", "fatal", "panic",
		"abgelehnt", "konnte nicht", "nicht erreichbar", "ungültig",
	} {
		if strings.Contains(lower, kw) {
			return LevelError
		}
	}
	for _, kw := range []string{
		"warnung", "warning", "warn:", "übersprungen", "timeout",
		"fallback", "wiederhole", "retry", "blockiert", "abgelaufen",
	} {
		if strings.Contains(lower, kw) {
			return LevelWarn
		}
	}
	return LevelInfo
}

func sanitizeLine(line string) string {
	line = reHeaderSecret.ReplaceAllString(line, "${1}***")
	line = reAuthScheme.ReplaceAllString(line, "${1}***")
	line = reURLUserInfo.ReplaceAllString(line, "${1}***${2}")
	line = reTelegramBotURL.ReplaceAllString(line, "${1}***${2}")
	line = reWebhookPathTok.ReplaceAllString(line, "${1}***")
	line = reTokenPath.ReplaceAllString(line, "${1}***")
	line = reQuerySecret.ReplaceAllString(line, "${1}***")
	line = reKeyValSecret.ReplaceAllString(line, "${1}***")
	return line
}
