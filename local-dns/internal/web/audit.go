package web

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
)

const maxAuditEntries = 100

// AuditDiffItem describes one changed top-level or nested configuration field with secrets masked.
type AuditDiffItem struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// AuditEntry records a single config.json modification detected by the server.
type AuditEntry struct {
	ID        int64           `json:"id"`
	Timestamp string          `json:"timestamp"`
	Sections  []string        `json:"sections"`
	Changes   []AuditDiffItem `json:"changes"`
}

type configAuditTracker struct {
	mu      sync.Mutex
	nextID  int64
	lastMap map[string]any
	entries []AuditEntry
}

func newConfigAuditTracker(initial config.Config) *configAuditTracker {
	return &configAuditTracker{
		nextID:  1,
		lastMap: configToMaskedMap(initial),
		entries: make([]AuditEntry, 0, 16),
	}
}

func isSecretKey(key string) bool {
	k := strings.ToLower(key)
	for _, needle := range []string{"password", "token", "secret", "hash", "webhook", "apikey", "api_key", "license_key"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

func maskSensitiveValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			if isSecretKey(k) {
				if s, ok := val.(string); ok && s != "" {
					out[k] = "•••"
				} else {
					out[k] = val
				}
			} else {
				out[k] = maskSensitiveValue(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = maskSensitiveValue(val)
		}
		return out
	default:
		return v
	}
}

func configToMaskedMap(cfg config.Config) map[string]any {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return map[string]any{}
	}
	if masked, ok := maskSensitiveValue(m).(map[string]any); ok {
		return masked
	}
	return m
}

func formatCompactValue(v any) string {
	if v == nil {
		return "—"
	}
	switch tv := v.(type) {
	case string:
		if len(tv) > 80 {
			return tv[:77] + "…"
		}
		return tv
	case []any:
		return jsonSummary(tv)
	case map[string]any:
		return jsonSummary(tv)
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			return ""
		}
		s := string(b)
		if len(s) > 80 {
			return s[:77] + "…"
		}
		return s
	}
}

func jsonSummary(v any) string {
	if arr, ok := v.([]any); ok {
		if len(arr) == 0 {
			return "[] (0)"
		}
		b, err := json.Marshal(arr)
		if err == nil && len(b) <= 64 {
			return string(b)
		}
		return "[" + itoaSmall(len(arr)) + " Einträge]"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{…}"
	}
	s := string(b)
	if len(s) > 80 {
		return s[:77] + "…"
	}
	return s
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func diffMaskedMaps(before, after map[string]any, prefix string, out *[]AuditDiffItem) {
	if len(*out) >= 40 {
		return
	}
	keySet := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		keySet[k] = struct{}{}
	}
	for k := range after {
		keySet[k] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if len(*out) >= 40 {
			return
		}
		// Skip noisy last_used_at updates on API tokens.
		if prefix == "auth.api_tokens" || k == "last_used_at" {
			continue
		}
		bv, bOk := before[k]
		av, aOk := after[k]
		if bOk && aOk && reflect.DeepEqual(bv, av) {
			continue
		}
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		bm, bIsMap := bv.(map[string]any)
		am, aIsMap := av.(map[string]any)
		if bIsMap && aIsMap {
			diffMaskedMaps(bm, am, path, out)
			continue
		}
		*out = append(*out, AuditDiffItem{
			Path:   path,
			Before: formatCompactValue(bv),
			After:  formatCompactValue(av),
		})
	}
}

func (a *configAuditTracker) Record(current config.Config) {
	nextMap := configToMaskedMap(current)
	a.mu.Lock()
	defer a.mu.Unlock()

	var changes []AuditDiffItem
	diffMaskedMaps(a.lastMap, nextMap, "", &changes)
	a.lastMap = nextMap
	if len(changes) == 0 {
		return
	}

	secSet := make(map[string]struct{})
	for _, ch := range changes {
		sec := ch.Path
		if idx := strings.IndexByte(sec, '.'); idx > 0 {
			sec = sec[:idx]
		}
		secSet[sec] = struct{}{}
	}
	sections := make([]string, 0, len(secSet))
	for s := range secSet {
		sections = append(sections, s)
	}
	sort.Strings(sections)

	entry := AuditEntry{
		ID:        a.nextID,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Sections:  sections,
		Changes:   changes,
	}
	a.nextID++
	a.entries = append([]AuditEntry{entry}, a.entries...)
	if len(a.entries) > maxAuditEntries {
		a.entries = a.entries[:maxAuditEntries]
	}
}

func (a *configAuditTracker) List() []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuditEntry, len(a.entries))
	copy(out, a.entries)
	return out
}

func (s *Server) handleGetAuditLog(w http.ResponseWriter, r *http.Request) {
	if s.audit == nil {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []AuditEntry{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": s.audit.List(),
	})
}

func (s *Server) handleBackupDiff(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'name' fehlt")
		return
	}
	bm := s.ensureBackupManager()
	raw, err := bm.Read(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	var snap map[string]any
	if err := json.Unmarshal(raw, &snap); err != nil {
		writeError(w, http.StatusBadRequest, "Backup-Snapshot ist kein gültiges JSON")
		return
	}
	// Backups may be wrapped or raw Config objects; normalize cleanly.
	if nested, ok := snap["config"].(map[string]any); ok {
		snap = nested
	}
	maskedSnap, _ := maskSensitiveValue(snap).(map[string]any)
	liveMap := configToMaskedMap(s.store.Snapshot())

	var changes []AuditDiffItem
	diffMaskedMaps(maskedSnap, liveMap, "", &changes)
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    name,
		"changes": changes,
	})
}
