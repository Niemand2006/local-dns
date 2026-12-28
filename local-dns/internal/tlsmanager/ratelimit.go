package tlsmanager

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	leExactSetLimit  = 5
	leExactSetWindow = 168 * time.Hour // 7 days
	rateLimitLogFile = "cert-issuance-log.json"
)

var (
	rlMu          sync.Mutex
	retryAfterRe  = regexp.MustCompile(`retry after (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC)`)
)

type rateLimitState struct {
	Issuances  map[string][]time.Time `json:"issuances"`
	RetryAfter map[string]time.Time   `json:"retry_after,omitempty"`
}

// DomainRateLimitInfo exposes the 7-day Let's Encrypt exact-set counter for the Web UI.
type DomainRateLimitInfo struct {
	Key        string `json:"key"`
	Used       int    `json:"used"`
	Limit      int    `json:"limit"`
	Blocked    bool   `json:"blocked"`
	RetryAfter string `json:"retry_after,omitempty"`
}

func exactDomainSetKey(domains []string) string {
	norm := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		s := strings.ToLower(strings.TrimSpace(d))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		norm = append(norm, s)
	}
	sort.Strings(norm)
	return strings.Join(norm, ",")
}

func loadRateLimitState(certDir string) rateLimitState {
	st := rateLimitState{
		Issuances:  make(map[string][]time.Time),
		RetryAfter: make(map[string]time.Time),
	}
	if certDir == "" {
		return st
	}
	if raw, err := os.ReadFile(filepath.Join(certDir, rateLimitLogFile)); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	if st.Issuances == nil {
		st.Issuances = make(map[string][]time.Time)
	}
	if st.RetryAfter == nil {
		st.RetryAfter = make(map[string]time.Time)
	}
	mergeManagedRateLimitLogs(certDir, &st)
	return st
}

// mergeManagedRateLimitLogs folds legacy per-certificate logs stored under <baseCertDir>/managed/*/cert-issuance-log.json
// into the central rate-limit state so existing 429 Retry-After locks remain enforced across updates and ID changes.
func mergeManagedRateLimitLogs(baseCertDir string, st *rateLimitState) {
	pattern := filepath.Join(baseCertDir, "managed", "*", rateLimitLogFile)
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var sub rateLimitState
		if err := json.Unmarshal(raw, &sub); err != nil {
			continue
		}
		for k, times := range sub.Issuances {
			if len(times) == 0 {
				continue
			}
			seen := make(map[int64]struct{}, len(st.Issuances[k]))
			for _, t := range st.Issuances[k] {
				seen[t.UTC().UnixNano()] = struct{}{}
			}
			for _, t := range times {
				ns := t.UTC().UnixNano()
				if _, dup := seen[ns]; dup {
					continue
				}
				seen[ns] = struct{}{}
				st.Issuances[k] = append(st.Issuances[k], t.UTC())
			}
		}
		for k, ra := range sub.RetryAfter {
			if prev, ok := st.RetryAfter[k]; !ok || ra.After(prev) {
				st.RetryAfter[k] = ra.UTC()
			}
		}
	}
}

func saveRateLimitState(certDir string, st rateLimitState) {
	if certDir == "" {
		return
	}
	_ = os.MkdirAll(certDir, 0o700)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(certDir, rateLimitLogFile), raw, 0o600)
}

func pruneOld(times []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-leExactSetWindow)
	out := make([]time.Time, 0, len(times))
	for _, t := range times {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

// CheckRateLimit blocks redundant production ACME orders when the local 7-day counter
// or a recorded Let's Encrypt 429 Retry-After window indicates the exact domain set is limited.
func CheckRateLimit(certDir string, domains []string, staging bool) error {
	if staging || len(domains) == 0 {
		return nil
	}
	key := exactDomainSetKey(domains)
	if key == "" {
		return nil
	}
	rlMu.Lock()
	defer rlMu.Unlock()

	now := time.Now().UTC()
	st := loadRateLimitState(certDir)
	if ra, ok := st.RetryAfter[key]; ok && ra.After(now) {
		return fmt.Errorf("Let's Encrypt Rate-Limit aktiv für %s — nächste Ausstellung möglich ab %s (lokal blockiert, um 429 zu vermeiden; zum Testen Staging aktivieren)",
			key, ra.Local().Format("02.01.2006 15:04:05 MST"))
	}
	recent := pruneOld(st.Issuances[key], now)
	if len(recent) >= leExactSetLimit {
		retryAt := recent[0].Add(leExactSetWindow)
		return fmt.Errorf("Let's Encrypt Rate-Limit erreicht (%d/%d in 7 Tagen) für %s — nächste Ausstellung möglich ab %s (zum Testen Staging aktivieren)",
			len(recent), leExactSetLimit, key, retryAt.Local().Format("02.01.2006 15:04:05 MST"))
	}
	return nil
}

// RecordIssuance logs a successful production certificate issuance for 7-day rate-limit tracking.
func RecordIssuance(certDir string, domains []string, staging bool) {
	if staging || len(domains) == 0 {
		return
	}
	key := exactDomainSetKey(domains)
	if key == "" {
		return
	}
	rlMu.Lock()
	defer rlMu.Unlock()

	now := time.Now().UTC()
	st := loadRateLimitState(certDir)
	recent := pruneOld(st.Issuances[key], now)
	recent = append(recent, now)
	st.Issuances[key] = recent
	delete(st.RetryAfter, key)
	saveRateLimitState(certDir, st)
}

// RecordRateLimitError parses "retry after YYYY-MM-DD HH:MM:SS UTC" from a Let's Encrypt 429 error,
// falling back to a 6-hour cooldown if the error indicates 429/rateLimited without an explicit timestamp.
func RecordRateLimitError(certDir string, domains []string, errMsg string) {
	if errMsg == "" || len(domains) == 0 {
		return
	}
	var ra time.Time
	if m := retryAfterRe.FindStringSubmatch(errMsg); len(m) >= 2 {
		parsed, err := time.Parse("2006-01-02 15:04:05 UTC", m[1])
		if err != nil {
			return
		}
		ra = parsed.UTC()
	} else if strings.Contains(errMsg, "429") || strings.Contains(strings.ToLower(errMsg), "ratelimited") {
		ra = time.Now().UTC().Add(6 * time.Hour)
	} else {
		return
	}
	key := exactDomainSetKey(domains)
	if key == "" {
		return
	}
	rlMu.Lock()
	defer rlMu.Unlock()

	st := loadRateLimitState(certDir)
	if prev, ok := st.RetryAfter[key]; !ok || ra.After(prev) {
		st.RetryAfter[key] = ra
	}
	saveRateLimitState(certDir, st)
}

// RateLimitStatus returns the current 7-day issuance counters for all tracked domain sets.
func (m *Manager) RateLimitStatus() []DomainRateLimitInfo {
	certDir := m.store.Snapshot().TLS.CertDir
	rlMu.Lock()
	defer rlMu.Unlock()

	now := time.Now().UTC()
	st := loadRateLimitState(certDir)
	keys := make(map[string]struct{}, len(st.Issuances)+len(st.RetryAfter))
	for k := range st.Issuances {
		keys[k] = struct{}{}
	}
	for k := range st.RetryAfter {
		keys[k] = struct{}{}
	}
	out := make([]DomainRateLimitInfo, 0, len(keys))
	for k := range keys {
		recent := pruneOld(st.Issuances[k], now)
		info := DomainRateLimitInfo{
			Key:   k,
			Used:  len(recent),
			Limit: leExactSetLimit,
		}
		if ra, ok := st.RetryAfter[k]; ok && ra.After(now) {
			info.Blocked = true
			info.RetryAfter = ra.UTC().Format(time.RFC3339)
		} else if len(recent) >= leExactSetLimit {
			info.Blocked = true
			info.RetryAfter = recent[0].Add(leExactSetWindow).UTC().Format(time.RFC3339)
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
