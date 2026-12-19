package querylog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPersistent30DayHistoryMultiSiteMergeAndCSV(t *testing.T) {
	histPath := filepath.Join(t.TempDir(), "stats-history.json")
	l1 := New(50)
	l1.EnablePersistence(context.Background(), histPath)
	l1.SetCacheCountersProvider(func() (uint64, uint64) { return 42, 18 })

	now := time.Now().UTC()
	l1.Record(Entry{Timestamp: now, ClientIP: "192.168.1.20", Domain: "ads.example.com", Status: StatusBlocked})
	l1.Record(Entry{Timestamp: now, ClientIP: "192.168.1.20", Domain: "heise.de", Status: StatusAllowed, Cached: true})
	l1.Record(Entry{Timestamp: now, ClientIP: "192.168.1.30", Domain: "nas.lan", Status: StatusLocal})
	if err := l1.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Reload into a brand-new Log instance (simulating server restart / deploy)
	l2 := New(50)
	l2.EnablePersistence(context.Background(), histPath)
	snap := l2.DailyHistory(7)
	if snap.Total != 3 || snap.Blocked != 1 || snap.Cached != 1 || snap.Local != 1 {
		t.Fatalf("persisted history mismatch after reload: %+v", snap)
	}
	if len(snap.Daily) != 7 {
		t.Fatalf("expected 7 daily buckets, got %d", len(snap.Daily))
	}

	// Verify Dashboard KPI totals, Top lists, and DNS cache counters survived the restart!
	st := l2.Stats(10)
	if st.TotalQueries != 3 || st.BlockedQueries != 1 || st.CachedQueries != 1 || st.LocalQueries != 1 {
		t.Fatalf("persisted KPI stats mismatch after reload: %+v", st)
	}
	if len(st.TopBlocked) != 1 || st.TopBlocked[0].Domain != "ads.example.com" {
		t.Fatalf("expected persisted TopBlocked=[ads.example.com], got %+v", st.TopBlocked)
	}
	if len(st.TopClients) != 2 || st.TopClients[0].Client != "192.168.1.20" {
		t.Fatalf("expected persisted TopClients starting with 192.168.1.20, got %+v", st.TopClients)
	}
	ch, cm := l2.PersistedCacheCounters()
	if ch != 42 || cm != 18 {
		t.Fatalf("expected persisted cache counters (42, 18), got (%d, %d)", ch, cm)
	}

	// Verify v1 upgrade backfill when an older stats-history.json without "totals" is loaded.
	v1Path := filepath.Join(t.TempDir(), "v1-stats.json")
	today := now.Local().Format("2006-01-02")
	v1JSON := `{"version":1,"daily":{"` + today + `":{"date":"` + today + `","total":100,"blocked":25,"cached":40,"local":10,"errors":2}}}`
	if err := os.WriteFile(v1Path, []byte(v1JSON), 0o600); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}
	lV1 := New(50)
	lV1.EnablePersistence(context.Background(), v1Path)
	stV1 := lV1.Stats(5)
	if stV1.TotalQueries != 100 || stV1.BlockedQueries != 25 || stV1.CachedQueries != 40 || stV1.LocalQueries != 10 || stV1.ErrorQueries != 2 {
		t.Fatalf("v1 backfill failed: %+v", stV1)
	}

	// Merge Site A + Site B daily buckets
	siteB := []DailyBucket{{Date: now.Local().Format("2006-01-02"), Total: 10, Blocked: 4, Cached: 2}}
	merged := MergeDailyHistories(7, [][]DailyBucket{l2.ExportDailyBuckets(7), siteB})
	if merged.Total != 13 || merged.Blocked != 5 || merged.Cached != 3 {
		t.Fatalf("unexpected merged multi-site stats: %+v", merged)
	}

	// Verify CSV output format
	csvText := FormatHistoryCSV(merged)
	if !strings.Contains(csvText, "Datum;Gesamt;Geblockt;Blockrate_Prozent") || !strings.Contains(csvText, ";13;5;") {
		t.Fatalf("unexpected CSV output: %s", csvText)
	}
}
