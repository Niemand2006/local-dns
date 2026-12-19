package querylog

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestDiskLogPersistenceSearchHydrationAndStream(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "qlog")
	ctx, cancel := context.WithCancel(context.Background())

	ql := New(3) // small RAM capacity to force disk fallback
	ql.EnableDiskLog(ctx, dir, 7)

	ch, unsub, err := ql.Subscribe()
	if err != nil {
		t.Fatalf("subscribe failed: %v", err)
	}
	defer unsub()

	now := time.Now().UTC()
	entries := []Entry{
		{Timestamp: now.Add(-2 * time.Hour), ClientIP: "192.168.1.10", ClientName: "Kids-iPad", Groups: []string{"Kinder"}, Domain: "tiktok.com", QueryType: "A", Status: StatusBlocked, Reason: "Gruppe"},
		{Timestamp: now.Add(-1 * time.Hour), ClientIP: "192.168.1.20", ClientName: "Laptop", Groups: []string{"Arbeit"}, Domain: "github.com", QueryType: "A", Status: StatusAllowed, Cached: true},
		{Timestamp: now.Add(-30 * time.Minute), ClientIP: "192.168.1.20", ClientName: "Laptop", Groups: []string{"Arbeit"}, Domain: "golang.org", QueryType: "A", Status: StatusAllowed},
		{Timestamp: now.Add(-5 * time.Minute), ClientIP: "192.168.1.30", ClientName: "Handy", Groups: []string{"Mobil"}, Remote: true, Domain: "ads.example.net", QueryType: "A", Status: StatusBlocked},
	}
	for _, e := range entries {
		ql.Record(e)
	}

	// Verify live stream received entries in order
	select {
	case got := <-ch:
		if got.Domain != "tiktok.com" {
			t.Fatalf("expected first streamed domain tiktok.com, got %q", got.Domain)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for streamed query")
	}

	ql.FlushDisk(ctx)

	// Search for "tiktok.com" which was evicted from the 3-slot RAM ring -> must come from disk!
	res := ql.Query(ctx, QueryFilter{
		Search: "tiktok",
		Group:  "Kinder",
		Limit:  10,
	})
	if !res.FromDisk || len(res.Entries) != 1 || res.Entries[0].Domain != "tiktok.com" {
		t.Fatalf("expected disk fallback match for tiktok.com, got %+v", res)
	}

	// Shutdown first logger and test startup hydration into a fresh Log instance
	cancel()
	ql.WaitDiskStopped()
	ctx2, cancel2 := context.WithCancel(context.Background())

	ql2 := New(10)
	ql2.EnableDiskLog(ctx2, dir, 7)
	defer func() {
		cancel2()
		ql2.WaitDiskStopped()
	}()
	hydrated := ql2.Recent(10, "", "")
	if len(hydrated) != 4 || hydrated[0].Domain != "ads.example.net" {
		t.Fatalf("expected 4 hydrated entries newest-first, got %d (%+v)", len(hydrated), hydrated)
	}

	// Clear must wipe both RAM and disk files
	ql2.Clear()
	afterClear := ql2.Query(ctx2, QueryFilter{From: now.Add(-24 * time.Hour), Limit: 10})
	if len(afterClear.Entries) != 0 {
		t.Fatalf("expected 0 entries after Clear(), got %d", len(afterClear.Entries))
	}
}
