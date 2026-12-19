package querylog

import (
	"fmt"
	"testing"
	"time"
)

func TestRingBufferOverflowAndOrder(t *testing.T) {
	ql := New(3)
	for i := 1; i <= 5; i++ {
		status := StatusAllowed
		if i%2 == 0 {
			status = StatusBlocked
		}
		ql.Record(Entry{
			ClientIP:  "192.168.1.10",
			Domain:    fmt.Sprintf("host%d.example.com", i),
			QueryType: "A",
			Status:    status,
		})
	}

	recent := ql.Recent(10, "", "")
	if len(recent) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(recent))
	}
	if recent[0].Domain != "host5.example.com" || recent[2].Domain != "host3.example.com" {
		t.Fatalf("unexpected ring buffer order: %+v", recent)
	}

	stats := ql.Stats(5)
	if stats.TotalQueries != 5 {
		t.Errorf("expected TotalQueries=5, got %d", stats.TotalQueries)
	}
	if stats.BlockedQueries != 2 {
		t.Errorf("expected BlockedQueries=2, got %d", stats.BlockedQueries)
	}
}

func TestClientLastSeenTracking(t *testing.T) {
	ql := New(2)
	t1 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Minute)
	t3 := t2.Add(5 * time.Minute)

	ql.Record(Entry{Timestamp: t1, ClientIP: "192.168.1.10", ClientMAC: "AA:BB:CC:DD:EE:01", Domain: "a.example", QueryType: "A", Status: StatusAllowed})
	ql.Record(Entry{Timestamp: t2, ClientIP: "192.168.1.20", ClientMAC: "AA:BB:CC:DD:EE:02", Domain: "b.example", QueryType: "A", Status: StatusAllowed})
	// Overflows 2-entry ring buffer; ClientLastSeen must still retain 192.168.1.10 and update 192.168.1.20.
	ql.Record(Entry{Timestamp: t3, ClientIP: "192.168.1.20", ClientMAC: "AA:BB:CC:DD:EE:02", Domain: "c.example", QueryType: "A", Status: StatusAllowed})

	byIP, byMAC := ql.ClientLastSeen()
	if !byIP["192.168.1.10"].Equal(t1) {
		t.Fatalf("expected 192.168.1.10 lastSeen=%v, got %v", t1, byIP["192.168.1.10"])
	}
	if !byIP["192.168.1.20"].Equal(t3) || !byMAC["aa:bb:cc:dd:ee:02"].Equal(t3) {
		t.Fatalf("expected 192.168.1.20 lastSeen=%v, got ip=%v mac=%v", t3, byIP["192.168.1.20"], byMAC["aa:bb:cc:dd:ee:02"])
	}

	ql.Clear()
	byIP2, byMAC2 := ql.ClientLastSeen()
	if len(byIP2) != 0 || len(byMAC2) != 0 {
		t.Fatalf("expected cleared lastSeen maps, got ip=%d mac=%d", len(byIP2), len(byMAC2))
	}
}
