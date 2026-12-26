package uptime

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"testing"

	"local-dns/internal/config"
)

func TestUptimeMonitorProbeAndWoL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.UptimeTargets = []config.UptimeTarget{{
			ID:      "t1",
			Name:    "Local Test",
			Host:    host,
			Port:    port,
			Enabled: true,
		}}
		return nil
	})
	mon := New(store, nil)
	mon.CheckAll(context.Background())
	st := mon.Status()
	if len(st) != 1 || !st[0].Checked || !st[0].Up {
		t.Fatalf("expected target up, got %+v", st)
	}
	if err := SendWoL("invalid"); err == nil {
		t.Fatalf("expected invalid MAC error")
	}
}
