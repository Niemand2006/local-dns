package mqtt

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local-dns/internal/config"
)

func TestMQTTClientConnectAndDiscovery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	topics := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		// Read CONNECT
		typ, _, rerr := readPacket(br)
		if rerr != nil || typ != 1 {
			return
		}
		// Send CONNACK (accepted)
		_, _ = conn.Write([]byte{0x20, 0x02, 0x00, 0x00})
		for {
			t2, p, rerr := readPacket(br)
			if rerr != nil {
				return
			}
			if t2 == 3 {
				if topic, _, ok := parsePublish(p); ok {
					topics <- topic
				}
			}
			if t2 == 8 && len(p) >= 2 {
				// SUBACK
				_, _ = conn.Write([]byte{0x90, 0x03, p[0], p[1], 0x00})
			}
		}
	}()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.MQTT = config.MQTTConfig{
			Enabled:            true,
			Broker:             "tcp://" + ln.Addr().String(),
			BaseTopic:          "localdns",
			DiscoveryPrefix:    "homeassistant",
			PublishIntervalSec: 60,
		}
		return nil
	})

	mgr := New(store, func() StatsSnapshot {
		return StatsSnapshot{TotalQueries: 42, BlockedTotal: 10, BlockRatePct: 23.8, BlockingOn: true}
	}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mgr.Start(ctx)

	seenDiscovery := false
	seenState := false
	deadline := time.After(1800 * time.Millisecond)
	for !seenDiscovery || !seenState {
		select {
		case topic := <-topics:
			if strings.Contains(topic, "homeassistant/sensor/localdns/total_queries/config") {
				seenDiscovery = true
			}
			if topic == "localdns/state" {
				seenState = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for MQTT publishes (discovery=%v, state=%v)", seenDiscovery, seenState)
		}
	}
}
