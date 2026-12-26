// Package uptime provides lightweight TCP reachability monitoring for LAN hosts
// and zero-dependency Wake-on-LAN (WoL) magic packet sending.
package uptime

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

// TargetStatus reports live uptime metrics for one monitored host.
type TargetStatus struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Host         string  `json:"host"`
	Port         int     `json:"port"`
	MAC          string  `json:"mac,omitempty"`
	Enabled      bool    `json:"enabled"`
	NotifyOnDown bool    `json:"notify_on_down"`
	Up           bool    `json:"up"`
	Checked      bool    `json:"checked"`
	LatencyMs    int64   `json:"latency_ms"`
	LastChecked  string  `json:"last_checked,omitempty"`
	LastError    string  `json:"last_error,omitempty"`
	ChecksTotal  uint64  `json:"checks_total"`
	ChecksOK     uint64  `json:"checks_ok"`
	UptimePct    float64 `json:"uptime_pct"`
}

type stateEntry struct {
	up          bool
	checked     bool
	latencyMs   int64
	lastChecked time.Time
	lastError   string
	total       uint64
	ok          uint64
}

// Monitor runs periodic TCP checks against configured UptimeTargets.
type Monitor struct {
	store    *config.Store
	notifier *notify.Manager

	mu     sync.RWMutex
	states map[string]*stateEntry
	wakeCh chan struct{}
}

// New creates an uptime monitor.
func New(store *config.Store, notifier *notify.Manager) *Monitor {
	return &Monitor{
		store:    store,
		notifier: notifier,
		states:   make(map[string]*stateEntry),
		wakeCh:   make(chan struct{}, 1),
	}
}

// NotifyConfigChanged triggers an immediate re-check.
func (m *Monitor) NotifyConfigChanged() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Start runs background TCP checks every 45 seconds until ctx is cancelled.
func (m *Monitor) Start(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
		for {
			m.CheckAll(ctx)
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
			case <-time.After(45 * time.Second):
			}
		}
	}()
}

// CheckAll probes all enabled UptimeTargets.
func (m *Monitor) CheckAll(ctx context.Context) {
	targets := m.store.Snapshot().UptimeTargets
	for _, t := range targets {
		if !t.Enabled || strings.TrimSpace(t.Host) == "" {
			continue
		}
		port := t.Port
		if port <= 0 || port > 65535 {
			port = 80
		}
		addr := net.JoinHostPort(strings.TrimSpace(t.Host), strconv.Itoa(port))
		start := time.Now()
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		lat := time.Since(start).Milliseconds()
		up := err == nil
		errStr := ""
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil {
			errStr = err.Error()
		}

		var transition string
		m.mu.Lock()
		st, ok := m.states[t.ID]
		if !ok {
			st = &stateEntry{}
			m.states[t.ID] = st
		}
		wasChecked := st.checked
		wasUp := st.up
		st.checked = true
		st.up = up
		st.latencyMs = lat
		st.lastChecked = time.Now().UTC()
		st.lastError = errStr
		st.total++
		if up {
			st.ok++
		}
		m.mu.Unlock()

		if wasChecked && t.NotifyOnDown && m.notifier != nil {
			if wasUp && !up {
				transition = "down"
			} else if !wasUp && up {
				transition = "up"
			}
		}
		if transition == "down" {
			m.notifier.NotifyAsync(notify.Message{
				Event: notify.EventBackendDown,
				Level: notify.LevelError,
				Title: fmt.Sprintf("Host offline: %s", t.Name),
				Body:  fmt.Sprintf("%s ist nicht erreichbar (%s)", addr, errStr),
			})
		} else if transition == "up" {
			m.notifier.NotifyAsync(notify.Message{
				Event: notify.EventBackendUp,
				Level: notify.LevelSuccess,
				Title: fmt.Sprintf("Host wieder online: %s", t.Name),
				Body:  fmt.Sprintf("%s antwortet wieder (%dms)", addr, lat),
			})
		}
	}
}

// Status returns all configured targets merged with their latest live state.
func (m *Monitor) Status() []TargetStatus {
	targets := m.store.Snapshot().UptimeTargets
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]TargetStatus, 0, len(targets))
	for _, t := range targets {
		ts := TargetStatus{
			ID:           t.ID,
			Name:         t.Name,
			Host:         t.Host,
			Port:         t.Port,
			MAC:          t.MAC,
			Enabled:      t.Enabled,
			NotifyOnDown: t.NotifyOnDown,
		}
		if st, ok := m.states[t.ID]; ok {
			ts.Up = st.up
			ts.Checked = st.checked
			ts.LatencyMs = st.latencyMs
			ts.LastError = st.lastError
			ts.ChecksTotal = st.total
			ts.ChecksOK = st.ok
			if !st.lastChecked.IsZero() {
				ts.LastChecked = st.lastChecked.Format(time.RFC3339)
			}
			if st.total > 0 {
				ts.UptimePct = float64(int(float64(st.ok)*1000/float64(st.total))) / 10
			}
		}
		out = append(out, ts)
	}
	return out
}

// SendWoL broadcasts a standard IEEE 802.3 Wake-on-LAN magic packet (6x 0xFF + 16x MAC) to UDP 255.255.255.255:9.
func SendWoL(rawMAC string) error {
	clean := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.TrimSpace(rawMAC))
	if len(clean) != 12 {
		return errors.New("ungültige MAC-Adresse für Wake-on-LAN (erwartet 6 Hex-Bytes, z. B. AA:BB:CC:DD:EE:FF)")
	}
	macBytes, err := hex.DecodeString(clean)
	if err != nil || len(macBytes) != 6 {
		return errors.New("MAC-Adresse enthält ungültige Hex-Zeichen")
	}
	packet := make([]byte, 102)
	for i := 0; i < 6; i++ {
		packet[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], macBytes)
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4bcast, Port: 9})
	if err != nil {
		return fmt.Errorf("WoL UDP-Socket fehlgeschlagen: %w", err)
	}
	defer conn.Close()
	_, err = conn.Write(packet)
	return err
}
