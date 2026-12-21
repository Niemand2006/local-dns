package cluster

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

const (
	healthCheckInterval  = 6 * time.Hour
	healthAlertDedupTTL  = 24 * time.Hour
	certExpiryWarnDays   = 14
)

// StartHealthMonitor periodically inspects TLS certificate expiry (<14 days) and
// Secondary cluster node health (offline / sync error), sending deduplicated push alerts.
func (m *Manager) StartHealthMonitor(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Minute):
		}
		var mu sync.Mutex
		lastSent := make(map[string]time.Time)

		m.runHealthCheckOnce(&mu, lastSent, time.Now())

		ticker := time.NewTicker(healthCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				m.runHealthCheckOnce(&mu, lastSent, now)
			}
		}
	}()
}

func (m *Manager) runHealthCheckOnce(mu *sync.Mutex, lastSent map[string]time.Time, now time.Time) {
	if m.notifier == nil {
		return
	}
	shouldSend := func(key string) bool {
		mu.Lock()
		defer mu.Unlock()
		if t, ok := lastSent[key]; ok && now.Sub(t) < healthAlertDedupTTL {
			return false
		}
		lastSent[key] = now
		return true
	}

	var issues []string

	// 1. Check active TLS certificate expiry (< 14 days)
	if m.tlsMgr != nil {
		st := m.tlsMgr.Status()
		if st.Enabled && st.HasCert && st.DaysLeft <= certExpiryWarnDays {
			if shouldSend("cert:active") {
				label := strings.TrimSpace(st.Domain)
				if label == "" {
					label = "Aktives Zertifikat"
				}
				issues = append(issues, fmt.Sprintf("TLS-Zertifikat (%s) läuft in %d Tag(en) ab", label, st.DaysLeft))
			}
		}
	}

	// 2. Check Secondary cluster nodes when running as Primary
	snap := m.Status()
	if snap.Role == config.ClusterRolePrimary {
		for _, n := range snap.Nodes {
			name := n.NodeName
			if name == "" {
				name = n.NodeID
			}
			if !n.Online {
				if shouldSend("node-offline:" + n.NodeID) {
					issues = append(issues, fmt.Sprintf("Cluster-Node %s ist offline", name))
				}
			} else if strings.TrimSpace(n.LastError) != "" {
				if shouldSend("node-err:" + n.NodeID) {
					issues = append(issues, fmt.Sprintf("Cluster-Node %s meldet Sync-Fehler: %s", name, n.LastError))
				}
			}
		}
	}

	if len(issues) == 0 {
		return
	}

	m.notifier.NotifyAsync(notify.Message{
		Event: notify.EventBackendDown,
		Level: notify.LevelWarning,
		Title: fmt.Sprintf("LocalDNS Healthcheck: %d Hinweis(e)", len(issues)),
		Body:  strings.Join(issues, "\n"),
	})
}
