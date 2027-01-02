package web

import (
	"context"
	"net/http"
	"net/netip"
	"time"
)

var cgnatVPNPrefix = netip.MustParsePrefix("100.64.0.0/10")

const healthDNSCacheTTL = 2 * time.Second

func isPrivateOrVPN(remoteAddr string) bool {
	if isPrivateOrLoopback(remoteAddr) {
		return true
	}
	ipStr := extractRemoteIP(remoteAddr)
	if ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return cgnatVPNPrefix.Contains(addr.Unmap())
}

// handleHealthDNS serves a lightweight LAN/VPN-only DNS liveness probe for MikroTik Netwatch,
// OPNsense HAProxy/Monit, and uptime monitors. Supports GET (JSON) and HEAD (status code only).
func (s *Server) handleHealthDNS(w http.ResponseWriter, r *http.Request) {
	if !isEffectiveClientPrivate(r) && !isPrivateOrVPN(r.RemoteAddr) && !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Healthcheck ist nur aus dem lokalen Netzwerk oder VPN erlaubt")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	fresh := r.URL.Query().Get("fresh") == "1"
	now := time.Now()

	s.healthDNSMu.Lock()
	useCache := !fresh && !s.healthDNSAt.IsZero() && now.Sub(s.healthDNSAt) < healthDNSCacheTTL
	lat := s.healthDNSLat
	probeErr := s.healthDNSErr
	checkedAt := s.healthDNSAt
	s.healthDNSMu.Unlock()

	if !useCache {
		if s.dns == nil {
			probeErr = errDNSNotReady
			lat = 0
		} else {
			ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
			lat, probeErr = s.dns.HealthProbe(ctx)
			cancel()
		}
		checkedAt = time.Now().UTC()
		s.healthDNSMu.Lock()
		s.healthDNSAt = checkedAt
		s.healthDNSLat = lat
		s.healthDNSErr = probeErr
		s.healthDNSMu.Unlock()
	}

	if probeErr != nil {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":     "error",
			"ok":         false,
			"error":      probeErr.Error(),
			"checked_at": checkedAt.UTC().Format(time.RFC3339),
		})
		return
	}

	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	snap := s.store.Snapshot()
	latMs := float64(lat.Microseconds()) / 1000.0
	if latMs < 0 {
		latMs = 0
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"ok":              true,
		"dns_addr":        s.dns.Addr(),
		"latency_ms":      latMs,
		"blocking_active": snap.IsBlockingActive(time.Now()),
		"cluster_role":    snap.Cluster.Role,
		"checked_at":      checkedAt.UTC().Format(time.RFC3339),
	})
}

var errDNSNotReady = errString("DNS-Server nicht initialisiert")

type errString string

func (e errString) Error() string { return string(e) }
