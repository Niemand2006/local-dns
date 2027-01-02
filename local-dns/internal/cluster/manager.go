package cluster

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/dyndns"
	"local-dns/internal/notify"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
)

// AppVersion is the running LocalDNS version. Release builds override it via -ldflags -X.
var AppVersion = "1.36.1"

const (
	maxClusterBodyBytes = 8 * 1024 * 1024 // 8 MiB
	hmacSkewTolerance   = 5 * time.Minute
	pushDebounceDelay   = 2 * time.Second
	clusterHTTPTimeout  = 20 * time.Second
	historyLimit        = 25
	offlineThreshold    = 5 * time.Minute
)

// IPFirewallSnapshot carries reverse-proxy IPv64 blocklists, manual IP rules, GeoIP, and Auto-Ban settings.
type IPFirewallSnapshot struct {
	IPBlockingEnabled  bool                      `json:"ip_blocking_enabled"`
	IPBlockAction      string                    `json:"ip_block_action"`
	AllowPrivateIPs    bool                      `json:"allow_private_ips"`
	IPBlocklists       []config.IPBlocklistEntry `json:"ip_blocklists"`
	IPBlacklist        []string                  `json:"ip_blacklist"`
	IPWhitelist        []string                  `json:"ip_whitelist"`
	RateLimitEnabled   bool                      `json:"rate_limit_enabled"`
	RateLimitRPM       int                       `json:"rate_limit_rpm"`
	AutoBanEnabled     bool                      `json:"auto_ban_enabled"`
	AutoBanThreshold   int                       `json:"auto_ban_threshold"`
	AutoBanWindowSec   int                       `json:"auto_ban_window_sec"`
	AutoBanDurationMin int                       `json:"auto_ban_duration_min"`
	AutoBanNotify      bool                      `json:"auto_ban_notify"`
	GeoIPEnabled       bool                      `json:"geoip_enabled"`
	GeoIPMode          string                    `json:"geoip_mode"`
	GeoIPCountries     []string                  `json:"geoip_countries"`
}

// RemoteDNSSnapshot carries remote DoT/DoH client tokens and base domain without overriding node-specific DoT listen port.
type RemoteDNSSnapshot struct {
	DoHEnabled bool                     `json:"doh_enabled"`
	DoTEnabled bool                     `json:"dot_enabled"`
	BaseDomain string                   `json:"base_domain"`
	Clients    []config.RemoteDNSClient `json:"clients"`
}

// SyncPayload contains the deterministic set of syncable configuration sections and optional TLS certificate.
type SyncPayload struct {
	BlockingEnabled      bool                      `json:"blocking_enabled"`
	CNAMECloakingEnabled bool                      `json:"cname_cloaking_enabled"`
	PauseUntil           string                    `json:"pause_until,omitempty"`
	BlockMode       string                    `json:"block_mode"`
	Blocklists      []config.BlocklistEntry   `json:"blocklists"`
	Whitelist       []string                  `json:"whitelist"`
	Blacklist       []string                  `json:"blacklist"`
	RegexBlacklist  []string                  `json:"regex_blacklist"`
	TempAllows      []config.TempAllowRule    `json:"temp_allows,omitempty"`
	Groups          []config.Group            `json:"groups"`
	Devices         []config.Device           `json:"devices"`
	RemoteDNS       RemoteDNSSnapshot         `json:"remote_dns"`
	Upstreams       []string                  `json:"upstreams"`
	LocalRecords    []config.LocalRecord      `json:"local_records"`
	ProxyRoutes     []config.ProxyRoute       `json:"proxy_routes"`
	IPFirewall      IPFirewallSnapshot        `json:"ip_firewall"`
	Notify            *config.NotifyConfig      `json:"notify,omitempty"`
	HetznerDNS        *config.HetznerDNSConfig  `json:"hetzner_dns,omitempty"`
	DeployTargets     []config.CertDeployTarget `json:"deploy_targets,omitempty"`
	TLSCertHash       string                    `json:"tls_cert_hash,omitempty"`
	ManagedCertHashes map[string]string  `json:"managed_cert_hashes,omitempty"`
}

// SyncBundle is transferred from Primary to Secondary over HMAC-signed HTTP(S).
type SyncBundle struct {
	Revision        string                          `json:"revision"`
	GeneratedAt     time.Time                       `json:"generated_at"`
	PrimaryNodeID   string                          `json:"primary_node_id"`
	PrimaryNodeName string                          `json:"primary_node_name"`
	PrimarySite     string                          `json:"primary_site,omitempty"`
	PrimaryVersion  string                          `json:"primary_version"`
	Scopes          *config.ClusterSyncScopes       `json:"scopes,omitempty"`
	Payload         SyncPayload                     `json:"payload"`
	TLSCertPEM      string                          `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM       string                          `json:"tls_key_pem,omitempty"`
	ManagedCerts    []tlsmanager.ClusterManagedCert `json:"managed_certs,omitempty"`
}

// ApplyReport describes which subsystems changed after applying a SyncBundle on a Secondary.
type ApplyReport struct {
	Changed           bool     `json:"changed"`
	Revision          string   `json:"revision"`
	Sections          []string `json:"sections"`
	BlocklistsChanged bool     `json:"blocklists_changed"`
	GroupsChanged     bool     `json:"groups_changed"`
	IPFirewallChanged bool     `json:"ip_firewall_changed"`
	GeoIPChanged      bool     `json:"geoip_changed"`
	RemoteDNSChanged  bool     `json:"remote_dns_changed"`
	CertUpdated       bool     `json:"cert_updated"`
}

// NodeStatus represents a Secondary node tracked live on the Primary.
type NodeStatus struct {
	NodeID         string    `json:"node_id"`
	NodeName       string    `json:"node_name"`
	SiteLabel      string    `json:"site_label,omitempty"`
	RemoteIP       string    `json:"remote_ip,omitempty"`
	Version        string    `json:"version,omitempty"`
	Mode           string    `json:"mode"` // "pull" or "push"
	Online         bool      `json:"online"`
	InSync         bool      `json:"in_sync"`
	LastSeen       time.Time `json:"last_seen"`
	LastSyncedHash string                 `json:"last_synced_hash,omitempty"`
	LastError      string                 `json:"last_error,omitempty"`
	dailyBuckets   []querylog.DailyBucket
	alertedOffline bool
}

// SiteStatsSummary summarizes one site's query metrics over N days for Multi-Site dashboard breakdown.
type SiteStatsSummary struct {
	NodeID     string  `json:"node_id"`
	NodeName   string  `json:"node_name"`
	SiteLabel  string  `json:"site_label,omitempty"`
	Role       string  `json:"role"`
	Online     bool    `json:"online"`
	Total      uint64  `json:"total"`
	Blocked    uint64  `json:"blocked"`
	BlockRatio float64 `json:"block_ratio"`
}

// FailoverStatus reports the live Multi-Site DNS Failover state on a Secondary node.
type FailoverStatus struct {
	Enabled             bool       `json:"enabled"`
	Active              bool       `json:"active"`
	MultiIPActive       bool       `json:"multi_ip_active,omitempty"`
	ActiveIPs           []string   `json:"active_ips,omitempty"`
	PrimaryPublicIP     string     `json:"primary_public_ip,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	ThresholdFailures   int        `json:"threshold_failures"`
	ActiveSince         *time.Time `json:"active_since,omitempty"`
	LastIP              string     `json:"last_ip,omitempty"`
	LastError           string     `json:"last_error,omitempty"`
}

// SyncEvent is one entry in the Cluster sync history log.
type SyncEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Direction string    `json:"direction"` // "pull", "push", "recv-push", "serve-pull"
	Peer      string    `json:"peer"`
	Revision  string    `json:"revision,omitempty"`
	Success   bool      `json:"success"`
	Message   string    `json:"message"`
}

// StatusSnapshot is returned by GET /api/cluster for the Web UI.
type StatusSnapshot struct {
	Role           string       `json:"role"`
	NodeID         string       `json:"node_id"`
	NodeName       string       `json:"node_name"`
	SiteLabel      string       `json:"site_label,omitempty"`
	Version        string       `json:"version"`
	Revision       string       `json:"revision"`
	LastSyncAt     *time.Time   `json:"last_sync_at,omitempty"`
	LastAppliedRev string       `json:"last_applied_rev,omitempty"`
	LastPrimary    string         `json:"last_primary,omitempty"`
	LastError      string         `json:"last_error,omitempty"`
	Failover       FailoverStatus `json:"failover"`
	Nodes          []NodeStatus   `json:"nodes"`
	History        []SyncEvent    `json:"history"`
}

// Manager coordinates Multi-Site Primary / Secondary synchronization across subnets.
type Manager struct {
	store     *config.Store
	tlsMgr    *tlsmanager.Manager
	notifier  *notify.Manager
	querylog  *querylog.Log
	dyndns          *dyndns.Updater
	onApplied       func(ApplyReport)
	onUpdateTrigger func(ctx context.Context, version string) (string, error)

	applying atomic.Bool
	syncMu   sync.Mutex // serializes pull/apply operations on Secondary

	mu                  sync.RWMutex
	nodes               map[string]*NodeStatus
	history             []SyncEvent
	lastSyncAt          *time.Time
	lastAppliedRev      string
	lastPrimary         string
	lastError           string
	consecutiveFailures int
	failoverActive      bool
	failoverSince       *time.Time
	failoverLastIP      string
	failoverLastErr     string
	pendingFailback     bool
	primaryPublicIPv4   string
	primaryPublicIPv6   string
	multiIPLastKey      string
	multiIPActiveIPs    []string

	pushTimerMu sync.Mutex
	pushTimer   *time.Timer
	ctx         context.Context
}

// New creates a new Multi-Site Cluster manager.
func New(store *config.Store, tlsMgr *tlsmanager.Manager, notifier *notify.Manager) *Manager {
	return &Manager{
		store:   store,
		tlsMgr:  tlsMgr,
		notifier: notifier,
		nodes:   make(map[string]*NodeStatus),
		history: make([]SyncEvent, 0, historyLimit),
		ctx:     context.Background(),
	}
}

// SetOnApplied registers a callback invoked on a Secondary after a SyncBundle has been applied.
func (m *Manager) SetOnApplied(fn func(ApplyReport)) {
	m.mu.Lock()
	m.onApplied = fn
	m.mu.Unlock()
}

// SetOnUpdateTrigger registers a callback invoked on a Secondary when the Primary triggers a cluster update.
func (m *Manager) SetOnUpdateTrigger(fn func(ctx context.Context, version string) (string, error)) {
	m.mu.Lock()
	m.onUpdateTrigger = fn
	m.mu.Unlock()
}

// SetQueryLog attaches the local querylog for 30-day Multi-Site stats aggregation.
func (m *Manager) SetQueryLog(ql *querylog.Log) {
	m.mu.Lock()
	m.querylog = ql
	m.mu.Unlock()
}

// SetDynDNS attaches the DynDNS updater for automatic Multi-Site DNS Failover & Failback.
func (m *Manager) SetDynDNS(u *dyndns.Updater) {
	m.mu.Lock()
	m.dyndns = u
	m.mu.Unlock()
}

// Start launches the background loops (Secondary Pull ticker + Primary offline monitor).
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()

	go m.runLoop(ctx)
}

func (m *Manager) runLoop(ctx context.Context) {
	// Initial quick pull on startup when running as Secondary.
	select {
	case <-ctx.Done():
		return
	case <-time.After(4 * time.Second):
	}
	if m.store.Snapshot().Cluster.Role == config.ClusterRoleSecondary {
		_, _ = m.PullNow(ctx)
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	lastPull := time.Now()
	lastMonitor := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := m.store.Snapshot().Cluster
			switch cfg.Role {
			case config.ClusterRoleSecondary:
				interval := time.Duration(cfg.PollIntervalSeconds) * time.Second
				if interval < 5*time.Second {
					interval = 60 * time.Second
				}
				if time.Since(lastPull) >= interval {
					lastPull = time.Now()
					_, _ = m.PullNow(ctx)
				}
			case config.ClusterRolePrimary:
				if time.Since(lastMonitor) >= 60*time.Second {
					lastMonitor = time.Now()
					m.checkOfflineNodes(cfg)
				}
			}
		}
	}
}

// NotifyConfigChanged schedules a debounced Push to all configured Secondary peers on a Primary node.
func (m *Manager) NotifyConfigChanged() {
	if m.applying.Load() {
		return
	}
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRolePrimary || len(cfg.Peers) == 0 || cfg.SharedSecret == "" {
		return
	}
	hasEnabledPeer := false
	for _, p := range cfg.Peers {
		if p.Enabled && p.URL != "" {
			hasEnabledPeer = true
			break
		}
	}
	if !hasEnabledPeer {
		return
	}

	m.pushTimerMu.Lock()
	defer m.pushTimerMu.Unlock()
	if m.pushTimer != nil {
		m.pushTimer.Stop()
	}
	m.pushTimer = time.AfterFunc(pushDebounceDelay, func() {
		m.mu.RLock()
		ctx := m.ctx
		m.mu.RUnlock()
		if ctx == nil {
			ctx = context.Background()
		}
		pushCtx, cancel := context.WithTimeout(ctx, clusterHTTPTimeout)
		defer cancel()
		_ = m.PushAllNow(pushCtx)
	})
}

// BuildBundle constructs the current deterministic SyncBundle from this node's config and active TLS certificate.
func (m *Manager) BuildBundle() SyncBundle {
	snap := m.store.Snapshot()

	// Strip runtime-only blocklist metadata (entry_count/last_updated/last_error) from revision hash
	// so periodic blocklist refreshes don't cause false config drift.
	cleanBL := make([]config.BlocklistEntry, len(snap.Blocklists))
	for i, bl := range snap.Blocklists {
		cleanBL[i] = config.BlocklistEntry{
			ID:          bl.ID,
			Name:        bl.Name,
			Description: bl.Description,
			Category:    bl.Category,
			URL:         bl.URL,
			Enabled:     bl.Enabled,
			Builtin:     bl.Builtin,
		}
	}
	cleanIPBL := make([]config.IPBlocklistEntry, len(snap.Proxy.IPBlocklists))
	for i, bl := range snap.Proxy.IPBlocklists {
		cleanIPBL[i] = config.IPBlocklistEntry{
			ID:          bl.ID,
			Name:        bl.Name,
			Description: bl.Description,
			Category:    bl.Category,
			URL:         bl.URL,
			Enabled:     bl.Enabled,
			Builtin:     bl.Builtin,
		}
	}

	var certPEM, keyPEM, certHash string
	var managedCerts []tlsmanager.ClusterManagedCert
	var managedHashes map[string]string
	if m.tlsMgr != nil {
		if cp, kp, h, ok := m.tlsMgr.ExportClusterCert(); ok {
			certPEM = cp
			keyPEM = kp
			certHash = h
		}
		managedCerts = m.tlsMgr.ExportAllClusterManagedCerts()
		if len(managedCerts) > 0 {
			managedHashes = make(map[string]string, len(managedCerts))
			for _, mc := range managedCerts {
				managedHashes[mc.ID] = mc.Hash
			}
		}
	}

	now := time.Now().UTC()
	activeTempAllows := make([]config.TempAllowRule, 0, len(snap.TempAllows))
	for _, ta := range snap.TempAllows {
		if ta.IsActiveAt(now) {
			activeTempAllows = append(activeTempAllows, ta)
		}
	}

	payload := SyncPayload{
		BlockingEnabled:      snap.BlockingEnabled,
		CNAMECloakingEnabled: snap.CNAMECloakingEnabled,
		PauseUntil:           snap.PauseUntil,
		BlockMode:            snap.BlockMode,
		Blocklists:           cleanBL,
		Whitelist:            snap.Whitelist,
		Blacklist:            snap.Blacklist,
		RegexBlacklist:       snap.RegexBlacklist,
		TempAllows:           activeTempAllows,
		Groups:               snap.Groups,
		Devices:         snap.Devices,
		RemoteDNS: RemoteDNSSnapshot{
			DoHEnabled: snap.RemoteDNS.DoHEnabled,
			DoTEnabled: snap.RemoteDNS.DoTEnabled,
			BaseDomain: snap.RemoteDNS.BaseDomain,
			Clients:    snap.RemoteDNS.Clients,
		},
		Upstreams:    snap.Upstreams,
		LocalRecords: snap.LocalRecords,
		ProxyRoutes:  snap.Proxy.Routes,
		IPFirewall: IPFirewallSnapshot{
			IPBlockingEnabled:  snap.Proxy.IPBlockingEnabled,
			IPBlockAction:      snap.Proxy.IPBlockAction,
			AllowPrivateIPs:    snap.Proxy.AllowPrivateIPs,
			IPBlocklists:       cleanIPBL,
			IPBlacklist:        snap.Proxy.IPBlacklist,
			IPWhitelist:        snap.Proxy.IPWhitelist,
			RateLimitEnabled:   snap.Proxy.RateLimitEnabled,
			RateLimitRPM:       snap.Proxy.RateLimitRPM,
			AutoBanEnabled:     snap.Proxy.AutoBanEnabled,
			AutoBanThreshold:   snap.Proxy.AutoBanThreshold,
			AutoBanWindowSec:   snap.Proxy.AutoBanWindowSec,
			AutoBanDurationMin: snap.Proxy.AutoBanDurationMin,
			AutoBanNotify:      snap.Proxy.AutoBanNotify,
			GeoIPEnabled:       snap.Proxy.GeoIPEnabled,
			GeoIPMode:          snap.Proxy.GeoIPMode,
			GeoIPCountries:     snap.Proxy.GeoIPCountries,
		},
		Notify:            func() *config.NotifyConfig { cp := snap.Notify; return &cp }(),
		HetznerDNS:        func() *config.HetznerDNSConfig { cp := snap.HetznerDNS; return &cp }(),
		DeployTargets:     append([]config.CertDeployTarget(nil), snap.TLS.DeployTargets...),
		TLSCertHash:       certHash,
		ManagedCertHashes: managedHashes,
	}

	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	rev := hex.EncodeToString(sum[:8]) // 16 hex chars = 64-bit collision-safe revision ID

	primaryScopes := snap.Cluster.Scopes
	return SyncBundle{
		Revision:        rev,
		GeneratedAt:     time.Now().UTC(),
		PrimaryNodeID:   snap.Cluster.NodeID,
		PrimaryNodeName: snap.Cluster.NodeName,
		PrimarySite:     snap.Cluster.SiteLabel,
		PrimaryVersion:  AppVersion,
		Scopes:          &primaryScopes,
		Payload:         payload,
		TLSCertPEM:      certPEM,
		TLSKeyPEM:       keyPEM,
		ManagedCerts:    managedCerts,
	}
}

// --- HMAC-SHA256 Signing & Replay Protection ---

func computeHMAC(secret, method, path, ts string, body []byte) string {
	bodySum := sha256.Sum256(body)
	canonical := method + "\n" + path + "\n" + ts + "\n" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// detectOutboundLocalIP determines the local IP address used to reach targetHostPort
// without sending any network packets (pure OS routing table lookup).
func detectOutboundLocalIP(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if host != "" {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "80")
		}
		if conn, err := net.DialTimeout("udp", host, 250*time.Millisecond); err == nil {
			localAddr := conn.LocalAddr()
			_ = conn.Close()
			if udpAddr, ok := localAddr.(*net.UDPAddr); ok && udpAddr.IP != nil && !udpAddr.IP.IsLoopback() {
				if pa, perr := netip.ParseAddr(udpAddr.IP.String()); perr == nil {
					return pa.Unmap().String()
				}
			}
		}
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range ifaces {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLoopback() {
			if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() {
				return v4.String()
			}
		}
	}
	return ""
}

func signRequest(req *http.Request, secret string, cfg config.ClusterConfig, body []byte) {
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := computeHMAC(secret, req.Method, req.URL.Path, ts, body)
	req.Header.Set("X-Cluster-Node-ID", cfg.NodeID)
	req.Header.Set("X-Cluster-Node-Name", cfg.NodeName)
	req.Header.Set("X-Cluster-Site", cfg.SiteLabel)
	req.Header.Set("X-Cluster-Version", AppVersion)
	req.Header.Set("X-Cluster-Timestamp", ts)
	req.Header.Set("X-Cluster-Signature", sig)
	if lip := detectOutboundLocalIP(req.URL.Host); lip != "" {
		req.Header.Set("X-Cluster-Local-IP", lip)
	}
}

// VerifyRequest authenticates an incoming Cluster HTTP request using HMAC-SHA256 and timestamp skew check.
func VerifyRequest(r *http.Request, secret string, body []byte) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("Cluster-Key nicht konfiguriert")
	}
	tsStr := strings.TrimSpace(r.Header.Get("X-Cluster-Timestamp"))
	sigHex := strings.TrimSpace(r.Header.Get("X-Cluster-Signature"))
	if tsStr == "" || sigHex == "" {
		return errors.New("fehlende Cluster-Signatur")
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("ungültiger Zeitstempel")
	}
	diff := time.Since(time.Unix(tsUnix, 0))
	if diff < -hmacSkewTolerance || diff > hmacSkewTolerance {
		return errors.New("Zeitstempel außerhalb des erlaubten ±5-Minuten-Fensters (Systemzeit prüfen)")
	}
	wantHex := computeHMAC(secret, r.Method, r.URL.Path, tsStr, body)
	wantBytes, err1 := hex.DecodeString(wantHex)
	gotBytes, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil || !hmac.Equal(wantBytes, gotBytes) {
		return errors.New("ungültige Cluster-Signatur (Cluster-Key stimmt nicht überein)")
	}
	return nil
}

// --- Primary HTTP Handler (serves Pull requests from Secondaries across subnets) ---

// extractClusterClientIP returns the real Secondary IP when behind a private/loopback reverse proxy.
func extractClusterClientIP(r *http.Request) string {
	direct := extractRemoteIP(r.RemoteAddr)
	addr, err := netip.ParseAddr(direct)
	if err != nil {
		return direct
	}
	addr = addr.Unmap()
	if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
		return direct
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		var firstValid string
		for i := len(parts) - 1; i >= 0; i-- {
			raw := strings.TrimSpace(parts[i])
			if raw == "" {
				continue
			}
			pa, perr := netip.ParseAddr(raw)
			if perr != nil {
				continue
			}
			pa = pa.Unmap()
			if !pa.IsLoopback() && !pa.IsPrivate() && !pa.IsLinkLocalUnicast() {
				return pa.String()
			}
			firstValid = pa.String()
		}
		if firstValid != "" {
			return firstValid
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if pa, perr := netip.ParseAddr(xri); perr == nil {
			return pa.Unmap().String()
		}
	}
	return direct
}

// HandlePrimarySync handles GET /api/cluster/sync on a Primary node.
func (m *Manager) HandlePrimarySync(w http.ResponseWriter, r *http.Request) {
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRolePrimary {
		http.Error(w, `{"error":"Dieser Node ist kein Cluster-Primary"}`, http.StatusForbidden)
		return
	}
	if err := VerifyRequest(r, cfg.SharedSecret, nil); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusUnauthorized)
		return
	}

	nodeID := strings.TrimSpace(r.Header.Get("X-Cluster-Node-ID"))
	if nodeID == "" {
		nodeID = extractRemoteIP(r.RemoteAddr)
	}
	nodeName := strings.TrimSpace(r.Header.Get("X-Cluster-Node-Name"))
	if nodeName == "" {
		nodeName = nodeID
	}
	siteLabel := strings.TrimSpace(r.Header.Get("X-Cluster-Site"))
	version := strings.TrimSpace(r.Header.Get("X-Cluster-Version"))
	clientRev := strings.TrimSpace(r.URL.Query().Get("rev"))

	bundle := m.BuildBundle()
	remoteIP := ""
	if rawLocal := strings.TrimSpace(r.Header.Get("X-Cluster-Local-IP")); rawLocal != "" {
		if pa, perr := netip.ParseAddr(rawLocal); perr == nil && !pa.IsLoopback() && !pa.IsUnspecified() {
			remoteIP = pa.Unmap().String()
		}
	}
	if remoteIP == "" {
		remoteIP = extractClusterClientIP(r)
	}
	unchanged := clientRev != "" && clientRev == bundle.Revision

	var peerBuckets []querylog.DailyBucket
	if rawStats := strings.TrimSpace(r.Header.Get("X-Cluster-Stats")); rawStats != "" && len(rawStats) <= 32768 {
		if dec, err := base64.RawURLEncoding.DecodeString(rawStats); err == nil {
			_ = json.Unmarshal(dec, &peerBuckets)
		}
	}

	m.recordNodeHeartbeat(nodeID, nodeName, siteLabel, remoteIP, version, "pull", bundle.Revision, true, "", peerBuckets)

	// If a Secondary recovered from a failover and requests Primary failback, trigger Primary's DynDNS update.
	if r.Header.Get("X-Cluster-Request-Failback") == "1" {
		m.mu.RLock()
		dyn := m.dyndns
		m.mu.RUnlock()
		if dyn != nil && m.store.Snapshot().DynDNS.Enabled {
			log.Printf("[cluster] Auto-Failback von %s angefordert — aktualisiere Primary-DynDNS...", nodeName)
			m.appendHistory(SyncEvent{
				Timestamp: time.Now().UTC(),
				Direction: "serve-pull",
				Peer:      formatPeerLabel(nodeName, siteLabel, remoteIP),
				Revision:  bundle.Revision,
				Success:   true,
				Message:   "Auto-Failback: Primary übernimmt öffentliche Domain per DynDNS zurück",
			})
			go func() {
				fbCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				_, _ = dyn.RunCheck(fbCtx, true)
			}()
		}
	}

	// Expose Primary's public IPv4/IPv6 so Secondary Multi-IP Active-Active clusters can publish both sites.
	snapDyn := m.store.Snapshot().DynDNS
	primV4, primV6 := strings.TrimSpace(snapDyn.LastIPv4), strings.TrimSpace(snapDyn.LastIPv6)
	m.mu.RLock()
	primDyn := m.dyndns
	m.mu.RUnlock()
	if primDyn != nil && primV4 == "" {
		ipCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		cv4, cv6 := primDyn.CachedPublicIPs(ipCtx, true, false)
		cancel()
		if cv4 != "" {
			primV4 = cv4
		}
		if primV6 == "" && cv6 != "" {
			primV6 = cv6
		}
	}
	if primV4 != "" {
		w.Header().Set("X-Cluster-Primary-Public-IPv4", primV4)
	}
	if primV6 != "" {
		w.Header().Set("X-Cluster-Primary-Public-IPv6", primV6)
	}

	if unchanged {
		w.Header().Set("X-Cluster-Revision", bundle.Revision)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	m.appendHistory(SyncEvent{
		Timestamp: time.Now().UTC(),
		Direction: "serve-pull",
		Peer:      formatPeerLabel(nodeName, siteLabel, remoteIP),
		Revision:  bundle.Revision,
		Success:   true,
		Message:   "Konfiguration an Standort-Node ausgeliefert",
	})

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Cluster-Revision", bundle.Revision)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(bundle)
}

// --- Secondary HTTP Handler (receives immediate Push from Primary over VPN/HTTPS) ---

// HandleSecondaryPush handles POST /api/cluster/push on a Secondary node.
func (m *Manager) HandleSecondaryPush(w http.ResponseWriter, r *http.Request) {
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRoleSecondary {
		http.Error(w, `{"error":"Dieser Node ist kein Cluster-Secondary"}`, http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxClusterBodyBytes))
	if err != nil {
		http.Error(w, `{"error":"Body konnte nicht gelesen werden"}`, http.StatusBadRequest)
		return
	}
	if err := VerifyRequest(r, cfg.SharedSecret, body); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusUnauthorized)
		return
	}

	var bundle SyncBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		http.Error(w, `{"error":"Ungültiges Sync-Bundle"}`, http.StatusBadRequest)
		return
	}

	report, err := m.ApplyBundle(bundle, "recv-push")
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"node_id":    cfg.NodeID,
		"node_name":  cfg.NodeName,
		"site_label": cfg.SiteLabel,
		"version":    AppVersion,
		"report":     report,
	})
}

// HandleSecondaryUpdate handles HMAC-signed POST /api/cluster/update on a Secondary node.
// It triggers the Secondary's own SHA256-verified GitHub auto-updater (local-dns-updater).
func (m *Manager) HandleSecondaryUpdate(w http.ResponseWriter, r *http.Request) {
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRoleSecondary {
		http.Error(w, `{"error":"Dieser Node ist kein Cluster-Secondary"}`, http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, `{"error":"Body konnte nicht gelesen werden"}`, http.StatusBadRequest)
		return
	}
	if err := VerifyRequest(r, cfg.SharedSecret, body); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusUnauthorized)
		return
	}

	var req struct {
		Version string `json:"version,omitempty"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"Ungültige Update-Anfrage"}`, http.StatusBadRequest)
			return
		}
	}

	m.mu.RLock()
	fn := m.onUpdateTrigger
	m.mu.RUnlock()
	if fn == nil {
		http.Error(w, `{"error":"Updater ist auf diesem Node nicht verfügbar"}`, http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	msg, err := fn(ctx, strings.TrimSpace(req.Version))
	if err != nil {
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "update",
			Peer:      formatPeerLabel(r.Header.Get("X-Cluster-Node-Name"), r.Header.Get("X-Cluster-Site"), extractRemoteIP(r.RemoteAddr)),
			Revision:  strings.TrimSpace(req.Version),
			Success:   false,
			Message:   "Remote-Update abgelehnt: " + err.Error(),
		})
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusBadRequest)
		return
	}

	m.appendHistory(SyncEvent{
		Timestamp: time.Now().UTC(),
		Direction: "update",
		Peer:      formatPeerLabel(r.Header.Get("X-Cluster-Node-Name"), r.Header.Get("X-Cluster-Site"), extractRemoteIP(r.RemoteAddr)),
		Revision:  strings.TrimSpace(req.Version),
		Success:   true,
		Message:   msg,
	})

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"node_id":    cfg.NodeID,
		"node_name":  cfg.NodeName,
		"site_label": cfg.SiteLabel,
		"version":    AppVersion,
		"message":    msg,
	})
}

// --- Secondary Pull Client ---

// ResetAppliedRevision clears the cached last-applied revision on a Secondary so the next PullNow
// fetches and applies the full bundle (e.g. after toggling SyncScopes or clicking manual sync).
func (m *Manager) ResetAppliedRevision() {
	m.mu.Lock()
	m.lastAppliedRev = ""
	m.mu.Unlock()
}

// PullNow fetches the latest SyncBundle from the configured Primary and applies enabled SyncScopes.
func (m *Manager) PullNow(ctx context.Context) (ApplyReport, error) {
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRoleSecondary {
		return ApplyReport{}, errors.New("Pull-Sync ist nur im Secondary-Modus verfügbar")
	}
	if cfg.PrimaryURL == "" || cfg.SharedSecret == "" {
		return ApplyReport{}, errors.New("Primary-URL und Cluster-Key müssen konfiguriert sein")
	}

	m.mu.RLock()
	curRev := m.lastAppliedRev
	ql := m.querylog
	wantFailback := m.failoverActive && cfg.Failover.FailbackOnRecovery && !cfg.Failover.MultiIPActive
	m.mu.RUnlock()

	endpoint := strings.TrimRight(cfg.PrimaryURL, "/") + "/api/cluster/sync"
	if curRev != "" {
		endpoint += "?rev=" + url.QueryEscape(curRev)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ApplyReport{}, err
	}
	if ql != nil {
		if buckets := ql.ExportDailyBuckets(30); len(buckets) > 0 {
			if raw, err := json.Marshal(buckets); err == nil && len(raw) < 20000 {
				req.Header.Set("X-Cluster-Stats", base64.RawURLEncoding.EncodeToString(raw))
			}
		}
	}
	if wantFailback {
		req.Header.Set("X-Cluster-Request-Failback", "1")
	}
	signRequest(req, cfg.SharedSecret, cfg, nil)

	client := newClusterHTTPClient(cfg.InsecureSkipVerify)
	resp, err := client.Do(req)
	if err != nil {
		m.recordSecondaryError(err.Error())
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "pull",
			Peer:      cfg.PrimaryURL,
			Success:   false,
			Message:   "Primary nicht erreichbar: " + err.Error(),
		})
		m.handlePrimaryUnreachable(ctx, cfg)
		return ApplyReport{}, err
	}
	defer resp.Body.Close()

	if pv4 := strings.TrimSpace(resp.Header.Get("X-Cluster-Primary-Public-IPv4")); pv4 != "" {
		m.mu.Lock()
		m.primaryPublicIPv4 = pv4
		m.mu.Unlock()
	}
	if pv6 := strings.TrimSpace(resp.Header.Get("X-Cluster-Primary-Public-IPv6")); pv6 != "" {
		m.mu.Lock()
		m.primaryPublicIPv6 = pv6
		m.mu.Unlock()
	}

	if resp.StatusCode == http.StatusNotModified {
		now := time.Now().UTC()
		m.mu.Lock()
		m.lastSyncAt = &now
		m.lastError = ""
		m.mu.Unlock()
		m.handlePrimaryRecovered(cfg)
		if cfg.Failover.Enabled && cfg.Failover.MultiIPActive {
			_, _ = m.reconcileMultiIP(ctx, cfg, true, false)
		}
		return ApplyReport{Changed: false, Revision: curRev}, nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxClusterBodyBytes))
	if err != nil {
		m.recordSecondaryError(err.Error())
		return ApplyReport{}, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		m.recordSecondaryError(msg)
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "pull",
			Peer:      cfg.PrimaryURL,
			Success:   false,
			Message:   msg,
		})
		if resp.StatusCode >= 500 {
			m.handlePrimaryUnreachable(ctx, cfg)
		}
		return ApplyReport{}, errors.New(msg)
	}

	var bundle SyncBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		m.recordSecondaryError(err.Error())
		return ApplyReport{}, fmt.Errorf("Sync-Antwort ungültig: %w", err)
	}

	m.handlePrimaryRecovered(cfg)
	if cfg.Failover.Enabled && cfg.Failover.MultiIPActive {
		_, _ = m.reconcileMultiIP(ctx, cfg, true, false)
	}
	return m.ApplyBundle(bundle, "pull")
}

func (m *Manager) handlePrimaryUnreachable(ctx context.Context, cfg config.ClusterConfig) {
	m.mu.Lock()
	m.consecutiveFailures++
	fails := m.consecutiveFailures
	alreadyActive := m.failoverActive
	m.mu.Unlock()

	threshold := cfg.Failover.ThresholdFailures
	if threshold < 1 {
		threshold = 3
	}
	if cfg.Failover.Enabled && !alreadyActive && fails >= threshold {
		_, _ = m.TriggerFailover(ctx, fmt.Sprintf("Primary nach %d fehlgeschlagenen Prüfungen nicht erreichbar", fails))
	}
}

func (m *Manager) handlePrimaryRecovered(cfg config.ClusterConfig) {
	m.mu.Lock()
	wasActive := m.failoverActive
	m.consecutiveFailures = 0
	m.failoverActive = false
	m.failoverSince = nil
	m.failoverLastErr = ""
	m.mu.Unlock()

	if wasActive {
		msg := "Primary wieder erreichbar — Multi-Site Failover beendet"
		if cfg.Failover.FailbackOnRecovery {
			msg += " (Auto-Failback an Primary signalisiert)"
		}
		log.Printf("[cluster-failover] %s", msg)
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "pull",
			Peer:      cfg.Failover.Domain,
			Success:   true,
			Message:   msg,
		})
		if m.notifier != nil {
			m.notifier.NotifyAsync(notify.Message{
				Event: notify.EventBackendUp,
				Level: notify.LevelSuccess,
				Title: "Multi-Site Failover beendet (Primary online)",
				Body:  msg,
			})
		}
	}
}

// TriggerFailover switches the configured public Failover domain to this Secondary's public IP via DynDNS API.
// In Active-Active Multi-IP mode, it removes the unreachable Primary's IP and publishes only this Secondary's IP(s).
func (m *Manager) TriggerFailover(ctx context.Context, reason string) (dyndns.UpdateRecord, error) {
	cfg := m.store.Snapshot().Cluster
	if !cfg.Failover.Enabled {
		return dyndns.UpdateRecord{}, errors.New("Automatisches DNS-Failover ist nicht aktiviert")
	}
	if cfg.Failover.MultiIPActive {
		rec, err := m.reconcileMultiIP(ctx, cfg, false, true)
		now := time.Now().UTC()
		if err != nil {
			m.mu.Lock()
			m.failoverLastErr = err.Error()
			m.mu.Unlock()
			m.appendHistory(SyncEvent{
				Timestamp: now,
				Direction: "failover",
				Peer:      cfg.Failover.Domain,
				Success:   false,
				Message:   "Multi-IP Failover fehlgeschlagen: " + err.Error(),
			})
			return rec, err
		}
		ips := strings.TrimSpace(strings.Join([]string{rec.IPv4, rec.IPv6}, " "))
		m.mu.Lock()
		m.failoverActive = true
		m.failoverSince = &now
		m.failoverLastIP = ips
		m.failoverLastErr = ""
		m.mu.Unlock()
		msg := fmt.Sprintf("Multi-IP Failover aktiv (%s): Primary-IP entfernt → nur %s (%s)", reason, ips, rec.Message)
		log.Printf("[cluster-failover] %s", msg)
		m.appendHistory(SyncEvent{
			Timestamp: now,
			Direction: "failover",
			Peer:      cfg.Failover.Domain,
			Success:   true,
			Message:   msg,
		})
		if m.notifier != nil {
			m.notifier.NotifyAsync(notify.Message{
				Event: notify.EventBackendDown,
				Level: notify.LevelWarning,
				Title: "Multi-Site Failover (Primary-IP entfernt)",
				Body:  msg,
			})
		}
		return rec, nil
	}
	m.mu.RLock()
	dyn := m.dyndns
	m.mu.RUnlock()
	if dyn == nil {
		return dyndns.UpdateRecord{}, errors.New("DynDNS-Updater nicht initialisiert")
	}

	rec, err := dyn.ExecuteExternalUpdate(ctx, config.DynDNSConfig{
		Enabled:    true,
		Provider:   cfg.Failover.Provider,
		Domain:     cfg.Failover.Domain,
		Token:      cfg.Failover.Token,
		CustomURL:  cfg.Failover.CustomURL,
		UpdateIPv4: cfg.Failover.UpdateIPv4,
		UpdateIPv6: cfg.Failover.UpdateIPv6,
	})
	now := time.Now().UTC()
	if err != nil {
		m.mu.Lock()
		m.failoverLastErr = err.Error()
		m.mu.Unlock()
		m.appendHistory(SyncEvent{
			Timestamp: now,
			Direction: "failover",
			Peer:      cfg.Failover.Domain,
			Success:   false,
			Message:   "DNS-Failover fehlgeschlagen: " + err.Error(),
		})
		return rec, err
	}

	ips := strings.TrimSpace(strings.Join([]string{rec.IPv4, rec.IPv6}, " "))
	m.mu.Lock()
	m.failoverActive = true
	m.failoverSince = &now
	m.failoverLastIP = ips
	m.failoverLastErr = ""
	m.mu.Unlock()

	msg := fmt.Sprintf("Failover aktiv (%s): %s → %s (%s)", reason, cfg.Failover.Domain, ips, rec.Message)
	log.Printf("[cluster-failover] %s", msg)
	m.appendHistory(SyncEvent{
		Timestamp: now,
		Direction: "failover",
		Peer:      cfg.Failover.Domain,
		Success:   true,
		Message:   msg,
	})
	if m.notifier != nil {
		m.notifier.NotifyAsync(notify.Message{
			Event: notify.EventBackendDown,
			Level: notify.LevelWarning,
			Title: "Multi-Site DNS-Failover aktiviert!",
			Body:  msg,
		})
	}
	return rec, nil
}

// ReconcileMultiIP forces an immediate Active-Active Multi-IP DNS reconciliation using current health state.
func (m *Manager) ReconcileMultiIP(ctx context.Context) (dyndns.UpdateRecord, error) {
	cfg := m.store.Snapshot().Cluster
	if !cfg.Failover.Enabled || !cfg.Failover.MultiIPActive {
		return dyndns.UpdateRecord{}, errors.New("Active-Active Multi-IP-DNS ist nicht aktiviert")
	}
	m.mu.RLock()
	primaryHealthy := !m.failoverActive
	m.mu.RUnlock()
	return m.reconcileMultiIP(ctx, cfg, primaryHealthy, true)
}

func (m *Manager) reconcileMultiIP(ctx context.Context, cfg config.ClusterConfig, primaryHealthy bool, force bool) (dyndns.UpdateRecord, error) {
	m.mu.RLock()
	dyn := m.dyndns
	primV4 := m.primaryPublicIPv4
	primV6 := m.primaryPublicIPv6
	lastKey := m.multiIPLastKey
	m.mu.RUnlock()
	if dyn == nil {
		return dyndns.UpdateRecord{}, errors.New("DynDNS-Updater nicht initialisiert")
	}

	secV4, secV6, err := dyn.DetectPublicIPs(ctx, cfg.Failover.UpdateIPv4, cfg.Failover.UpdateIPv6)
	if err != nil && secV4 == "" && secV6 == "" {
		return dyndns.UpdateRecord{}, err
	}
	if override := strings.TrimSpace(cfg.Failover.PrimaryPublicIP); override != "" {
		primV4 = override
	}

	var ipv4s, ipv6s []string
	if cfg.Failover.UpdateIPv4 {
		if secV4 != "" {
			ipv4s = append(ipv4s, secV4)
		}
		if primaryHealthy && primV4 != "" {
			ipv4s = append(ipv4s, primV4)
		}
	}
	if cfg.Failover.UpdateIPv6 {
		if secV6 != "" {
			ipv6s = append(ipv6s, secV6)
		}
		if primaryHealthy && primV6 != "" {
			ipv6s = append(ipv6s, primV6)
		}
	}
	sort.Strings(ipv4s)
	sort.Strings(ipv6s)
	key := strings.Join(ipv4s, ",") + "|" + strings.Join(ipv6s, ",")
	if !force && key != "|" && key == lastKey {
		return dyndns.UpdateRecord{
			Timestamp: time.Now().UTC(),
			Provider:  cfg.Failover.Provider,
			Domain:    cfg.Failover.Domain,
			IPv4:      strings.Join(ipv4s, ","),
			IPv6:      strings.Join(ipv6s, ","),
			Success:   true,
			Message:   "Multi-IP-DNS bereits aktuell",
		}, nil
	}

	rec, err := dyn.ExecuteMultiIPUpdate(ctx, config.DynDNSConfig{
		Enabled:    true,
		Provider:   cfg.Failover.Provider,
		Domain:     cfg.Failover.Domain,
		Token:      cfg.Failover.Token,
		CustomURL:  cfg.Failover.CustomURL,
		UpdateIPv4: cfg.Failover.UpdateIPv4,
		UpdateIPv6: cfg.Failover.UpdateIPv6,
	}, ipv4s, ipv6s)
	now := time.Now().UTC()
	if err != nil {
		m.mu.Lock()
		m.failoverLastErr = err.Error()
		m.mu.Unlock()
		return rec, err
	}

	var allIPs []string
	if rec.IPv4 != "" {
		allIPs = append(allIPs, strings.Split(rec.IPv4, ",")...)
	}
	if rec.IPv6 != "" {
		allIPs = append(allIPs, strings.Split(rec.IPv6, ",")...)
	}
	m.mu.Lock()
	m.multiIPLastKey = key
	m.multiIPActiveIPs = allIPs
	m.failoverLastIP = strings.Join(allIPs, ", ")
	m.failoverLastErr = ""
	m.mu.Unlock()

	m.appendHistory(SyncEvent{
		Timestamp: now,
		Direction: "failover",
		Peer:      cfg.Failover.Domain,
		Success:   true,
		Message:   rec.Message,
	})
	return rec, nil
}

// --- Primary Push Client ---

// PushResult reports the result of pushing to one configured Secondary peer.
type PushResult struct {
	PeerID   string `json:"peer_id"`
	PeerName string `json:"peer_name"`
	URL      string `json:"url"`
	Success  bool   `json:"success"`
	Message  string `json:"message"`
}

// InstantPushSummary reports the immediate delivery result for time-sensitive cluster actions (pause, focus, temp-allow, budget).
type InstantPushSummary struct {
	Role            string `json:"role"`
	ConfiguredPeers int    `json:"configured_peers"`
	PushedOK        int    `json:"pushed_ok"`
	PushedFailed    int    `json:"pushed_failed"`
	PullOnlyOnline  int    `json:"pull_only_online"`
}

// PushImmediate cancels any pending debounced push and pushes the current bundle in parallel
// to all enabled Secondary peers, returning delivery counts for UI feedback.
func (m *Manager) PushImmediate(ctx context.Context) InstantPushSummary {
	cfg := m.store.Snapshot().Cluster
	summary := InstantPushSummary{Role: cfg.Role}
	if cfg.Role != config.ClusterRolePrimary {
		return summary
	}

	m.pushTimerMu.Lock()
	if m.pushTimer != nil {
		m.pushTimer.Stop()
		m.pushTimer = nil
	}
	m.pushTimerMu.Unlock()

	enabledPeers := make([]config.ClusterPeerConfig, 0, len(cfg.Peers))
	peerNames := make(map[string]struct{}, len(cfg.Peers))
	peerHosts := make(map[string]struct{}, len(cfg.Peers))
	for _, p := range cfg.Peers {
		if !p.Enabled || strings.TrimSpace(p.URL) == "" {
			continue
		}
		enabledPeers = append(enabledPeers, p)
		if name := strings.ToLower(strings.TrimSpace(p.Name)); name != "" {
			peerNames[name] = struct{}{}
		}
		if u, err := url.Parse(strings.TrimSpace(p.URL)); err == nil && u.Hostname() != "" {
			peerHosts[strings.ToLower(u.Hostname())] = struct{}{}
		}
	}
	summary.ConfiguredPeers = len(enabledPeers)

	if len(enabledPeers) > 0 && cfg.SharedSecret != "" {
		bundle := m.BuildBundle()
		if body, err := json.Marshal(bundle); err == nil {
			var (
				wg     sync.WaitGroup
				resMu  sync.Mutex
				okCnt  int
				errCnt int
			)
			for _, peer := range enabledPeers {
				wg.Add(1)
				go func(p config.ClusterPeerConfig) {
					defer wg.Done()
					res := m.pushToPeer(ctx, cfg, p, bundle.Revision, body)
					resMu.Lock()
					if res.Success {
						okCnt++
					} else {
						errCnt++
					}
					resMu.Unlock()
				}(peer)
			}
			wg.Wait()
			summary.PushedOK = okCnt
			summary.PushedFailed = errCnt
		} else {
			summary.PushedFailed = len(enabledPeers)
		}
	}

	now := time.Now().UTC()
	m.mu.RLock()
	for _, n := range m.nodes {
		if n == nil || n.Mode != "pull" || !n.Online {
			continue
		}
		if !n.LastSeen.IsZero() && now.Sub(n.LastSeen) > offlineThreshold {
			continue
		}
		_, matchedName := peerNames[strings.ToLower(strings.TrimSpace(n.NodeName))]
		_, matchedHost := peerHosts[strings.ToLower(strings.TrimSpace(n.RemoteIP))]
		if !matchedName && !matchedHost {
			summary.PullOnlyOnline++
		}
	}
	m.mu.RUnlock()

	return summary
}

// PushAllNow immediately pushes the current SyncBundle to all enabled configured Peers on a Primary node.
func (m *Manager) PushAllNow(ctx context.Context) []PushResult {
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRolePrimary {
		return nil
	}
	bundle := m.BuildBundle()
	body, err := json.Marshal(bundle)
	if err != nil {
		return nil
	}

	results := make([]PushResult, 0, len(cfg.Peers))
	for _, peer := range cfg.Peers {
		if !peer.Enabled || strings.TrimSpace(peer.URL) == "" {
			continue
		}
		res := m.pushToPeer(ctx, cfg, peer, bundle.Revision, body)
		results = append(results, res)
	}
	return results
}

// TriggerPeerUpdates sequentially sends an HMAC-signed POST /api/cluster/update to all enabled Secondary peers.
// A short stagger delay separates calls so DNS nodes do not restart at the exact same second.
func (m *Manager) TriggerPeerUpdates(ctx context.Context, targetVersion string) []PushResult {
	cfg := m.store.Snapshot().Cluster
	if cfg.Role != config.ClusterRolePrimary {
		return nil
	}
	payload := map[string]string{}
	if v := strings.TrimSpace(targetVersion); v != "" {
		payload["version"] = v
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil
	}

	results := make([]PushResult, 0, len(cfg.Peers))
	triggered := 0
	for _, peer := range cfg.Peers {
		if !peer.Enabled || strings.TrimSpace(peer.URL) == "" {
			continue
		}
		if triggered > 0 {
			select {
			case <-ctx.Done():
				results = append(results, PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: "Abgebrochen"})
				continue
			case <-time.After(2 * time.Second):
			}
		}
		res := m.triggerPeerUpdate(ctx, cfg, peer, strings.TrimSpace(targetVersion), body)
		results = append(results, res)
		triggered++
	}
	return results
}

func (m *Manager) triggerPeerUpdate(ctx context.Context, cfg config.ClusterConfig, peer config.ClusterPeerConfig, targetVersion string, body []byte) PushResult {
	endpoint := strings.TrimRight(peer.URL, "/") + "/api/cluster/update"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	signRequest(req, cfg.SharedSecret, cfg, body)

	client := newClusterHTTPClient(peer.InsecureSkipVerify)
	client.Timeout = 50 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "update",
			Peer:      peer.Name,
			Revision:  targetVersion,
			Success:   false,
			Message:   "Update-Trigger fehlgeschlagen: " + err.Error(),
		})
		return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: err.Error()}
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &errBody)
		msg := strings.TrimSpace(errBody.Error)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "update",
			Peer:      peer.Name,
			Revision:  targetVersion,
			Success:   false,
			Message:   msg,
		})
		return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: msg}
	}

	var ack struct {
		Message string `json:"message"`
		Version string `json:"version"`
	}
	_ = json.Unmarshal(raw, &ack)
	msg := strings.TrimSpace(ack.Message)
	if msg == "" {
		msg = "Update wurde auf dem Node angestoßen"
	}
	m.appendHistory(SyncEvent{
		Timestamp: time.Now().UTC(),
		Direction: "update",
		Peer:      peer.Name,
		Revision:  targetVersion,
		Success:   true,
		Message:   msg,
	})
	return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: true, Message: msg}
}

func (m *Manager) pushToPeer(ctx context.Context, cfg config.ClusterConfig, peer config.ClusterPeerConfig, rev string, body []byte) PushResult {
	endpoint := strings.TrimRight(peer.URL, "/") + "/api/cluster/push"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	signRequest(req, cfg.SharedSecret, cfg, body)

	client := newClusterHTTPClient(peer.InsecureSkipVerify)
	resp, err := client.Do(req)
	if err != nil {
		m.recordNodeHeartbeat(peer.ID, peer.Name, peer.URL, "", "", "push", "", false, err.Error(), nil)
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "push",
			Peer:      peer.Name,
			Revision:  rev,
			Success:   false,
			Message:   "Push fehlgeschlagen: " + err.Error(),
		})
		return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: err.Error()}
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		m.recordNodeHeartbeat(peer.ID, peer.Name, peer.URL, "", "", "push", "", false, msg, nil)
		m.appendHistory(SyncEvent{
			Timestamp: time.Now().UTC(),
			Direction: "push",
			Peer:      peer.Name,
			Revision:  rev,
			Success:   false,
			Message:   msg,
		})
		return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: false, Message: msg}
	}

	var ack struct {
		NodeID    string `json:"node_id"`
		NodeName  string `json:"node_name"`
		SiteLabel string `json:"site_label"`
		Version   string `json:"version"`
	}
	_ = json.Unmarshal(raw, &ack)
	nid := ack.NodeID
	if nid == "" {
		nid = peer.ID
	}
	nname := ack.NodeName
	if nname == "" {
		nname = peer.Name
	}

	m.recordNodeHeartbeat(nid, nname, ack.SiteLabel, peer.URL, ack.Version, "push", rev, true, "", nil)
	m.appendHistory(SyncEvent{
		Timestamp: time.Now().UTC(),
		Direction: "push",
		Peer:      nname,
		Revision:  rev,
		Success:   true,
		Message:   "Sofort-Push erfolgreich übernommen",
	})
	return PushResult{PeerID: peer.ID, PeerName: peer.Name, URL: peer.URL, Success: true, Message: "Synchronisiert (" + rev + ")"}
}

// --- Secondary Apply Logic (strictly respects Multi-Site SyncScopes!) ---

// ApplyBundle applies a SyncBundle to this Secondary node according to its local Cluster.Scopes,
// preserving all site-local settings (router_addr, ports, DynDNS, local cert deploy targets, auth, node identity).
func (m *Manager) ApplyBundle(bundle SyncBundle, direction string) (ApplyReport, error) {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	m.applying.Store(true)
	defer m.applying.Store(false)

	report := ApplyReport{
		Revision: bundle.Revision,
		Sections: []string{},
	}

	localCfg := m.store.Snapshot()
	scopes := localCfg.Cluster.Scopes
	if bundle.Scopes != nil {
		scopes = *bundle.Scopes
	}

	err := m.store.Update(func(c *config.Config) error {
		if bundle.Scopes != nil {
			c.Cluster.Scopes = *bundle.Scopes
		}
		p := bundle.Payload

		// Always sync global PauseUntil across the cluster so Primary pauses also apply on Secondaries.
		if c.PauseUntil != p.PauseUntil {
			c.PauseUntil = p.PauseUntil
			if !scopes.SyncBlocklists {
				report.Sections = append(report.Sections, "Globale Pause")
			}
		}

		if scopes.SyncBlocklists {
			c.BlockingEnabled = p.BlockingEnabled
			c.CNAMECloakingEnabled = p.CNAMECloakingEnabled
			c.BlockMode = p.BlockMode
			c.Whitelist = append([]string(nil), p.Whitelist...)
			c.Blacklist = append([]string(nil), p.Blacklist...)
			c.RegexBlacklist = append([]string(nil), p.RegexBlacklist...)

			// Merge blocklist definitions while keeping this node's local download timestamps & entry counts.
			localMeta := make(map[string]config.BlocklistEntry, len(c.Blocklists))
			for _, lb := range c.Blocklists {
				localMeta[lb.ID] = lb
			}
			merged := make([]config.BlocklistEntry, len(p.Blocklists))
			for i, rb := range p.Blocklists {
				if prev, ok := localMeta[rb.ID]; ok && prev.URL == rb.URL {
					rb.DomainCount = prev.DomainCount
					rb.LastUpdated = prev.LastUpdated
					rb.LastError = prev.LastError
				}
				merged[i] = rb
			}
			c.Blocklists = merged
			report.BlocklistsChanged = true
			report.Sections = append(report.Sections, "Blocklisten & Regeln")
		}

		if scopes.SyncGroups {
			c.Groups = append([]config.Group(nil), p.Groups...)
			report.GroupsChanged = true
			report.Sections = append(report.Sections, "Gruppen & Zeitpläne")
		}

		if scopes.SyncDevices {
			c.Devices = append([]config.Device(nil), p.Devices...)
			report.GroupsChanged = true
			report.Sections = append(report.Sections, "LAN-Geräte")
		}

		if scopes.SyncBlocklists || scopes.SyncGroups {
			c.TempAllows = append([]config.TempAllowRule(nil), p.TempAllows...)
			if len(p.TempAllows) > 0 {
				report.Sections = append(report.Sections, "Temp.-Freigaben")
			}
		}

		if scopes.SyncRemoteDNS {
			// Keep site-local DoTAddr port, sync clients/tokens and base domain.
			c.RemoteDNS.DoHEnabled = p.RemoteDNS.DoHEnabled
			c.RemoteDNS.DoTEnabled = p.RemoteDNS.DoTEnabled
			c.RemoteDNS.BaseDomain = p.RemoteDNS.BaseDomain
			c.RemoteDNS.Clients = append([]config.RemoteDNSClient(nil), p.RemoteDNS.Clients...)
			report.RemoteDNSChanged = true
			report.Sections = append(report.Sections, "Unterwegs-DNS")
		}

		if scopes.SyncUpstreams && len(p.Upstreams) > 0 {
			c.Upstreams = append([]string(nil), p.Upstreams...)
			report.Sections = append(report.Sections, "Upstreams")
		}

		if scopes.SyncLocalRecords {
			c.LocalRecords = append([]config.LocalRecord(nil), p.LocalRecords...)
			report.Sections = append(report.Sections, "Lokale DNS-Einträge")
		}

		if scopes.SyncProxyRoutes {
			c.Proxy.Routes = append([]config.ProxyRoute(nil), p.ProxyRoutes...)
			report.Sections = append(report.Sections, "Proxy-Routen")
		}

		if scopes.SyncIPFirewall {
			fw := p.IPFirewall
			c.Proxy.IPBlockingEnabled = fw.IPBlockingEnabled
			c.Proxy.IPBlockAction = fw.IPBlockAction
			c.Proxy.AllowPrivateIPs = fw.AllowPrivateIPs
			c.Proxy.IPBlacklist = append([]string(nil), fw.IPBlacklist...)
			c.Proxy.IPWhitelist = append([]string(nil), fw.IPWhitelist...)
			c.Proxy.RateLimitEnabled = fw.RateLimitEnabled
			c.Proxy.RateLimitRPM = fw.RateLimitRPM
			c.Proxy.AutoBanEnabled = fw.AutoBanEnabled
			c.Proxy.AutoBanThreshold = fw.AutoBanThreshold
			c.Proxy.AutoBanWindowSec = fw.AutoBanWindowSec
			c.Proxy.AutoBanDurationMin = fw.AutoBanDurationMin
			c.Proxy.AutoBanNotify = fw.AutoBanNotify
			c.Proxy.GeoIPEnabled = fw.GeoIPEnabled
			c.Proxy.GeoIPMode = fw.GeoIPMode
			c.Proxy.GeoIPCountries = append([]string(nil), fw.GeoIPCountries...)

			localIPMeta := make(map[string]config.IPBlocklistEntry, len(c.Proxy.IPBlocklists))
			for _, lb := range c.Proxy.IPBlocklists {
				localIPMeta[lb.ID] = lb
			}
			mergedIP := make([]config.IPBlocklistEntry, len(fw.IPBlocklists))
			for i, rb := range fw.IPBlocklists {
				if prev, ok := localIPMeta[rb.ID]; ok && prev.URL == rb.URL {
					rb.EntryCount = prev.EntryCount
					rb.LastUpdated = prev.LastUpdated
					rb.LastError = prev.LastError
				}
				mergedIP[i] = rb
			}
			c.Proxy.IPBlocklists = mergedIP
			report.IPFirewallChanged = true
			report.GeoIPChanged = fw.GeoIPEnabled
			report.Sections = append(report.Sections, "IP-Firewall & GeoIP")
		}
		if scopes.SyncNotify && bundle.Payload.Notify != nil {
			c.Notify = *bundle.Payload.Notify
			report.Sections = append(report.Sections, "Benachrichtigungen")
		}
		if scopes.SyncHetznerDNS && bundle.Payload.HetznerDNS != nil {
			c.HetznerDNS = *bundle.Payload.HetznerDNS
			report.Sections = append(report.Sections, "Hetzner DNS-API")
		}
		if scopes.SyncDeployTargets && bundle.Payload.DeployTargets != nil {
			c.TLS.DeployTargets = append([]config.CertDeployTarget(nil), bundle.Payload.DeployTargets...)
			report.Sections = append(report.Sections, "1-Klick Cert-Deploy-Ziele")
		}

		return nil
	})
	if err != nil {
		m.recordSecondaryError(err.Error())
		return report, err
	}

	// Sync active TLS certificate (and trigger local AutoDeploy on this Secondary!) if enabled.
	if scopes.SyncTLSCert && m.tlsMgr != nil && bundle.TLSCertPEM != "" && bundle.TLSKeyPEM != "" {
		changed, certErr := m.tlsMgr.InstallSyncedCertificate(bundle.TLSCertPEM, bundle.TLSKeyPEM)
		if certErr != nil {
			log.Printf("[cluster] Zertifikat-Übernahme fehlgeschlagen: %v", certErr)
		} else if changed {
			report.CertUpdated = true
			report.Sections = append(report.Sections, "TLS-Zertifikat (+ Auto-Deploy)")
		}
	}
	if scopes.SyncTLSCert && m.tlsMgr != nil && len(bundle.ManagedCerts) > 0 {
		if updatedIDs := m.tlsMgr.InstallSyncedManagedCerts(bundle.ManagedCerts); len(updatedIDs) > 0 {
			report.CertUpdated = true
			report.Sections = append(report.Sections, fmt.Sprintf("%d Zusatz-Zertifikat(e)", len(updatedIDs)))
		}
	}

	report.Changed = true
	now := time.Now().UTC()
	primaryLabel := formatPeerLabel(bundle.PrimaryNodeName, bundle.PrimarySite, bundle.PrimaryNodeID)

	m.mu.Lock()
	m.lastSyncAt = &now
	m.lastAppliedRev = bundle.Revision
	m.lastPrimary = primaryLabel
	m.lastError = ""
	onApplied := m.onApplied
	m.mu.Unlock()

	if onApplied != nil {
		onApplied(report)
	}

	msg := "Synchronisiert: " + strings.Join(report.Sections, ", ")
	if len(report.Sections) == 0 {
		msg = "Synchronisiert (keine Bereiche ausgewählt)"
	}
	m.appendHistory(SyncEvent{
		Timestamp: now,
		Direction: direction,
		Peer:      primaryLabel,
		Revision:  bundle.Revision,
		Success:   true,
		Message:   msg,
	})
	log.Printf("[cluster] Bundle %s von Primary %s übernommen (%s)", bundle.Revision, primaryLabel, msg)
	return report, nil
}

// --- Node Health Tracking & Status Snapshot ---

func (m *Manager) recordNodeHeartbeat(nodeID, nodeName, siteLabel, remoteIP, version, mode, syncedRev string, online bool, errMsg string, dailyBuckets []querylog.DailyBucket) {
	now := time.Now().UTC()
	bundleRev := m.BuildBundle().Revision

	var recoveryNotify *NodeStatus
	m.mu.Lock()
	n, ok := m.nodes[nodeID]
	if !ok {
		n = &NodeStatus{NodeID: nodeID}
		m.nodes[nodeID] = n
	}
	wasAlerted := n.alertedOffline
	if nodeName != "" {
		n.NodeName = nodeName
	}
	if siteLabel != "" {
		n.SiteLabel = siteLabel
	}
	if remoteIP != "" {
		n.RemoteIP = remoteIP
	}
	if version != "" {
		n.Version = version
	}
	if mode != "" {
		n.Mode = mode
	}
	if len(dailyBuckets) > 0 {
		n.dailyBuckets = dailyBuckets
	}
	n.Online = online
	n.LastError = errMsg
	if online {
		n.LastSeen = now
		if syncedRev != "" {
			n.LastSyncedHash = syncedRev
			n.InSync = syncedRev == bundleRev
		}
		if wasAlerted {
			n.alertedOffline = false
			cp := *n
			recoveryNotify = &cp
		}
	} else {
		n.InSync = false
	}
	m.mu.Unlock()

	if recoveryNotify != nil && m.notifier != nil && m.store.Snapshot().Cluster.NotifyOnOffline {
		m.notifier.NotifyAsync(notify.Message{
			Event: notify.EventBackendUp,
			Level: notify.LevelSuccess,
			Title: "Cluster-Standort wieder online",
			Body:  fmt.Sprintf("Standort-Node %s (%s) ist wieder erreichbar und synchronisiert.", recoveryNotify.NodeName, recoveryNotify.SiteLabel),
		})
	}
}

func (m *Manager) checkOfflineNodes(cfg config.ClusterConfig) {
	now := time.Now().UTC()
	var newlyOffline []NodeStatus

	m.mu.Lock()
	for _, n := range m.nodes {
		if n.Online && !n.LastSeen.IsZero() && now.Sub(n.LastSeen) > offlineThreshold {
			n.Online = false
			if !n.alertedOffline {
				n.alertedOffline = true
				newlyOffline = append(newlyOffline, *n)
			}
		}
	}
	m.mu.Unlock()

	if cfg.NotifyOnOffline && m.notifier != nil {
		for _, n := range newlyOffline {
			m.notifier.NotifyAsync(notify.Message{
				Event: notify.EventBackendDown,
				Level: notify.LevelError,
				Title: "Cluster-Standort offline",
				Body:  fmt.Sprintf("Standort-Node %s (%s) hat sich seit über 5 Minuten nicht mehr gemeldet.", n.NodeName, n.SiteLabel),
			})
		}
	}
}

func (m *Manager) recordSecondaryError(msg string) {
	m.mu.Lock()
	m.lastError = msg
	m.mu.Unlock()
}

func (m *Manager) appendHistory(ev SyncEvent) {
	m.mu.Lock()
	m.history = append([]SyncEvent{ev}, m.history...)
	if len(m.history) > historyLimit {
		m.history = m.history[:historyLimit]
	}
	m.mu.Unlock()
}

// RemoveNode deletes a tracked Secondary node entry from the Primary's live node table
// (e.g. after a site changed IP/address or was decommissioned).
func (m *Manager) RemoveNode(nodeID string) bool {
	id := strings.TrimSpace(nodeID)
	if id == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[id]; !ok {
		return false
	}
	delete(m.nodes, id)
	return true
}

// Status returns the live Cluster status, connected Secondary nodes, and sync history for the UI.
func (m *Manager) Status() StatusSnapshot {
	cfg := m.store.Snapshot().Cluster
	bundle := m.BuildBundle()

	m.mu.RLock()
	nodes := make([]NodeStatus, 0, len(m.nodes))
	for _, n := range m.nodes {
		cp := *n
		cp.InSync = cp.Online && cp.LastSyncedHash == bundle.Revision
		nodes = append(nodes, cp)
	}
	hist := append([]SyncEvent(nil), m.history...)
	lastSync := m.lastSyncAt
	lastRev := m.lastAppliedRev
	lastPrim := m.lastPrimary
	lastErr := m.lastError
	m.mu.RUnlock()

	sort.Slice(nodes, func(i, j int) bool {
		return strings.ToLower(nodes[i].NodeName) < strings.ToLower(nodes[j].NodeName)
	})

	m.mu.RLock()
	activeIPs := append([]string(nil), m.multiIPActiveIPs...)
	primPub := strings.TrimSpace(cfg.Failover.PrimaryPublicIP)
	if primPub == "" {
		primPub = m.primaryPublicIPv4
	}
	m.mu.RUnlock()

	return StatusSnapshot{
		Role:           cfg.Role,
		NodeID:         cfg.NodeID,
		NodeName:       cfg.NodeName,
		SiteLabel:      cfg.SiteLabel,
		Version:        AppVersion,
		Revision:       bundle.Revision,
		LastSyncAt:     lastSync,
		LastAppliedRev: lastRev,
		LastPrimary:    lastPrim,
		LastError:      lastErr,
		Failover: FailoverStatus{
			Enabled:             cfg.Failover.Enabled,
			Active:              m.isFailoverActive(),
			MultiIPActive:       cfg.Failover.MultiIPActive,
			ActiveIPs:           activeIPs,
			PrimaryPublicIP:     primPub,
			ConsecutiveFailures: m.getConsecutiveFailures(),
			ThresholdFailures:   cfg.Failover.ThresholdFailures,
			ActiveSince:         m.getFailoverSince(),
			LastIP:              m.getFailoverLastIP(),
			LastError:           m.getFailoverLastErr(),
		},
		Nodes:   nodes,
		History: hist,
	}
}

func (m *Manager) isFailoverActive() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.failoverActive
}

func (m *Manager) getConsecutiveFailures() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.consecutiveFailures
}

func (m *Manager) getFailoverSince() *time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.failoverSince
}

func (m *Manager) getFailoverLastIP() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.failoverLastIP
}

func (m *Manager) getFailoverLastErr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.failoverLastErr
}

// ClusterDailyHistory combines this node's N-day history with all reporting Secondary nodes on a Primary.
func (m *Manager) ClusterDailyHistory(days int) (querylog.HistorySnapshot, []SiteStatsSummary) {
	cfg := m.store.Snapshot().Cluster
	m.mu.RLock()
	ql := m.querylog
	var peerSources [][]querylog.DailyBucket
	sites := make([]SiteStatsSummary, 0, len(m.nodes)+1)
	if ql != nil {
		localBuckets := ql.ExportDailyBuckets(days)
		peerSources = append(peerSources, localBuckets)
		localSnap := querylog.MergeDailyHistories(days, [][]querylog.DailyBucket{localBuckets})
		sites = append(sites, SiteStatsSummary{
			NodeID:     cfg.NodeID,
			NodeName:   cfg.NodeName,
			SiteLabel:  cfg.SiteLabel,
			Role:       cfg.Role,
			Online:     true,
			Total:      localSnap.Total,
			Blocked:    localSnap.Blocked,
			BlockRatio: localSnap.BlockRatio,
		})
	}
	for _, n := range m.nodes {
		bCopy := append([]querylog.DailyBucket(nil), n.dailyBuckets...)
		if len(bCopy) > 0 {
			peerSources = append(peerSources, bCopy)
		}
		peerSnap := querylog.MergeDailyHistories(days, [][]querylog.DailyBucket{bCopy})
		sites = append(sites, SiteStatsSummary{
			NodeID:     n.NodeID,
			NodeName:   n.NodeName,
			SiteLabel:  n.SiteLabel,
			Role:       config.ClusterRoleSecondary,
			Online:     n.Online,
			Total:      peerSnap.Total,
			Blocked:    peerSnap.Blocked,
			BlockRatio: peerSnap.BlockRatio,
		})
	}
	m.mu.RUnlock()

	if len(sites) > 2 {
		sort.Slice(sites[1:], func(i, j int) bool {
			return strings.ToLower(sites[i+1].NodeName) < strings.ToLower(sites[j+1].NodeName)
		})
	}
	return querylog.MergeDailyHistories(days, peerSources), sites
}

func newClusterHTTPClient(insecure bool) *http.Client {
	return &http.Client{
		Timeout: clusterHTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: insecure,
			},
		},
	}
}

func extractRemoteIP(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return h
	}
	return strings.TrimSpace(remoteAddr)
}

func formatPeerLabel(name, site, fallback string) string {
	n := strings.TrimSpace(name)
	if n == "" {
		n = fallback
	}
	if s := strings.TrimSpace(site); s != "" {
		return n + " (" + s + ")"
	}
	return n
}
