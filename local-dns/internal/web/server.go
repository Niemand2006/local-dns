package web

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"local-dns/internal/applog"
	"local-dns/internal/blocklist"
	"local-dns/internal/cluster"
	"local-dns/internal/config"
	"local-dns/internal/license"
	"local-dns/internal/devices"
	"local-dns/internal/dnsserver"
	"local-dns/internal/dyndns"
	"local-dns/internal/fritzbox"
	"local-dns/internal/hetznerdns"
	"local-dns/internal/mikrotik"
	"local-dns/internal/mqtt"
	"local-dns/internal/notify"
	"local-dns/internal/proxy"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
	"local-dns/internal/updater"
	"local-dns/internal/uptime"
)

//go:embed static/*
var staticFiles embed.FS

// Server serves the embedded web dashboard, JSON management API, and optional Reverse Proxy over HTTP/HTTPS.
type Server struct {
	webMu      sync.Mutex
	httpServer *http.Server
	handler    http.Handler
	webAddr    string
	onRestart  func()
	store      *config.Store
	blocklist  *blocklist.Manager
	devices    *devices.Manager
	dns        *dnsserver.Server
	tlsMgr      *tlsmanager.Manager
	proxy       *proxy.Router
	notifier    *notify.Manager
	dyndns      *dyndns.Updater
	hetznerDNS  *hetznerdns.Client
	mikrotik    *mikrotik.Manager
	fritzbox    *fritzbox.Manager
	cluster     *cluster.Manager
	querylog    *querylog.Log
	appLog      *applog.Buffer
	backupMgr   *config.BackupManager
	updater     *updater.Manager
	uptimeMgr   *uptime.Monitor
	mqttMgr     *mqtt.Manager
	auth        *authManager
	audit       *configAuditTracker
	setupTokens *setupTokenStore

	tlsMu            sync.Mutex
	httpsServer      *http.Server
	redirectServer   *http.Server
	httpsRunning     bool
	proxyHTTPRunning bool
	httpsError       string

	sseMu     sync.Mutex
	sseStopCh chan struct{}
	ssePerIP  map[string]int

	healthDNSMu  sync.Mutex
	healthDNSAt  time.Time
	healthDNSLat time.Duration
	healthDNSErr error
}

// New creates a new HTTP/HTTPS server listening on addr.
func New(addr string, store *config.Store, bl *blocklist.Manager, dev *devices.Manager, dnsSrv *dnsserver.Server, tlsMgr *tlsmanager.Manager, proxyRouter *proxy.Router, notifier *notify.Manager, ql *querylog.Log) (*Server, error) {
	s := &Server{
		webAddr:   addr,
		store:     store,
		blocklist: bl,
		devices:   dev,
		dns:       dnsSrv,
		tlsMgr:    tlsMgr,
		proxy:       proxyRouter,
		notifier:    notifier,
		querylog:    ql,
		auth:        newAuthManager(),
		audit:       newConfigAuditTracker(store.Snapshot()),
		setupTokens: newSetupTokenStore(),
		hetznerDNS:  hetznerdns.NewClient(),
		sseStopCh:   make(chan struct{}),
		ssePerIP:    make(map[string]int),
	}
	if dnsSrv != nil && proxyRouter != nil {
		dnsSrv.SetSuspiciousCallback(proxyRouter.RecordSuspicious)
	}
	store.AddOnChange(func() {
		if s.audit != nil {
			s.audit.Record(store.Snapshot())
		}
	})

	mux := http.NewServeMux()

	// Authentication, Session management & Scoped API Tokens
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("PUT /api/auth/password", s.handleUpdateAuthPassword)
	mux.HandleFunc("GET /api/auth/tokens", s.handleListAPITokens)
	mux.HandleFunc("POST /api/auth/tokens", s.handleCreateAPIToken)
	mux.HandleFunc("DELETE /api/auth/tokens/{id}", s.handleDeleteAPIToken)
	mux.HandleFunc("GET /api/auth/users", s.handleListUsers)
	mux.HandleFunc("POST /api/auth/users", s.handleUpsertUser)
	mux.HandleFunc("DELETE /api/auth/users/{username}", s.handleDeleteUser)
	mux.HandleFunc("GET /api/recorder/blocked", s.handleGetRecorderBlocked)
	mux.HandleFunc("POST /api/recorder/whitelist", s.handleRecorderWhitelist)
	mux.HandleFunc("GET /api/debug/rule", s.handleDebugRule)
	mux.HandleFunc("GET /api/stats/heatmap", s.handleGetHeatmap)
	mux.HandleFunc("GET /api/audit", s.handleGetAuditLog)
	mux.HandleFunc("GET /api/clients/diagnose", s.handleDiagnoseClient)

	// Overview, global toggle, timed pause & cache
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/stats/history", s.handleGetStatsHistory)
	mux.HandleFunc("GET /api/stats/export.csv", s.handleExportStatsCSV)
	mux.HandleFunc("POST /api/blocking/toggle", s.handleBlockingToggle)
	mux.HandleFunc("POST /api/blocking/pause", s.handleBlockingPause)
	mux.HandleFunc("POST /api/test-domain", s.handleTestDomain)
	mux.HandleFunc("POST /api/cache/clear", s.handleClearCache)

	// Services, Groups & MAC Devices
	mux.HandleFunc("GET /api/services", s.handleGetServices)
	mux.HandleFunc("GET /api/groups", s.handleGetGroups)
	mux.HandleFunc("GET /api/groups/budgets", s.handleGetGroupBudgets)
	mux.HandleFunc("POST /api/groups", s.handleCreateGroup)
	mux.HandleFunc("PUT /api/groups/{id}", s.handleUpdateGroup)
	mux.HandleFunc("DELETE /api/groups/{id}", s.handleDeleteGroup)
	mux.HandleFunc("POST /api/groups/{id}/pause", s.handlePauseGroup)
	mux.HandleFunc("PUT /api/groups/{id}/budgets", s.handleSaveGroupBudgets)
	mux.HandleFunc("POST /api/groups/{id}/budgets/{budgetId}/bonus", s.handleGroupBudgetBonus)
	mux.HandleFunc("POST /api/groups/{id}/budgets/{budgetId}/reset", s.handleGroupBudgetReset)
	mux.HandleFunc("POST /api/groups/{id}/devices", s.handleAddDeviceToGroup)
	mux.HandleFunc("POST /api/groups/{id}/focus", s.handleSetGroupFocus)
	mux.HandleFunc("DELETE /api/groups/{id}/devices/{mac}", s.handleRemoveDeviceFromGroup)
	mux.HandleFunc("GET /api/devices", s.handleGetDevices)
	mux.HandleFunc("POST /api/devices", s.handleUpsertDevice)
	mux.HandleFunc("DELETE /api/devices/{mac}", s.handleDeleteDevice)
	mux.HandleFunc("POST /api/devices/scan", s.handleScanDevices)

	// Query log, live SSE stream & per-client detail stats
	mux.HandleFunc("GET /api/queries", s.handleGetQueries)
	mux.HandleFunc("GET /api/queries/stream", s.handleQueryStream)
	mux.HandleFunc("DELETE /api/queries", s.handleClearQueries)
	mux.HandleFunc("GET /api/clients/stats", s.handleGetClientStats)

	// Blocklists
	mux.HandleFunc("GET /api/blocklists", s.handleGetBlocklists)
	mux.HandleFunc("POST /api/blocklists", s.handleAddBlocklist)
	mux.HandleFunc("POST /api/blocklists/refresh-all", s.handleRefreshAllBlocklists)
	mux.HandleFunc("POST /api/blocklists/{id}/toggle", s.handleToggleBlocklist)
	mux.HandleFunc("POST /api/blocklists/{id}/refresh", s.handleRefreshBlocklist)
	mux.HandleFunc("DELETE /api/blocklists/{id}", s.handleDeleteBlocklist)

	// Whitelist, custom blacklist, regex rules & temporary allows
	mux.HandleFunc("GET /api/domains", s.handleGetDomains)
	mux.HandleFunc("POST /api/whitelist", s.handleAddWhitelist)
	mux.HandleFunc("DELETE /api/whitelist", s.handleRemoveWhitelist)
	mux.HandleFunc("POST /api/blacklist", s.handleAddBlacklist)
	mux.HandleFunc("DELETE /api/blacklist", s.handleRemoveBlacklist)
	mux.HandleFunc("POST /api/regex-blacklist", s.handleAddRegexBlacklist)
	mux.HandleFunc("DELETE /api/regex-blacklist", s.handleRemoveRegexBlacklist)
	mux.HandleFunc("GET /api/temp-allows", s.handleGetTempAllows)
	mux.HandleFunc("POST /api/temp-allows", s.handleCreateTempAllow)
	mux.HandleFunc("DELETE /api/temp-allows/{id}", s.handleDeleteTempAllow)

	// Local DNS records & Conditional Forwarding
	mux.HandleFunc("GET /api/local-records", s.handleGetLocalRecords)
	mux.HandleFunc("POST /api/local-records", s.handleUpsertLocalRecord)
	mux.HandleFunc("DELETE /api/local-records", s.handleDeleteLocalRecord)
	mux.HandleFunc("GET /api/conditional-forwards", s.handleGetConditionalForwards)
	mux.HandleFunc("POST /api/conditional-forwards", s.handleUpsertConditionalForward)
	mux.HandleFunc("DELETE /api/conditional-forwards", s.handleDeleteConditionalForward)

	// IP Firewall, GeoIP & Auto-Ban Guard (protects DoH :443, DoT :853, QR-Setup & HTTPS)
	mux.HandleFunc("GET /api/proxy/guard", s.handleGetProxyGuard)
	mux.HandleFunc("PUT /api/proxy/guard/settings", s.handleUpdateProxyGuardSettings)
	mux.HandleFunc("POST /api/proxy/geoip/refresh", s.handleRefreshGeoIP)
	mux.HandleFunc("POST /api/proxy/geoip/test", s.handleTestGeoIP)
	mux.HandleFunc("DELETE /api/proxy/bans/{ip}", s.handleUnbanProxyIP)
	mux.HandleFunc("DELETE /api/proxy/bans", s.handleClearProxyBans)
	mux.HandleFunc("GET /api/proxy/ipblock", s.handleGetIPBlock)
	mux.HandleFunc("PUT /api/proxy/ipblock/settings", s.handleUpdateIPBlockSettings)
	mux.HandleFunc("POST /api/proxy/ipblock/lists", s.handleAddIPBlocklist)
	mux.HandleFunc("POST /api/proxy/ipblock/lists/refresh-all", s.handleRefreshAllIPBlocklists)
	mux.HandleFunc("POST /api/proxy/ipblock/lists/{id}/toggle", s.handleToggleIPBlocklist)
	mux.HandleFunc("POST /api/proxy/ipblock/lists/{id}/refresh", s.handleRefreshIPBlocklist)
	mux.HandleFunc("DELETE /api/proxy/ipblock/lists/{id}", s.handleDeleteIPBlocklist)
	mux.HandleFunc("POST /api/proxy/ipblock/manual", s.handleAddManualIP)
	mux.HandleFunc("DELETE /api/proxy/ipblock/manual", s.handleRemoveManualIP)
	mux.HandleFunc("POST /api/proxy/ipblock/test", s.handleTestIPBlock)

	// Settings, Ports, System Restart, TLS / Let's Encrypt, Notifications & Backup
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handleUpdateSettings)
	mux.HandleFunc("PUT /api/settings/ports", s.handleUpdatePorts)
	mux.HandleFunc("POST /api/system/restart", s.handleSystemRestart)
	mux.HandleFunc("GET /api/tls", s.handleGetTLS)
	mux.HandleFunc("PUT /api/tls", s.handleUpdateTLS)
	mux.HandleFunc("POST /api/tls/obtain", s.handleObtainTLS)
	mux.HandleFunc("GET /api/tls/certificates", s.handleGetTLSCertificates)
	mux.HandleFunc("POST /api/tls/certificates", s.handleUpsertTLSCertificate)
	mux.HandleFunc("DELETE /api/tls/certificates/{id}", s.handleDeleteTLSCertificate)
	mux.HandleFunc("POST /api/tls/certificates/{id}/obtain", s.handleObtainTLSCertificate)
	mux.HandleFunc("POST /api/tls/certificates/{id}/default", s.handleSetDefaultTLSCertificate)
	mux.HandleFunc("GET /api/tls/deploy", s.handleGetTLSDeploy)
	mux.HandleFunc("POST /api/tls/deploy/targets", s.handleUpsertTLSDeployTarget)
	mux.HandleFunc("DELETE /api/tls/deploy/targets/{id}", s.handleDeleteTLSDeployTarget)
	mux.HandleFunc("POST /api/tls/deploy/targets/{id}/run", s.handleRunTLSDeployTarget)
	mux.HandleFunc("POST /api/tls/deploy/targets/{id}/verify", s.handleVerifyTLSDeployTarget)
	mux.HandleFunc("GET /api/license", s.handleGetLicense)
	mux.HandleFunc("PUT /api/license", s.handleSetLicense)
	mux.HandleFunc("DELETE /api/license", s.handleDeleteLicense)
	mux.HandleFunc("GET /api/threats", s.handleGetThreats)
	mux.HandleFunc("DELETE /api/threats", s.handleClearThreats)
	mux.HandleFunc("GET /api/uptime", s.handleGetUptime)
	mux.HandleFunc("POST /api/uptime", s.handleUpsertUptime)
	mux.HandleFunc("DELETE /api/uptime/{id}", s.handleDeleteUptime)
	mux.HandleFunc("POST /api/uptime/wol", s.handleSendWoL)
	mux.HandleFunc("POST /api/reports/weekly/preview", s.handleWeeklyReportPreview)
	mux.HandleFunc("GET /blocked", s.handleBlockPage)
	mux.HandleFunc("GET /parent", s.handleParentPortal)
	mux.HandleFunc("GET /vouchers/print", s.handlePrintVouchers)
	mux.HandleFunc("GET /api/health/watchdog", s.handleHealthWatchdog)
	mux.HandleFunc("GET /health/dns", s.handleHealthDNS)
	mux.HandleFunc("GET /blocked.webmanifest", s.handleBlockedManifest)
	mux.HandleFunc("POST /api/groups/{id}/schedule-override", s.handleSetScheduleOverride)
	mux.HandleFunc("GET /api/device-profiles", s.handleGetDeviceProfiles)
	mux.HandleFunc("POST /api/devices/apply-profile", s.handleApplyDeviceProfile)
	mux.HandleFunc("GET /blockpage-ca.crt", s.handleDownloadBlockpageCA)
	mux.HandleFunc("GET /api/blockpage/ca", s.handleGetBlockpageCA)
	mux.HandleFunc("PUT /api/blockpage/ca", s.handleSetBlockpageCA)
	mux.HandleFunc("PUT /api/blockpage/branding", s.handleSetBlockpageBranding)
	mux.HandleFunc("POST /api/blockpage/ca/regenerate", s.handleRegenerateBlockpageCA)
	mux.HandleFunc("POST /api/unlock/request", s.handleRequestUnlock)
	mux.HandleFunc("GET /api/unlock/status", s.handleUnlockStatus)
	mux.HandleFunc("GET /api/unlock/pending", s.handleGetPendingUnlocks)
	mux.HandleFunc("POST /api/unlock/pending/{id}/decide", s.handleDecidePendingUnlock)
	mux.HandleFunc("POST /api/unlock/pin", s.handlePinUnlock)
	mux.HandleFunc("POST /api/groups/{id}/timeout", s.handleSetGroupTimeout)
	mux.HandleFunc("GET /api/vouchers", s.handleGetVouchers)
	mux.HandleFunc("POST /api/vouchers", s.handleCreateVoucher)
	mux.HandleFunc("DELETE /api/vouchers/{code}", s.handleDeleteVoucher)
	mux.HandleFunc("POST /api/vouchers/redeem", s.handleRedeemVoucher)
	mux.HandleFunc("POST /api/groups/{id}/bank", s.handleUpdateGroupBank)
	mux.HandleFunc("GET /api/groups/{id}/bank/history", s.handleGetGroupBankHistory)
	mux.HandleFunc("POST /api/bank/redeem", s.handleRedeemBank)
	mux.HandleFunc("GET /api/devices/unknown", s.handleGetUnknownDevices)
	mux.HandleFunc("POST /api/devices/unknown/dismiss", s.handleDismissUnknownDevice)
	mux.HandleFunc("GET /api/services/custom", s.handleGetCustomServices)
	mux.HandleFunc("POST /api/services/custom", s.handleUpsertCustomService)
	mux.HandleFunc("DELETE /api/services/custom/{id}", s.handleDeleteCustomService)
	mux.HandleFunc("GET /api/onboarding/status", s.handleGetOnboardingStatus)
	mux.HandleFunc("POST /api/onboarding/apply", s.handleApplyOnboarding)
	mux.HandleFunc("GET /api/chores", s.handleGetChores)
	mux.HandleFunc("POST /api/chores", s.handleUpsertChore)
	mux.HandleFunc("DELETE /api/chores/{id}", s.handleDeleteChore)
	mux.HandleFunc("POST /api/chores/presets", s.handleSeedChorePresets)
	mux.HandleFunc("POST /api/chores/claim", s.handleClaimChore)
	mux.HandleFunc("POST /api/chores/claims/{id}/decide", s.handleDecideChoreClaim)
	mux.HandleFunc("GET /api/fritzbox", s.handleGetFritzBox)
	mux.HandleFunc("PUT /api/fritzbox", s.handleUpdateFritzBox)
	mux.HandleFunc("POST /api/fritzbox/sync", s.handleSyncFritzBoxNow)
	mux.HandleFunc("POST /api/fritzbox/wan-access", s.handleFritzBoxWANAccess)
	mux.HandleFunc("GET /api/vouchers/templates", s.handleGetVoucherTemplates)
	mux.HandleFunc("POST /api/vouchers/templates", s.handleCreateVoucherTemplate)
	mux.HandleFunc("DELETE /api/vouchers/templates/{id}", s.handleDeleteVoucherTemplate)
	mux.HandleFunc("POST /api/vouchers/templates/{id}/issue", s.handleIssueVoucherTemplateBatch)
	mux.HandleFunc("GET /api/holiday-mode", s.handleGetHolidayMode)
	mux.HandleFunc("PUT /api/holiday-mode", s.handleSetHolidayMode)
	mux.HandleFunc("GET /api/reports/family", s.handleGetFamilyReport)
	mux.HandleFunc("POST /api/reports/family/send", s.handleSendFamilyReport)
	mux.HandleFunc("GET /api/groups/{id}/export", s.handleExportGroup)
	mux.HandleFunc("POST /api/groups/import", s.handleImportGroup)
	mux.HandleFunc("GET /api/security/bypass-alerts", s.handleGetBypassAlerts)
	mux.HandleFunc("POST /api/unlock/direct", s.handleDirectUnlock)
	mux.HandleFunc("GET /unlock/approve", s.handleApproveUnlockPage)
	mux.HandleFunc("POST /unlock/approve", s.handleApproveUnlock)
	mux.HandleFunc("GET /api/tls/rate-limit", s.handleGetTLSRateLimit)
	mux.HandleFunc("GET /api/cache/entries", s.handleGetCacheEntries)
	mux.HandleFunc("DELETE /api/cache/entries", s.handleDeleteCacheDomain)
	mux.HandleFunc("GET /api/auth/totp", s.handleGetTOTP)
	mux.HandleFunc("POST /api/auth/totp/setup", s.handleSetupTOTP)
	mux.HandleFunc("POST /api/auth/totp/enable", s.handleEnableTOTP)
	mux.HandleFunc("POST /api/auth/totp/disable", s.handleDisableTOTP)
	mux.HandleFunc("POST /api/mikrotik/write-back-all", s.handleMikroTikWriteBackAll)
	mux.HandleFunc("POST /api/tls/deploy/targets/{id}/test", s.handleTestTLSDeployTarget)
	mux.HandleFunc("GET /api/tls/deploy/targets/{id}/history", s.handleGetTLSDeployHistory)
	mux.HandleFunc("POST /api/tls/export/p12", s.handleExportTLSP12)
	mux.HandleFunc("GET /api/mqtt", s.handleGetMQTT)
	mux.HandleFunc("PUT /api/mqtt", s.handleUpdateMQTT)
	mux.HandleFunc("POST /api/mqtt/test", s.handleTestMQTT)
	mux.HandleFunc("GET /api/notify", s.handleGetNotify)
	mux.HandleFunc("PUT /api/notify", s.handleUpdateNotify)
	mux.HandleFunc("POST /api/notify/test", s.handleTestNotify)
	mux.HandleFunc("GET /api/backup/export", s.handleBackupExport)
	mux.HandleFunc("POST /api/backup/import", s.handleBackupImport)
	mux.HandleFunc("GET /api/backups", s.handleGetBackups)
	mux.HandleFunc("GET /api/backups/diff", s.handleBackupDiff)
	mux.HandleFunc("PUT /api/backups/config", s.handleUpdateBackupConfig)
	mux.HandleFunc("POST /api/backups/run", s.handleRunBackupNow)
	mux.HandleFunc("GET /api/backups/{name}/download", s.handleDownloadBackupSnapshot)
	mux.HandleFunc("POST /api/backups/{name}/restore", s.handleRestoreBackupSnapshot)
	mux.HandleFunc("DELETE /api/backups/{name}", s.handleDeleteBackupSnapshot)

	// Remote DNS (DoT / DoH for Android & iOS) & Built-in DynDNS
	mux.HandleFunc("GET /api/remote-dns", s.handleGetRemoteDNS)
	mux.HandleFunc("PUT /api/remote-dns/settings", s.handleUpdateRemoteDNSSettings)
	mux.HandleFunc("POST /api/remote-dns/clients", s.handleUpsertRemoteDNSClient)
	mux.HandleFunc("POST /api/remote-dns/clients/{id}/toggle", s.handleToggleRemoteDNSClient)
	mux.HandleFunc("POST /api/remote-dns/clients/{id}/rotate", s.handleRotateRemoteDNSClientToken)
	mux.HandleFunc("DELETE /api/remote-dns/clients/{id}", s.handleDeleteRemoteDNSClient)
	mux.HandleFunc("GET /api/remote-dns/clients/{id}/qr", s.handleGetRemoteDNSClientQR)
	mux.HandleFunc("GET /api/remote-dns/clients/{id}/mobileconfig", s.handleDownloadMobileConfig)
	mux.HandleFunc("GET /api/dyndns", s.handleGetDynDNS)
	mux.HandleFunc("PUT /api/dyndns", s.handleUpdateDynDNS)
	mux.HandleFunc("POST /api/dyndns/run", s.handleRunDynDNSNow)

	// Multi-Site Cluster Sync (HMAC-signed peer endpoints + Admin UI management)
	mux.HandleFunc("GET /api/cluster/sync", s.handleClusterSyncPull)
	mux.HandleFunc("POST /api/cluster/push", s.handleClusterSyncPush)
	mux.HandleFunc("POST /api/cluster/update", s.handleClusterRemoteUpdate)
	mux.HandleFunc("GET /api/cluster", s.handleGetCluster)
	mux.HandleFunc("PUT /api/cluster", s.handleUpdateCluster)
	mux.HandleFunc("POST /api/cluster/secret", s.handleGenerateClusterSecret)
	mux.HandleFunc("POST /api/cluster/sync-now", s.handleClusterSyncNow)
	mux.HandleFunc("POST /api/cluster/update-peers", s.handleClusterUpdatePeers)
	mux.HandleFunc("POST /api/cluster/failover/trigger", s.handleTriggerClusterFailover)
	mux.HandleFunc("POST /api/cluster/failover/reconcile", s.handleClusterReconcileMultiIP)
	mux.HandleFunc("POST /api/cluster/peers", s.handleUpsertClusterPeer)
	mux.HandleFunc("DELETE /api/cluster/peers/{id}", s.handleDeleteClusterPeer)
	mux.HandleFunc("DELETE /api/cluster/nodes/{id}", s.handleDeleteClusterNode)

	// Diagnose-Center (dig-style DNS lookup, upstream latency monitor & external 443/853 reachability check)
	mux.HandleFunc("GET /api/diagnostics/upstreams", s.handleGetUpstreamStats)
	mux.HandleFunc("POST /api/diagnostics/upstreams/probe", s.handleProbeUpstreams)
	mux.HandleFunc("POST /api/diagnostics/dns", s.handleDiagnosticDNS)
	mux.HandleFunc("POST /api/diagnostics/reachability", s.handleDiagnosticReachability)

	// System-Log (live in-memory application log viewer & .log download)
	mux.HandleFunc("GET /api/logs", s.handleGetSystemLogs)
	mux.HandleFunc("GET /api/logs/download", s.handleDownloadSystemLogs)
	mux.HandleFunc("POST /api/logs/clear", s.handleClearSystemLogs)

	// GitHub Releases Auto-Updater (status, config, check & 1-click systemd install trigger)
	mux.HandleFunc("GET /api/updater", s.handleGetUpdater)
	mux.HandleFunc("PUT /api/updater", s.handleUpdateUpdaterConfig)
	mux.HandleFunc("POST /api/updater/check", s.handleCheckUpdaterNow)
	mux.HandleFunc("POST /api/updater/install", s.handleInstallUpdateNow)
	mux.HandleFunc("POST /api/updater/rollback", s.handleRollbackUpdate)

	// Hetzner DNS Manager API (zones & records CRUD for Hetzner Cloud Console & Legacy DNS)
	mux.HandleFunc("GET /api/hetzner-dns/config", s.handleGetHetznerDNSConfig)
	mux.HandleFunc("PUT /api/hetzner-dns/config", s.handleUpdateHetznerDNSConfig)
	mux.HandleFunc("GET /api/hetzner-dns/zones", s.handleListHetznerZones)
	mux.HandleFunc("GET /api/hetzner-dns/zones/{zone}/records", s.handleListHetznerRecords)
	mux.HandleFunc("POST /api/hetzner-dns/zones/{zone}/records", s.handleUpsertHetznerRecord)
	mux.HandleFunc("DELETE /api/hetzner-dns/zones/{zone}/records", s.handleDeleteHetznerRecord)

	// MikroTik RouterOS v7 DHCP & DNS Sync API
	mux.HandleFunc("GET /api/mikrotik", s.handleGetMikroTik)
	mux.HandleFunc("PUT /api/mikrotik", s.handleUpdateMikroTik)
	mux.HandleFunc("POST /api/mikrotik/sync", s.handleSyncMikroTikNow)
	mux.HandleFunc("POST /api/mikrotik/write-comment", s.handleWriteMikroTikComment)

	// Token-protected DoH endpoint (RFC 8484) & short-lived mobile QR setup page
	dohHandler := func(w http.ResponseWriter, r *http.Request) {
		if s.proxy != nil && s.proxy.CheckAndBlock(w, r) {
			return
		}
		if s.dns == nil {
			http.NotFound(w, r)
			return
		}
		s.dns.ServeDoH(w, r, r.PathValue("token"))
	}
	mux.HandleFunc("GET /dns-query/{token}", dohHandler)
	mux.HandleFunc("POST /dns-query/{token}", dohHandler)
	mux.HandleFunc("GET /setup/", s.handlePublicMobileSetup)

	// Embedded static frontend
	subFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return nil, fmt.Errorf("embed static fs: %w", err)
	}
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("GET /", fileServer)

	protectedHandler := s.securityMiddleware(mux)
	s.handler = protectedHandler
	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           protectedHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	return s, nil
}

// SetRestartFunc registers a callback used by POST /api/system/restart to trigger a full process restart
// (e.g. clean shutdown so systemd restarts the unit immediately).
func (s *Server) SetRestartFunc(fn func()) {
	s.webMu.Lock()
	s.onRestart = fn
	s.webMu.Unlock()
}

// SetDynDNS attaches the built-in DynDNS updater.
func (s *Server) SetDynDNS(u *dyndns.Updater) {
	s.dyndns = u
}

// Start binds the primary HTTP admin listener synchronously and starts serving requests in the background.
func (s *Server) Start() error {
	s.webMu.Lock()
	addr := s.webAddr
	srv := s.httpServer
	s.webMu.Unlock()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("Webinterface-Port %s konnte nicht gebunden werden: %w", addr, err)
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[web] HTTP-Admin-Server Fehler auf %s: %v", addr, err)
		}
	}()
	return nil
}

// RebindWeb binds a new HTTP admin server on newAddr and starts serving on it.
// The caller is responsible for gracefully shutting down the returned oldServer after sending any pending response.
func (s *Server) RebindWeb(newAddr string) (*http.Server, error) {
	s.webMu.Lock()
	defer s.webMu.Unlock()

	if newAddr == s.webAddr {
		return nil, nil
	}

	ln, err := net.Listen("tcp", newAddr)
	if err != nil {
		return nil, fmt.Errorf("neuer Webinterface-Port %s konnte nicht gebunden werden: %w", newAddr, err)
	}

	nextSrv := &http.Server{
		Addr:              newAddr,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	oldSrv := s.httpServer
	oldAddr := s.webAddr
	s.httpServer = nextSrv
	s.webAddr = newAddr

	go func() {
		if err := nextSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[web] HTTP-Admin-Server Fehler auf %s: %v", newAddr, err)
		}
	}()
	log.Printf("[web] Admin-Webinterface erfolgreich von %s auf %s umgestellt.", oldAddr, newAddr)
	return oldSrv, nil
}

// ListenAndServe starts the primary HTTP server synchronously.
func (s *Server) ListenAndServe() error {
	s.webMu.Lock()
	srv := s.httpServer
	s.webMu.Unlock()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// tlsErrorFilterWriter suppresses benign TLS handshake rejections caused by clients
// without the local Blockpage-CA or browsers aborting blocked HTTPS requests.
type tlsErrorFilterWriter struct {
	out *log.Logger
}

func (w tlsErrorFilterWriter) Write(p []byte) (int, error) {
	msg := string(p)
	if strings.Contains(msg, "http: TLS handshake error") {
		for _, benign := range []string{
			"unknown certificate",
			"bad certificate",
			"certificate unknown",
			"EOF",
			"connection reset by peer",
			"broken pipe",
			"use of closed network connection",
		} {
			if strings.Contains(msg, benign) {
				return len(p), nil
			}
		}
	}
	target := w.out
	if target == nil {
		target = log.Default()
	}
	_ = target.Output(2, strings.TrimSpace(msg))
	return len(p), nil
}

func newFilteredHTTPSErrorLogger(out *log.Logger) *log.Logger {
	return log.New(tlsErrorFilterWriter{out: out}, "", 0)
}

// ApplyTLS starts, reloads, or stops the HTTPS listener and shared HTTP (:80) listener
// for Reverse Proxy, ACME HTTP-01 challenges, and HTTP->HTTPS redirects.
func (s *Server) ApplyTLS(ctx context.Context) error {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()

	s.stopTLSServersLocked()
	if s.tlsMgr != nil {
		s.tlsMgr.Reload()
	}
	if s.proxy != nil {
		s.proxy.Rebuild()
	}

	fullCfg := s.store.Snapshot()
	cfg := fullCfg.TLS

	var httpsSrv *http.Server
	var httpsLn net.Listener
	var tlsCfg *tls.Config

	needBlockPageHTTPS := fullCfg.BlockMode == config.BlockModePage && fullCfg.BlockPageHTTPSCA && s.tlsMgr != nil
	if (cfg.Enabled || needBlockPageHTTPS) && s.tlsMgr != nil {
		httpsAddr := strings.TrimSpace(cfg.HTTPSAddr)
		if httpsAddr == "" {
			httpsAddr = ":443"
		}
		var err error
		httpsLn, err = net.Listen("tcp", httpsAddr)
		if err != nil {
			s.httpsRunning = false
			s.proxyHTTPRunning = false
			s.httpsError = fmt.Sprintf("HTTPS-Port %s konnte nicht gebunden werden: %v", httpsAddr, err)
			return errors.New(s.httpsError)
		}

		tlsCfg = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: s.tlsMgr.GetCertificate,
		}
		httpsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Token-authenticated DoH (/dns-query/<token>) and short-lived mobile QR setup (/setup/<token>)
			// run directly over HTTPS port 443 protected by IPv64/GeoIP/Auto-Ban firewall.
			if strings.HasPrefix(r.URL.Path, "/dns-query/") {
				if s.proxy != nil && s.proxy.CheckAndBlock(w, r) {
					return
				}
				if s.dns != nil {
					tok := strings.Trim(strings.TrimPrefix(r.URL.Path, "/dns-query/"), "/")
					s.dns.ServeDoH(w, r, tok)
					return
				}
				http.NotFound(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/setup/") || r.URL.Path == "/setup.js" || r.URL.Path == "/api/cluster/sync" || r.URL.Path == "/api/cluster/push" {
				if s.proxy != nil && s.proxy.CheckAndBlock(w, r) {
					return
				}
				s.handler.ServeHTTP(w, r)
				return
			}
			if s.proxy != nil && s.proxy.CheckAndBlock(w, r) {
				return
			}
			if isEffectiveClientPrivate(r) {
				if s.maybeRedirectBlockedHost(w, r) {
					return
				}
				if r.URL.Path == "/blocked" || r.URL.Path == "/blocked.webmanifest" || r.URL.Path == "/icon-192.png" || r.URL.Path == "/icon-512.png" || r.URL.Path == "/unlock/approve" || r.URL.Path == "/api/unlock/request" || r.URL.Path == "/api/unlock/status" || r.URL.Path == "/api/unlock/pin" || r.URL.Path == "/api/vouchers/redeem" || r.URL.Path == "/api/bank/redeem" || r.URL.Path == "/blockpage-ca.crt" {
					s.handler.ServeHTTP(w, r)
					return
				}
			}
			if !s.canServeAdminOnPublicPort(r, cfg.Domain) {
				http.NotFound(w, r)
				return
			}
			s.handler.ServeHTTP(w, r)
		})
		httpsSrv = &http.Server{
			Addr:              httpsAddr,
			Handler:           httpsHandler,
			TLSConfig:         tlsCfg,
			ErrorLog:          newFilteredHTTPSErrorLogger(nil),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
	}

	// Determine whether a shared HTTP listener (typically :80) is needed for HTTP-01 or HTTP->HTTPS redirect.
	hasManagedHTTP01 := false
	for _, mc := range cfg.Certificates {
		if mc.Mode == config.TLSModeHTTP01 {
			hasManagedHTTP01 = true
			break
		}
	}
	needTLSHTTP := cfg.Enabled && s.tlsMgr != nil && (cfg.Mode == config.TLSModeHTTP01 || hasManagedHTTP01 || cfg.RedirectHTTP)

	httpAddr := cfg.HTTPAddr
	if httpAddr == "" {
		httpAddr = ":80"
	}

	s.webMu.Lock()
	curWebAddr := s.webAddr
	s.webMu.Unlock()

	var redirSrv *http.Server
	var redirLn net.Listener
	if needTLSHTTP && httpAddr != curWebAddr {
		var err error
		redirLn, err = net.Listen("tcp", httpAddr)
		if err != nil {
			if httpsLn != nil {
				_ = httpsLn.Close()
			}
			s.httpsRunning = false
			s.proxyHTTPRunning = false
			s.httpsError = fmt.Sprintf("HTTP-Port %s (für Redirect/HTTP-01) konnte nicht gebunden werden: %v", httpAddr, err)
			return errors.New(s.httpsError)
		}

		httpsAvailable := httpsSrv != nil
		redirectFallback := makeHTTPSRedirectHandler(cfg.HTTPSAddr, cfg.Domain)

		baseHTTPHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.proxy != nil && s.proxy.CheckAndBlock(w, r) {
				return
			}
			if isEffectiveClientPrivate(r) && s.maybeRedirectBlockedHost(w, r) {
				return
			}
			// Public port :80 must NEVER serve the Admin UI/API in cleartext HTTP.
			// Only ACME HTTP-01 challenges (handled by wrapper) and HTTPS redirects are permitted.
			if cfg.Enabled && cfg.RedirectHTTP && httpsAvailable && s.canServeAdminOnPublicPort(r, cfg.Domain) {
				redirectFallback.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
		})

		var finalHTTPHandler http.Handler = baseHTTPHandler
		if s.tlsMgr != nil && cfg.Enabled {
			finalHTTPHandler = s.tlsMgr.HTTPChallengeHandler(baseHTTPHandler)
		}

		redirSrv = &http.Server{
			Addr:              httpAddr,
			Handler:           finalHTTPHandler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
	}

	s.httpsServer = httpsSrv
	s.redirectServer = redirSrv
	s.httpsRunning = httpsSrv != nil
	s.proxyHTTPRunning = redirSrv != nil
	s.httpsError = ""

	if httpsSrv != nil && httpsLn != nil {
		go func() {
			if err := httpsSrv.Serve(tls.NewListener(httpsLn, tlsCfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[web] HTTPS-Server Fehler: %v", err)
			}
		}()
	}
	if redirSrv != nil && redirLn != nil {
		go func() {
			if err := redirSrv.Serve(redirLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[web] HTTP-Proxy/Redirect-Server Fehler: %v", err)
			}
		}()
	}

	if httpsSrv != nil {
		log.Printf("[web] HTTPS aktiv auf %s (Modus: %s)", cfg.HTTPSAddr, cfg.Mode)
	}
	if redirSrv != nil {
		log.Printf("[web] HTTP-Proxy/Redirect aktiv auf %s", httpAddr)
	}
	if err := s.ApplyDoT(); err != nil {
		log.Printf("[web] Hinweis zu DoT-Listener: %v", err)
	}
	return nil
}

func (s *Server) stopTLSServersLocked() {
	s.resetSSEStreams()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.httpsServer != nil {
		if err := s.httpsServer.Shutdown(shutdownCtx); err != nil {
			_ = s.httpsServer.Close()
		}
		s.httpsServer = nil
	}
	if s.redirectServer != nil {
		if err := s.redirectServer.Shutdown(shutdownCtx); err != nil {
			_ = s.redirectServer.Close()
		}
		s.redirectServer = nil
	}
	s.httpsRunning = false
	s.proxyHTTPRunning = false
}

// Shutdown gracefully stops HTTP, HTTPS, redirect servers, and any open SSE streams.
func (s *Server) Shutdown(ctx context.Context) error {
	s.resetSSEStreams()
	var errs []error
	s.webMu.Lock()
	curHTTP := s.httpServer
	s.webMu.Unlock()
	if curHTTP != nil {
		if err := curHTTP.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	s.tlsMu.Lock()
	if s.httpsServer != nil {
		if err := s.httpsServer.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
		s.httpsServer = nil
	}
	if s.redirectServer != nil {
		if err := s.redirectServer.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
		s.redirectServer = nil
	}
	s.httpsRunning = false
	s.tlsMu.Unlock()
	return errors.Join(errs...)
}

func makeHTTPSRedirectHandler(httpsAddr, fallbackDomain string) http.Handler {
	_, httpsPort, _ := net.SplitHostPort(httpsAddr)
	normFallback := config.NormalizeDomain(fallbackDomain)
	if strings.HasPrefix(normFallback, "*.") {
		normFallback = ""
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSpace(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		// Avoid reflecting untrusted/arbitrary Host headers when a canonical TLS domain is configured,
		// unless the client is accessing via a private/loopback IP directly.
		if normFallback != "" {
			if config.NormalizeDomain(host) != normFallback && (!isPrivateOrLoopback(host) || !isEffectiveClientPrivate(r)) {
				host = normFallback
			}
		} else if !isPrivateOrLoopback(host) || !isEffectiveClientPrivate(r) {
			http.Error(w, "Invalid Host header", http.StatusBadRequest)
			return
		}
		if host == "" || strings.ContainsAny(host, " \t\r\n/@\\") {
			if normFallback != "" {
				host = normFallback
			} else {
				http.Error(w, "Invalid Host header", http.StatusBadRequest)
				return
			}
		}
		targetHost := host
		if httpsPort != "" && httpsPort != "443" {
			targetHost = net.JoinHostPort(host, httpsPort)
		}
		target := "https://" + targetHost + sanitizeRedirectURI(r.URL.RequestURI())
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	now := time.Now().UTC()

	// Clear expired pause timestamp lazily so config stays clean.
	paused, until, remainingSec := cfg.PauseStatus(now)
	if !paused && cfg.PauseUntil != "" {
		_ = s.store.Update(func(c *config.Config) error {
			c.PauseUntil = ""
			return nil
		})
		cfg.PauseUntil = ""
	}

	enabledLists := 0
	for _, bl := range cfg.Blocklists {
		if bl.Enabled {
			enabledLists++
		}
	}

	pauseUntilStr := ""
	if paused {
		pauseUntilStr = until.Format(time.RFC3339)
	}

	var cacheStats dnsserver.CacheStats
	if s.dns != nil {
		cacheStats = s.dns.CacheStats()
	}
	var logErrors int
	if s.appLog != nil {
		logErrors = s.appLog.Summary().Errors
	}
	mtLeaseCount := 0
	if s.mikrotik != nil {
		mtLeaseCount = s.mikrotik.Status().LeaseCount
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":                   "v" + cluster.AppVersion,
		"blocking_enabled":          cfg.BlockingEnabled,
		"blocking_active":           cfg.IsBlockingActive(now),
		"paused":                    paused,
		"pause_until":               pauseUntilStr,
		"pause_remaining_sec":       remainingSec,
		"block_mode":                cfg.BlockMode,
		"blocked_domains":           s.blocklist.BlockedCount(),
		"enabled_lists":             enabledLists,
		"total_lists":               len(cfg.Blocklists),
		"whitelist_count":           len(cfg.Whitelist),
		"blacklist_count":           len(cfg.Blacklist),
		"regex_count":               len(cfg.RegexBlacklist),
		"local_record_count":        len(cfg.LocalRecords),
		"conditional_forward_count": len(cfg.ConditionalForwards),
		"group_count":               len(cfg.Groups),
		"device_count":              len(cfg.Devices),
		"proxy_enabled":             cfg.Proxy.Enabled,
		"proxy_route_count":         len(cfg.Proxy.Routes),
		"cert_count":                len(cfg.TLS.Certificates),
		"remote_dns_client_count":   len(cfg.RemoteDNS.Clients),
		"cluster_role":              cfg.Cluster.Role,
		"cluster_node_name":         cfg.Cluster.NodeName,
		"cluster_site_label":        cfg.Cluster.SiteLabel,
		"auto_update_hours":         cfg.AutoUpdateHours,
		"dns_addr":                  cfg.DNSAddr,
		"web_addr":                  cfg.WebAddr,
		"upstreams":                 cfg.Upstreams,
		"cache":                     cacheStats,
		"stats":                     s.querylog.Stats(10),
		"log_errors":                logErrors,
		"mikrotik_enabled":          cfg.MikroTik.Enabled,
		"mikrotik_leases":           mtLeaseCount,
	})
}

func (s *Server) handleClearCache(w http.ResponseWriter, r *http.Request) {
	if s.dns != nil {
		s.dns.ClearCache()
		writeJSON(w, http.StatusOK, map[string]any{
			"cleared": true,
			"cache":   s.dns.CacheStats(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleBlockingToggle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.BlockingEnabled = body.Enabled
		c.PauseUntil = ""
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"blocking_enabled":    body.Enabled,
		"blocking_active":     body.Enabled,
		"paused":              false,
		"pause_until":         "",
		"pause_remaining_sec": 0,
		"cluster_sync":        cs,
	})
}

func (s *Server) handleBlockingPause(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DurationSeconds int `json:"duration_seconds"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	const maxPauseSeconds = 7 * 24 * 3600
	if body.DurationSeconds > maxPauseSeconds {
		writeError(w, http.StatusBadRequest, "Maximale Pausendauer beträgt 7 Tage")
		return
	}

	now := time.Now().UTC()
	var untilStr string
	if body.DurationSeconds > 0 {
		untilStr = now.Add(time.Duration(body.DurationSeconds) * time.Second).Format(time.RFC3339)
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.BlockingEnabled = true
		c.PauseUntil = untilStr
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	cfg := s.store.Snapshot()
	paused, _, rem := cfg.PauseStatus(time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{
		"blocking_enabled":    cfg.BlockingEnabled,
		"blocking_active":     cfg.IsBlockingActive(time.Now().UTC()),
		"paused":              paused,
		"pause_until":         untilStr,
		"pause_remaining_sec": rem,
		"cluster_sync":        cs,
	})
}

func (s *Server) handleTestDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
		MAC    string `json:"mac,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	domain := config.NormalizeDomain(body.Domain)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine Domain angeben")
		return
	}

	cfg := s.store.Snapshot()
	localMatches := dnsserver.MatchLocalRecords(domain, cfg.LocalRecords)

	var groupBlocked bool
	var groupReason string
	var groupBypass bool
	var rewriteTarget string
	var rewriteReason string
	var deviceName string
	if strings.TrimSpace(body.MAC) != "" && s.devices != nil {
		dec := s.devices.CheckForMAC(body.MAC, domain)
		groupBlocked = dec.Blocked
		groupReason = dec.Reason
		groupBypass = dec.BypassBlocklists
		rewriteTarget = dec.RewriteTarget
		rewriteReason = dec.RewriteReason
		deviceName = dec.Client.Name
	}

	check := s.blocklist.CheckDomain(domain)
	now := time.Now().UTC()
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":           domain,
		"blocking_enabled": cfg.IsBlockingActive(now),
		"local_records":    localMatches,
		"device_name":      deviceName,
		"group_blocked":    groupBlocked,
		"group_reason":     groupReason,
		"group_bypass":     groupBypass,
		"rewrite_target":   rewriteTarget,
		"rewrite_reason":   rewriteReason,
		"whitelisted":      check.Whitelisted,
		"blocked":          check.Blocked,
		"matched_rule":     check.MatchedRule,
		"source":           check.Source,
	})
}

func (s *Server) handleGetServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"services": devices.Catalog(),
	})
}

func (s *Server) handleGetGroups(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	now := time.Now()
	activeMap := make(map[string]bool, len(cfg.Groups))
	for _, g := range cfg.Groups {
		activeMap[g.ID] = g.Schedule.IsActiveAt(now)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"groups":        cfg.Groups,
		"group_active":  activeMap,
		"budget_status": s.devices.BudgetStatuses(now),
		"server_time":   now.Format("15:04"),
		"services":      devices.Catalog(),
	})
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name              string                   `json:"name"`
		Description       string                   `json:"description"`
		BlockedServices   []string                 `json:"blocked_services"`
		CustomBlocked     []string                 `json:"custom_blocked"`
		CustomAllowed     []string                 `json:"custom_allowed"`
		BypassBlocklists  bool                     `json:"bypass_blocklists"`
		SafeSearch        bool                     `json:"safe_search"`
		YouTubeRestricted string                   `json:"youtube_restricted"`
		Upstreams         []string                 `json:"upstreams,omitempty"`
		Schedule            *config.GroupSchedule    `json:"schedule,omitempty"`
		TimeBudgets         []config.GroupTimeBudget `json:"time_budgets,omitempty"`
		AllowPortalRequests bool                     `json:"allow_portal_requests"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Gruppenname darf nicht leer sein")
		return
	}
	if err := config.ValidateSchedule(body.Schedule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var budgets []config.GroupTimeBudget
	if len(body.TimeBudgets) > 0 {
		budgets = make([]config.GroupTimeBudget, len(body.TimeBudgets))
		copy(budgets, body.TimeBudgets)
		for i := range budgets {
			if len(budgets[i].Services) > 0 {
				budgets[i].Services = filterValidServiceIDs(budgets[i].Services)
			}
		}
		if err := config.ValidateTimeBudgets(budgets); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	validServices := filterValidServiceIDs(body.BlockedServices)
	if !s.requireLimit(w, len(s.store.Snapshot().Groups), license.FreeMaxGroups, "Gerätegruppen") {
		return
	}
	var created config.Group

	err := s.store.Update(func(c *config.Config) error {
		id := makeUniqueGroupID(name, c.Groups)
		created = config.Group{
			ID:                  id,
			Name:                name,
			Description:         strings.TrimSpace(body.Description),
			BlockedServices:     validServices,
			CustomBlocked:       body.CustomBlocked,
			CustomAllowed:       body.CustomAllowed,
			BypassBlocklists:    body.BypassBlocklists,
			SafeSearch:          body.SafeSearch,
			YouTubeRestricted:   config.NormalizeYouTubeRestrict(body.YouTubeRestricted),
			Schedule:            body.Schedule,
			TimeBudgets:         budgets,
			AllowPortalRequests: body.AllowPortalRequests,
		}
		c.Groups = append(c.Groups, created)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusCreated, map[string]any{
		"group":  created,
		"groups": cfg.Groups,
	})
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name              string                   `json:"name"`
		Description       string                   `json:"description"`
		BlockedServices   []string                 `json:"blocked_services"`
		CustomBlocked     []string                 `json:"custom_blocked"`
		CustomAllowed     []string                 `json:"custom_allowed"`
		BypassBlocklists  bool                     `json:"bypass_blocklists"`
		SafeSearch        bool                     `json:"safe_search"`
		YouTubeRestricted string                   `json:"youtube_restricted"`
		Upstreams         []string                 `json:"upstreams,omitempty"`
		Schedule            *config.GroupSchedule    `json:"schedule,omitempty"`
		TimeBudgets         []config.GroupTimeBudget `json:"time_budgets,omitempty"`
		AllowPortalRequests *bool                    `json:"allow_portal_requests,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Gruppenname darf nicht leer sein")
		return
	}
	if err := config.ValidateSchedule(body.Schedule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var budgets []config.GroupTimeBudget
	if body.TimeBudgets != nil {
		budgets = make([]config.GroupTimeBudget, len(body.TimeBudgets))
		copy(budgets, body.TimeBudgets)
		for i := range budgets {
			if len(budgets[i].Services) > 0 {
				budgets[i].Services = filterValidServiceIDs(budgets[i].Services)
			}
		}
		if err := config.ValidateTimeBudgets(budgets); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	validServices := filterValidServiceIDs(body.BlockedServices)
	var normUp []string
	for _, raw := range body.Upstreams {
		if u := strings.TrimSpace(raw); u != "" {
			normUp = append(normUp, u)
		}
	}
	if len(normUp) > 0 {
		sameUpstreams := false
		for _, g := range s.store.Snapshot().Groups {
			if g.ID == id {
				if len(g.Upstreams) == len(normUp) {
					sameUpstreams = true
					for i := range normUp {
						if g.Upstreams[i] != normUp[i] {
							sameUpstreams = false
							break
						}
					}
				}
				break
			}
		}
		if !sameUpstreams {
			if !s.requireFeature(w, "group_upstreams", "Eigene Gruppen-Upstreams") {
				return
			}
		}
	}

	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == id {
				c.Groups[i].Name = name
				c.Groups[i].Description = strings.TrimSpace(body.Description)
				c.Groups[i].BlockedServices = validServices
				c.Groups[i].CustomBlocked = body.CustomBlocked
				c.Groups[i].CustomAllowed = body.CustomAllowed
				c.Groups[i].BypassBlocklists = body.BypassBlocklists
				c.Groups[i].SafeSearch = body.SafeSearch
				c.Groups[i].YouTubeRestricted = config.NormalizeYouTubeRestrict(body.YouTubeRestricted)
				c.Groups[i].Upstreams = normUp
				c.Groups[i].Schedule = body.Schedule
				if body.TimeBudgets != nil {
					c.Groups[i].TimeBudgets = budgets
				}
				if body.AllowPortalRequests != nil {
					c.Groups[i].AllowPortalRequests = *body.AllowPortalRequests
				}
				return nil
			}
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"groups": cfg.Groups,
	})
}

func (s *Server) handleSetGroupFocus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Minutes int `json:"minutes"` // <= 0 clears focus mode
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	focusUntil := ""
	if body.Minutes > 0 {
		if !s.requireFeature(w, "focus_mode", "Fokus-/Lernmodus") {
			return
		}
		if body.Minutes > 24*60 {
			body.Minutes = 24 * 60
		}
		focusUntil = time.Now().UTC().Add(time.Duration(body.Minutes) * time.Minute).Format(time.RFC3339)
	}
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == id {
				c.Groups[i].FocusUntil = focusUntil
				return nil
			}
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.devices.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id":     id,
		"focus_until":  focusUntil,
		"groups":       s.store.Snapshot().Groups,
		"cluster_sync": cs,
	})
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.Update(func(c *config.Config) error {
		idx := -1
		for i, g := range c.Groups {
			if g.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("Gruppe %q nicht gefunden", id)
		}
		c.Groups = append(c.Groups[:idx], c.Groups[idx+1:]...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"groups":  cfg.Groups,
		"devices": cfg.Devices,
	})
}

func (s *Server) handlePauseGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Minutes < 0 || body.Minutes > 1440 {
		writeError(w, http.StatusBadRequest, "Pausendauer muss zwischen 0 und 1440 Minuten liegen")
		return
	}

	var bypassUntil string
	if body.Minutes > 0 {
		bypassUntil = time.Now().UTC().Add(time.Duration(body.Minutes) * time.Minute).Format(time.RFC3339)
	}

	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == id {
				c.Groups[i].BypassUntil = bypassUntil
				return nil
			}
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id":     id,
		"bypass_until": bypassUntil,
		"groups":       cfg.Groups,
		"cluster_sync": cs,
	})
}

func (s *Server) handleAddDeviceToGroup(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	var body struct {
		MAC    string `json:"mac"`
		Name   string `json:"name"`
		LastIP string `json:"last_ip"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	mac, err := config.NormalizeMAC(body.MAC)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	err = s.store.Update(func(c *config.Config) error {
		groupExists := false
		for _, g := range c.Groups {
			if g.ID == groupID {
				groupExists = true
				break
			}
		}
		if !groupExists {
			return fmt.Errorf("Gruppe %q nicht gefunden", groupID)
		}

		for i := range c.Devices {
			if c.Devices[i].MAC == mac {
				c.Devices[i].GroupIDs = append(c.Devices[i].GroupIDs, groupID)
				if c.Devices[i].LastIP == "" && strings.TrimSpace(body.LastIP) != "" {
					c.Devices[i].LastIP = strings.TrimSpace(body.LastIP)
				}
				return nil
			}
		}

		// Register previously unknown device (e.g. discovered via ARP or typed manually) automatically.
		name := strings.TrimSpace(body.Name)
		if name == "" {
			if ip := strings.TrimSpace(body.LastIP); ip != "" {
				name = "Gerät " + ip
			} else {
				name = "Gerät " + mac
			}
		}
		c.Devices = append(c.Devices, config.Device{
			MAC:      mac,
			Name:     name,
			GroupIDs: []string{groupID},
			LastIP:   strings.TrimSpace(body.LastIP),
		})
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"groups":     cfg.Groups,
		"devices":    cfg.Devices,
		"discovered": s.devices.DiscoveredClients(),
	})
}

func (s *Server) handleRemoveDeviceFromGroup(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	mac, err := config.NormalizeMAC(r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	err = s.store.Update(func(c *config.Config) error {
		foundDevice := false
		for i := range c.Devices {
			if c.Devices[i].MAC == mac {
				c.Devices[i].GroupIDs = removeString(c.Devices[i].GroupIDs, groupID)
				foundDevice = true
				break
			}
		}
		if !foundDevice {
			return fmt.Errorf("Gerät mit MAC %s nicht gefunden", mac)
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"groups":          cfg.Groups,
		"devices":         cfg.Devices,
		"discovered":      s.enrichDiscoveredClients(s.devices.DiscoveredClients()),
		"client_activity": s.clientActivityMap(),
	})
}

func (s *Server) handleGetDevices(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"devices":         cfg.Devices,
		"discovered":      s.enrichDiscoveredClients(s.devices.DiscoveredClients()),
		"groups":          cfg.Groups,
		"client_activity": s.clientActivityMap(),
	})
}

func (s *Server) handleUpsertDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MAC      string   `json:"mac"`
		Name     string   `json:"name"`
		GroupIDs []string `json:"group_ids"`
		LastIP   string   `json:"last_ip"`
		Notes    string   `json:"notes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	mac, err := config.NormalizeMAC(body.MAC)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Gerätename darf nicht leer sein")
		return
	}

	dev := config.Device{
		MAC:      mac,
		Name:     name,
		GroupIDs: body.GroupIDs,
		LastIP:   strings.TrimSpace(body.LastIP),
		Notes:    strings.TrimSpace(body.Notes),
	}

	if err := s.store.Update(func(c *config.Config) error {
		for i := range c.Devices {
			if c.Devices[i].MAC == mac {
				if dev.LastIP == "" {
					dev.LastIP = c.Devices[i].LastIP
				}
				c.Devices[i] = dev
				return nil
			}
		}
		c.Devices = append(c.Devices, dev)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	respPayload := map[string]any{
		"devices":         cfg.Devices,
		"discovered":      s.enrichDiscoveredClients(s.devices.DiscoveredClients()),
		"client_activity": s.clientActivityMap(),
	}
	if s.mikrotik != nil && cfg.MikroTik.Enabled && cfg.MikroTik.WriteBackComments && dev.Name != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		err := s.mikrotik.WriteLeaseComment(ctx, dev.MAC, dev.Name)
		cancel()
		if err != nil {
			log.Printf("[mikrotik] Warnung beim Zurückschreiben des Namens für %s: %v", dev.MAC, err)
			respPayload["mikrotik_comment_ok"] = false
			respPayload["mikrotik_comment_error"] = err.Error()
		} else {
			respPayload["mikrotik_comment_ok"] = true
		}
	}
	writeJSON(w, http.StatusOK, respPayload)
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	rawMAC := r.PathValue("mac")
	mac, err := config.NormalizeMAC(rawMAC)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	err = s.store.Update(func(c *config.Config) error {
		idx := -1
		for i, d := range c.Devices {
			if d.MAC == mac {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("Gerät mit MAC %s nicht gefunden", mac)
		}
		c.Devices = append(c.Devices[:idx], c.Devices[idx+1:]...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"devices":         cfg.Devices,
		"discovered":      s.enrichDiscoveredClients(s.devices.DiscoveredClients()),
		"client_activity": s.clientActivityMap(),
	})
}

func (s *Server) handleScanDevices(w http.ResponseWriter, r *http.Request) {
	s.devices.RefreshARP(r.Context())
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"devices":         cfg.Devices,
		"discovered":      s.enrichDiscoveredClients(s.devices.DiscoveredClients()),
		"client_activity": s.clientActivityMap(),
	})
}

func (s *Server) handleGetQueries(w http.ResponseWriter, r *http.Request) {
	filter := parseQueryFilterFromRequest(r)
	res := s.querylog.Query(r.Context(), filter)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleClearQueries(w http.ResponseWriter, r *http.Request) {
	s.querylog.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleGetBlocklists(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"blocklists":      cfg.Blocklists,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleAddBlocklist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		Category    string `json:"category"`
		Description string `json:"description"`
		Enabled     bool   `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(body.Name)
	rawURL := strings.TrimSpace(body.URL)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Name darf nicht leer sein")
		return
	}
	parsedURL, err := url.ParseRequestURI(rawURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine gültige HTTP(S)-URL angeben")
		return
	}

	category := strings.TrimSpace(body.Category)
	if category == "" {
		category = "Custom"
	}

	var created config.BlocklistEntry
	err = s.store.Update(func(c *config.Config) error {
		id := makeUniqueID(name, c.Blocklists)
		created = config.BlocklistEntry{
			ID:          id,
			Name:        name,
			Description: strings.TrimSpace(body.Description),
			Category:    category,
			URL:         rawURL,
			Enabled:     body.Enabled,
			Builtin:     false,
		}
		c.Blocklists = append(c.Blocklists, created)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if created.Enabled {
		refreshed, refreshErr := s.blocklist.RefreshList(r.Context(), created.ID)
		if refreshErr != nil {
			writeJSON(w, http.StatusCreated, map[string]any{
				"blocklist":       refreshed,
				"warning":         refreshErr.Error(),
				"blocked_domains": s.blocklist.BlockedCount(),
			})
			return
		}
		created = refreshed
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"blocklist":       created,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleToggleBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := s.blocklist.ToggleList(r.Context(), id, body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":           err.Error(),
			"blocklist":       updated,
			"blocked_domains": s.blocklist.BlockedCount(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"blocklist":       updated,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleRefreshBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, err := s.blocklist.RefreshList(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":           err.Error(),
			"blocklist":       updated,
			"blocked_domains": s.blocklist.BlockedCount(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"blocklist":       updated,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleRefreshAllBlocklists(w http.ResponseWriter, r *http.Request) {
	results := s.blocklist.RefreshAllEnabled(r.Context())
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"results":         results,
		"blocklists":      cfg.Blocklists,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.Update(func(c *config.Config) error {
		idx := -1
		for i, bl := range c.Blocklists {
			if bl.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("Blocklist %q nicht gefunden", id)
		}
		c.Blocklists = append(c.Blocklists[:idx], c.Blocklists[idx+1:]...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.blocklist.RemoveCache(id)
	s.blocklist.Rebuild()

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":         id,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleGetDomains(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"whitelist":       cfg.Whitelist,
		"blacklist":       cfg.Blacklist,
		"regex_blacklist": cfg.RegexBlacklist,
	})
}

func (s *Server) handleAddRegexBlacklist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Pattern string `json:"pattern"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pat, err := config.ValidateRegex(body.Pattern)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.RegexBlacklist = append(c.RegexBlacklist, pat)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.blocklist.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"regex_blacklist": cfg.RegexBlacklist,
	})
}

func (s *Server) handleRemoveRegexBlacklist(w http.ResponseWriter, r *http.Request) {
	pat := strings.TrimSpace(r.URL.Query().Get("pattern"))
	if pat == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'pattern' fehlt")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.RegexBlacklist = removeString(c.RegexBlacklist, pat)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.blocklist.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"regex_blacklist": cfg.RegexBlacklist,
	})
}

func (s *Server) handleAddWhitelist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.ValidateDomain(body.Domain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	norm := config.NormalizeDomain(body.Domain)

	if err := s.store.Update(func(c *config.Config) error {
		c.Whitelist = append(c.Whitelist, norm)
		c.Blacklist = removeString(c.Blacklist, norm)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.blocklist.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"whitelist":       cfg.Whitelist,
		"blacklist":       cfg.Blacklist,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleRemoveWhitelist(w http.ResponseWriter, r *http.Request) {
	domain := extractDomainParam(w, r)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'domain' fehlt")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Whitelist = removeString(c.Whitelist, domain)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.blocklist.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"whitelist":       cfg.Whitelist,
		"blacklist":       cfg.Blacklist,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleAddBlacklist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.ValidateDomain(body.Domain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	norm := config.NormalizeDomain(body.Domain)

	if err := s.store.Update(func(c *config.Config) error {
		c.Blacklist = append(c.Blacklist, norm)
		c.Whitelist = removeString(c.Whitelist, norm)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.blocklist.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"whitelist":       cfg.Whitelist,
		"blacklist":       cfg.Blacklist,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleRemoveBlacklist(w http.ResponseWriter, r *http.Request) {
	domain := extractDomainParam(w, r)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'domain' fehlt")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Blacklist = removeString(c.Blacklist, domain)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.blocklist.Rebuild()
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"whitelist":       cfg.Whitelist,
		"blacklist":       cfg.Blacklist,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func (s *Server) handleGetLocalRecords(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"records": cfg.LocalRecords,
	})
}

func (s *Server) handleUpsertLocalRecord(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.LocalRecord
		OriginalDomain string `json:"original_domain,omitempty"`
		OriginalType   string `json:"original_type,omitempty"`
		OriginalScope  string `json:"original_scope,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec := body.LocalRecord
	if err := config.ValidateLocalRecord(&rec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	recScope := config.NormalizeLocalRecordScope(rec.Scope)
	origDomain := config.NormalizeDomain(body.OriginalDomain)
	origType := strings.ToUpper(strings.TrimSpace(body.OriginalType))
	origScope := config.NormalizeLocalRecordScope(body.OriginalScope)

	if err := s.store.Update(func(c *config.Config) error {
		if origDomain != "" {
			// Replace the edited record in place (even if domain, type, or scope changed)
			// and deduplicate any colliding entry with the new (domain, type, scope).
			replaced := false
			out := make([]config.LocalRecord, 0, len(c.LocalRecords)+1)
			for _, cur := range c.LocalRecords {
				curDom := config.NormalizeDomain(cur.Domain)
				curScope := config.NormalizeLocalRecordScope(cur.Scope)
				isOrig := curDom == origDomain &&
					(origType == "" || strings.EqualFold(cur.Type, origType)) &&
					curScope == origScope
				isNewKey := curDom == rec.Domain &&
					strings.EqualFold(cur.Type, rec.Type) &&
					curScope == recScope
				if isOrig {
					if !replaced {
						out = append(out, rec)
						replaced = true
					}
					continue
				}
				if isNewKey {
					if !replaced {
						out = append(out, rec)
						replaced = true
					}
					continue
				}
				out = append(out, cur)
			}
			if !replaced {
				out = append(out, rec)
			}
			c.LocalRecords = out
			return nil
		}

		for i := range c.LocalRecords {
			if config.NormalizeDomain(c.LocalRecords[i].Domain) == rec.Domain &&
				c.LocalRecords[i].Type == rec.Type &&
				config.NormalizeLocalRecordScope(c.LocalRecords[i].Scope) == recScope {
				c.LocalRecords[i] = rec
				return nil
			}
		}
		c.LocalRecords = append(c.LocalRecords, rec)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records": s.store.Snapshot().LocalRecords,
	})
}

func (s *Server) handleDeleteLocalRecord(w http.ResponseWriter, r *http.Request) {
	domain := config.NormalizeDomain(r.URL.Query().Get("domain"))
	recType := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("type")))
	rawScope := strings.TrimSpace(r.URL.Query().Get("scope"))
	hasScope := r.URL.Query().Has("scope")
	normScope := config.NormalizeLocalRecordScope(rawScope)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'domain' fehlt")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.LocalRecord, 0, len(c.LocalRecords))
		for _, rec := range c.LocalRecords {
			sameDomain := config.NormalizeDomain(rec.Domain) == domain
			sameType := recType == "" || strings.EqualFold(rec.Type, recType)
			sameScope := !hasScope || config.NormalizeLocalRecordScope(rec.Scope) == normScope
			if sameDomain && sameType && sameScope {
				continue
			}
			out = append(out, rec)
		}
		c.LocalRecords = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records": s.store.Snapshot().LocalRecords,
	})
}

func (s *Server) handleGetConditionalForwards(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"forwards":    cfg.ConditionalForwards,
		"router_addr": cfg.RouterAddr,
	})
}

func (s *Server) handleUpsertConditionalForward(w http.ResponseWriter, r *http.Request) {
	var cf config.ConditionalForward
	if err := decodeJSON(w, r, &cf); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.ValidateConditionalForward(&cf); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		for i := range c.ConditionalForwards {
			if c.ConditionalForwards[i].Domain == cf.Domain {
				c.ConditionalForwards[i] = cf
				return nil
			}
		}
		c.ConditionalForwards = append(c.ConditionalForwards, cf)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"forwards": s.store.Snapshot().ConditionalForwards,
	})
}

func (s *Server) handleDeleteConditionalForward(w http.ResponseWriter, r *http.Request) {
	domain := config.NormalizeDomain(r.URL.Query().Get("domain"))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'domain' fehlt")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.ConditionalForward, 0, len(c.ConditionalForwards))
		for _, cf := range c.ConditionalForwards {
			if cf.Domain == domain {
				continue
			}
			out = append(out, cf)
		}
		c.ConditionalForwards = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"forwards": s.store.Snapshot().ConditionalForwards,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	var cacheStats dnsserver.CacheStats
	if s.dns != nil {
		cacheStats = s.dns.CacheStats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dns_addr":                      cfg.DNSAddr,
		"web_addr":                      cfg.WebAddr,
		"http_addr":                     cfg.TLS.HTTPAddr,
		"https_addr":                    cfg.TLS.HTTPSAddr,
		"cache_dir":                     cfg.CacheDir,
		"upstreams":                     cfg.Upstreams,
		"smart_upstream_enabled":        cfg.SmartUpstreamEnabled,
		"block_mode":                    cfg.BlockMode,
		"block_page_ip":                 cfg.BlockPageIP,
		"block_page_url":                cfg.BlockPageURL,
		"block_page_https_ca":           cfg.BlockPageHTTPSCA,
		"block_page_title":              cfg.BlockPageTitle,
		"block_page_theme":              cfg.BlockPageTheme,
		"threat_detection_enabled":      cfg.ThreatDetectionEnabled,
		"threat_auto_block":             cfg.ThreatAutoBlock,
		"blocking_enabled":              cfg.BlockingEnabled,
		"cname_cloaking_enabled":        cfg.CNAMECloakingEnabled,
		"dns_rebinding_protection":      cfg.DNSRebindingProtection,
		"dns_rebinding_allowlist":       cfg.DNSRebindingAllowlist,
		"block_firefox_canary":          cfg.BlockFirefoxCanary,
		"block_apple_private_relay":     cfg.BlockApplePrivateRelay,
		"block_ddr":                     cfg.BlockDDR,
		"dns_acl_enabled":               cfg.DNSACLEnabled,
		"dns_allowed_cidrs":             cfg.DNSAllowedCIDRs,
		"cache_enabled":                 cfg.CacheEnabled,
		"cache_max_entries":             cfg.CacheMaxEntries,
		"cache_min_ttl_sec":             cfg.CacheMinTTLSec,
		"cache_max_ttl_sec":             cfg.CacheMaxTTLSec,
		"cache_prefetch_enabled":        cfg.CachePrefetchEnabled,
		"cache_serve_stale_enabled":     cfg.CacheServeStaleEnabled,
		"cache_serve_stale_max_age_sec": cfg.CacheServeStaleMaxAgeSec,
		"query_log_retention_days":      cfg.QueryLogRetentionDays,
		"auto_update_hours":             cfg.AutoUpdateHours,
		"router_addr":                   cfg.RouterAddr,
		"cache":                         cacheStats,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Upstreams                []string `json:"upstreams"`
		SmartUpstreamEnabled     *bool    `json:"smart_upstream_enabled,omitempty"`
		BlockMode                string   `json:"block_mode"`
		BlockPageIP              *string  `json:"block_page_ip,omitempty"`
		BlockPageURL             *string  `json:"block_page_url,omitempty"`
		BlockPageHTTPSCA         *bool    `json:"block_page_https_ca,omitempty"`
		BlockPageTitle           *string  `json:"block_page_title,omitempty"`
		BlockPageTheme           *string  `json:"block_page_theme,omitempty"`
		ThreatDetectionEnabled   *bool    `json:"threat_detection_enabled,omitempty"`
		ThreatAutoBlock          *bool    `json:"threat_auto_block,omitempty"`
		BlockingEnabled          *bool    `json:"blocking_enabled,omitempty"`
		CNAMECloakingEnabled     *bool    `json:"cname_cloaking_enabled,omitempty"`
		DNSRebindingProtection   *bool    `json:"dns_rebinding_protection,omitempty"`
		DNSRebindingAllowlist    []string `json:"dns_rebinding_allowlist,omitempty"`
		BlockFirefoxCanary       *bool    `json:"block_firefox_canary,omitempty"`
		BlockApplePrivateRelay   *bool    `json:"block_apple_private_relay,omitempty"`
		BlockDDR                 *bool    `json:"block_ddr,omitempty"`
		DNSACLEnabled            *bool    `json:"dns_acl_enabled,omitempty"`
		DNSAllowedCIDRs          []string `json:"dns_allowed_cidrs,omitempty"`
		CacheEnabled             *bool    `json:"cache_enabled,omitempty"`
		CacheMaxEntries          *int     `json:"cache_max_entries,omitempty"`
		CacheMinTTLSec           *int     `json:"cache_min_ttl_sec,omitempty"`
		CacheMaxTTLSec           *int     `json:"cache_max_ttl_sec,omitempty"`
		CachePrefetchEnabled     *bool    `json:"cache_prefetch_enabled,omitempty"`
		CacheServeStaleEnabled   *bool    `json:"cache_serve_stale_enabled,omitempty"`
		CacheServeStaleMaxAgeSec *int     `json:"cache_serve_stale_max_age_sec,omitempty"`
		QueryLogRetentionDays    *int     `json:"query_log_retention_days,omitempty"`
		AutoUpdateHours          *int     `json:"auto_update_hours,omitempty"`
		RouterAddr               *string  `json:"router_addr,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if len(body.Upstreams) == 0 {
		writeError(w, http.StatusBadRequest, "Mindestens ein Upstream-DNS-Server muss angegeben sein")
		return
	}
	normalized := make([]string, 0, len(body.Upstreams))
	for _, u := range body.Upstreams {
		norm, err := config.NormalizeUpstream(u)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		normalized = append(normalized, norm)
	}

	if body.BlockMode != config.BlockModeNull && body.BlockMode != config.BlockModeNXDomain && body.BlockMode != config.BlockModePage {
		writeError(w, http.StatusBadRequest, "Ungültiger Block-Modus (erlaubt: null, nxdomain, page)")
		return
	}

	var normBlockPageIP string
	if body.BlockPageIP != nil {
		normBlockPageIP = strings.TrimSpace(*body.BlockPageIP)
		if normBlockPageIP != "" {
			ip := net.ParseIP(normBlockPageIP)
			if ip == nil || ip.To4() == nil {
				writeError(w, http.StatusBadRequest, "Sperrseiten-IP muss eine gültige IPv4-Adresse sein (oder leer)")
				return
			}
			normBlockPageIP = ip.To4().String()
		}
	}

	var normRouter string
	if body.RouterAddr != nil && strings.TrimSpace(*body.RouterAddr) != "" {
		var err error
		normRouter, err = config.NormalizeUpstream(*body.RouterAddr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Router-Adresse ungültig: "+err.Error())
			return
		}
	}

	prevSnap := s.store.Snapshot()
	prevRouter := prevSnap.RouterAddr
	prevBlockMode := prevSnap.BlockMode
	prevBlockPageHTTPSCA := prevSnap.BlockPageHTTPSCA
	if body.ThreatAutoBlock != nil && *body.ThreatAutoBlock && !prevSnap.ThreatAutoBlock {
		if !s.requireFeature(w, "threat_autoblock", "Threat Auto-Block") {
			return
		}
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Upstreams = normalized
		if body.SmartUpstreamEnabled != nil {
			c.SmartUpstreamEnabled = *body.SmartUpstreamEnabled
		}
		c.BlockMode = body.BlockMode
		if body.BlockPageIP != nil {
			c.BlockPageIP = normBlockPageIP
		}
		if body.BlockPageURL != nil {
			c.BlockPageURL = strings.TrimSpace(*body.BlockPageURL)
		}
		if body.BlockPageHTTPSCA != nil {
			c.BlockPageHTTPSCA = *body.BlockPageHTTPSCA
		}
		if body.BlockPageTitle != nil {
			t := strings.TrimSpace(*body.BlockPageTitle)
			if len([]rune(t)) > 80 {
				t = string([]rune(t)[:80])
			}
			c.BlockPageTitle = t
		}
		if body.BlockPageTheme != nil {
			th := strings.ToLower(strings.TrimSpace(*body.BlockPageTheme))
			if th != "light" {
				th = "dark"
			}
			c.BlockPageTheme = th
		}
		if body.ThreatDetectionEnabled != nil {
			c.ThreatDetectionEnabled = *body.ThreatDetectionEnabled
		}
		if body.ThreatAutoBlock != nil {
			c.ThreatAutoBlock = *body.ThreatAutoBlock
		}
		if body.BlockingEnabled != nil {
			c.BlockingEnabled = *body.BlockingEnabled
		}
		if body.CNAMECloakingEnabled != nil {
			c.CNAMECloakingEnabled = *body.CNAMECloakingEnabled
		}
		if body.DNSRebindingProtection != nil {
			c.DNSRebindingProtection = *body.DNSRebindingProtection
		}
		if body.DNSRebindingAllowlist != nil {
			c.DNSRebindingAllowlist = body.DNSRebindingAllowlist
		}
		if body.BlockFirefoxCanary != nil {
			c.BlockFirefoxCanary = *body.BlockFirefoxCanary
		}
		if body.BlockApplePrivateRelay != nil {
			c.BlockApplePrivateRelay = *body.BlockApplePrivateRelay
		}
		if body.BlockDDR != nil {
			c.BlockDDR = *body.BlockDDR
		}
		if body.DNSACLEnabled != nil {
			c.DNSACLEnabled = *body.DNSACLEnabled
		}
		if body.DNSAllowedCIDRs != nil {
			c.DNSAllowedCIDRs = body.DNSAllowedCIDRs
		}
		if body.CacheEnabled != nil {
			c.CacheEnabled = *body.CacheEnabled
		}
		if body.CacheMaxEntries != nil {
			c.CacheMaxEntries = *body.CacheMaxEntries
		}
		if body.CacheMinTTLSec != nil {
			c.CacheMinTTLSec = *body.CacheMinTTLSec
		}
		if body.CacheMaxTTLSec != nil {
			c.CacheMaxTTLSec = *body.CacheMaxTTLSec
		}
		if body.CachePrefetchEnabled != nil {
			c.CachePrefetchEnabled = *body.CachePrefetchEnabled
		}
		if body.CacheServeStaleEnabled != nil {
			c.CacheServeStaleEnabled = *body.CacheServeStaleEnabled
		}
		if body.CacheServeStaleMaxAgeSec != nil {
			c.CacheServeStaleMaxAgeSec = *body.CacheServeStaleMaxAgeSec
		}
		if body.QueryLogRetentionDays != nil {
			c.QueryLogRetentionDays = *body.QueryLogRetentionDays
		}
		if body.AutoUpdateHours != nil {
			c.AutoUpdateHours = *body.AutoUpdateHours
		}
		if body.RouterAddr != nil {
			c.RouterAddr = normRouter
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	cfg := s.store.Snapshot()
	if body.BlockPageIP != nil {
		dnsserver.SetBlockPageIP(cfg.BlockPageIP)
	}
	if cfg.BlockMode != prevBlockMode || cfg.BlockPageHTTPSCA != prevBlockPageHTTPSCA {
		_ = s.ApplyTLS(r.Context())
	}
	if s.querylog != nil {
		s.querylog.SetRetentionDays(cfg.QueryLogRetentionDays)
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	if s.devices != nil && cfg.RouterAddr != prevRouter {
		s.devices.ResetHostnameCache()
		go s.devices.RefreshARP(context.Background())
	}

	var cacheStats dnsserver.CacheStats
	if s.dns != nil {
		cacheStats = s.dns.CacheStats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dns_addr":                      cfg.DNSAddr,
		"web_addr":                      cfg.WebAddr,
		"http_addr":                     cfg.TLS.HTTPAddr,
		"https_addr":                    cfg.TLS.HTTPSAddr,
		"cache_dir":                     cfg.CacheDir,
		"upstreams":                     cfg.Upstreams,
		"smart_upstream_enabled":        cfg.SmartUpstreamEnabled,
		"block_mode":                    cfg.BlockMode,
		"block_page_ip":                 cfg.BlockPageIP,
		"block_page_url":                cfg.BlockPageURL,
		"block_page_https_ca":           cfg.BlockPageHTTPSCA,
		"block_page_title":              cfg.BlockPageTitle,
		"block_page_theme":              cfg.BlockPageTheme,
		"threat_detection_enabled":      cfg.ThreatDetectionEnabled,
		"threat_auto_block":             cfg.ThreatAutoBlock,
		"blocking_enabled":              cfg.BlockingEnabled,
		"cname_cloaking_enabled":        cfg.CNAMECloakingEnabled,
		"dns_rebinding_protection":      cfg.DNSRebindingProtection,
		"dns_rebinding_allowlist":       cfg.DNSRebindingAllowlist,
		"block_firefox_canary":          cfg.BlockFirefoxCanary,
		"block_apple_private_relay":     cfg.BlockApplePrivateRelay,
		"block_ddr":                     cfg.BlockDDR,
		"dns_acl_enabled":               cfg.DNSACLEnabled,
		"dns_allowed_cidrs":             cfg.DNSAllowedCIDRs,
		"cache_enabled":                 cfg.CacheEnabled,
		"cache_max_entries":             cfg.CacheMaxEntries,
		"cache_min_ttl_sec":             cfg.CacheMinTTLSec,
		"cache_max_ttl_sec":             cfg.CacheMaxTTLSec,
		"cache_prefetch_enabled":        cfg.CachePrefetchEnabled,
		"cache_serve_stale_enabled":     cfg.CacheServeStaleEnabled,
		"cache_serve_stale_max_age_sec": cfg.CacheServeStaleMaxAgeSec,
		"query_log_retention_days":      cfg.QueryLogRetentionDays,
		"auto_update_hours":             cfg.AutoUpdateHours,
		"router_addr":                   cfg.RouterAddr,
		"cache":                         cacheStats,
	})
}

func (s *Server) handleUpdatePorts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DNSAddr   string `json:"dns_addr"`
		WebAddr   string `json:"web_addr"`
		HTTPAddr  string `json:"http_addr"`
		HTTPSAddr string `json:"https_addr"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot()
	dnsAddr := strings.TrimSpace(body.DNSAddr)
	if dnsAddr == "" {
		dnsAddr = prev.DNSAddr
	}
	webAddr := strings.TrimSpace(body.WebAddr)
	if webAddr == "" {
		webAddr = prev.WebAddr
	}
	httpAddr := strings.TrimSpace(body.HTTPAddr)
	if httpAddr == "" {
		httpAddr = prev.TLS.HTTPAddr
	}
	httpsAddr := strings.TrimSpace(body.HTTPSAddr)
	if httpsAddr == "" {
		httpsAddr = prev.TLS.HTTPSAddr
	}

	var err error
	if dnsAddr, err = config.NormalizeListenAddr(dnsAddr); err != nil {
		writeError(w, http.StatusBadRequest, "DNS-Port ungültig: "+err.Error())
		return
	}
	if webAddr, err = config.NormalizeListenAddr(webAddr); err != nil {
		writeError(w, http.StatusBadRequest, "Webinterface-Port ungültig: "+err.Error())
		return
	}
	if httpAddr, err = config.NormalizeListenAddr(httpAddr); err != nil {
		writeError(w, http.StatusBadRequest, "HTTP-Proxy-Port ungültig: "+err.Error())
		return
	}
	if httpsAddr, err = config.NormalizeListenAddr(httpsAddr); err != nil {
		writeError(w, http.StatusBadRequest, "HTTPS-Port ungültig: "+err.Error())
		return
	}

	if webAddr == httpsAddr {
		writeError(w, http.StatusBadRequest, "Webinterface-Port (HTTP) und HTTPS-Port dürfen nicht identisch sein")
		return
	}
	if httpAddr == httpsAddr {
		writeError(w, http.StatusBadRequest, "HTTP-Proxy-Port und HTTPS-Port dürfen nicht identisch sein")
		return
	}

	// 1. Live-rebind DNS server if DNSAddr changed (zero-breakage rollback on failure).
	oldDNSAddr := prev.DNSAddr
	dnsChanged := dnsAddr != oldDNSAddr
	if dnsChanged && s.dns != nil {
		if err := s.dns.Rebind(dnsAddr); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// 2. Live-rebind Admin HTTP web server if WebAddr changed.
	webChanged := webAddr != prev.WebAddr
	var oldWebSrv *http.Server
	if webChanged {
		oldWebSrv, err = s.RebindWeb(webAddr)
		if err != nil {
			// Roll back DNS port if web port failed to bind.
			if dnsChanged && s.dns != nil {
				_ = s.dns.Rebind(oldDNSAddr)
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// 3. Persist updated ports atomically in config.json.
	if err := s.store.Update(func(c *config.Config) error {
		c.DNSAddr = dnsAddr
		c.WebAddr = webAddr
		c.TLS.HTTPAddr = httpAddr
		c.Proxy.HTTPAddr = httpAddr
		c.TLS.HTTPSAddr = httpsAddr
		return nil
	}); err != nil {
		if oldWebSrv != nil {
			_ = oldWebSrv.Shutdown(context.Background())
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 4. Restart HTTP-Proxy/Redirect & HTTPS listeners on the updated ports.
	var warning string
	if tlsErr := s.ApplyTLS(r.Context()); tlsErr != nil {
		warning = tlsErr.Error()
	}

	_, newWebPort, _ := net.SplitHostPort(webAddr)

	writeJSON(w, http.StatusOK, map[string]any{
		"restarted":        true,
		"dns_addr":         dnsAddr,
		"web_addr":         webAddr,
		"http_addr":        httpAddr,
		"https_addr":       httpsAddr,
		"web_port_changed": webChanged,
		"new_web_port":     newWebPort,
		"warning":          warning,
	})

	// 5. Gracefully close the previous HTTP admin listener after the response is flushed to the client.
	if oldWebSrv != nil {
		go func(srv *http.Server) {
			time.Sleep(500 * time.Millisecond)
			s.resetSSEStreams()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				_ = srv.Close()
			}
		}(oldWebSrv)
	}
}

func (s *Server) handleSystemRestart(w http.ResponseWriter, r *http.Request) {
	s.webMu.Lock()
	restartFn := s.onRestart
	s.webMu.Unlock()

	if restartFn != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"restarting": true,
			"mode":       "service",
			"message":    "Dienst wird über systemd komplett neu gestartet...",
		})
		go func() {
			time.Sleep(400 * time.Millisecond)
			restartFn()
		}()
		return
	}

	// Fallback when not running under systemd (e.g. Windows / interactive terminal):
	// reload all active internal listeners and caches in-place.
	if s.dns != nil {
		s.dns.ClearCache()
	}
	if s.blocklist != nil {
		s.blocklist.Rebuild()
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.proxy != nil {
		s.proxy.Rebuild()
	}
	warning := ""
	if err := s.ApplyTLS(r.Context()); err != nil {
		warning = err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"restarting": true,
		"mode":       "in-process",
		"message":    "Alle internen Dienste (DNS, HTTPS, IP-Schutz, Filter) wurden sauber neu geladen.",
		"warning":    warning,
	})
}

func (s *Server) handleGetProxyGuard(w http.ResponseWriter, r *http.Request) {
	var f2b proxy.Fail2BanStatus
	var geo proxy.GeoIPStatus
	if s.proxy != nil {
		if s.proxy.Fail2Ban() != nil {
			f2b = s.proxy.Fail2Ban().Status()
		}
		if s.proxy.GeoIP() != nil {
			geo = s.proxy.GeoIP().Status()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fail2ban": f2b,
		"geoip":    geo,
	})
}

func (s *Server) handleUpdateProxyGuardSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RateLimitEnabled   *bool    `json:"rate_limit_enabled,omitempty"`
		RateLimitRPM       *int     `json:"rate_limit_rpm,omitempty"`
		AutoBanEnabled     *bool    `json:"auto_ban_enabled,omitempty"`
		AutoBanThreshold   *int     `json:"auto_ban_threshold,omitempty"`
		AutoBanWindowSec   *int     `json:"auto_ban_window_sec,omitempty"`
		AutoBanDurationMin *int     `json:"auto_ban_duration_min,omitempty"`
		AutoBanNotify      *bool    `json:"auto_ban_notify,omitempty"`
		GeoIPEnabled       *bool    `json:"geoip_enabled,omitempty"`
		GeoIPMode          *string  `json:"geoip_mode,omitempty"`
		GeoIPCountries     []string `json:"geoip_countries,omitempty"`
		HasGeoIPCountries  bool     `json:"has_geoip_countries,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		if body.RateLimitEnabled != nil {
			c.Proxy.RateLimitEnabled = *body.RateLimitEnabled
		}
		if body.RateLimitRPM != nil && *body.RateLimitRPM > 0 {
			c.Proxy.RateLimitRPM = *body.RateLimitRPM
		}
		if body.AutoBanEnabled != nil {
			c.Proxy.AutoBanEnabled = *body.AutoBanEnabled
		}
		if body.AutoBanThreshold != nil && *body.AutoBanThreshold > 0 {
			c.Proxy.AutoBanThreshold = *body.AutoBanThreshold
		}
		if body.AutoBanWindowSec != nil && *body.AutoBanWindowSec > 0 {
			c.Proxy.AutoBanWindowSec = *body.AutoBanWindowSec
		}
		if body.AutoBanDurationMin != nil && *body.AutoBanDurationMin > 0 {
			c.Proxy.AutoBanDurationMin = *body.AutoBanDurationMin
		}
		if body.AutoBanNotify != nil {
			c.Proxy.AutoBanNotify = *body.AutoBanNotify
		}
		if body.GeoIPEnabled != nil {
			c.Proxy.GeoIPEnabled = *body.GeoIPEnabled
		}
		if body.GeoIPMode != nil {
			mode := strings.ToLower(strings.TrimSpace(*body.GeoIPMode))
			if mode != config.GeoIPModeAllow && mode != config.GeoIPModeBlock {
				return errors.New("ungültiger GeoIP-Modus (erlaubt: allow, block)")
			}
			c.Proxy.GeoIPMode = mode
		}
		if body.HasGeoIPCountries || body.GeoIPCountries != nil {
			c.Proxy.GeoIPCountries = config.NormalizeCountryCodes(body.GeoIPCountries)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.proxy != nil {
		s.proxy.Rebuild()
		if s.proxy.GeoIP() != nil {
			s.proxy.GeoIP().Startup(context.Background())
		}
	}
	s.handleGetProxyGuard(w, r)
}

func (s *Server) handleRefreshGeoIP(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil || s.proxy.GeoIP() == nil {
		writeError(w, http.StatusInternalServerError, "GeoIP-Filter nicht initialisiert")
		return
	}
	if err := s.proxy.GeoIP().Refresh(r.Context()); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": err.Error(),
			"geoip": s.proxy.GeoIP().Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"geoip": s.proxy.GeoIP().Status(),
	})
}

func (s *Server) handleTestGeoIP(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil || s.proxy.GeoIP() == nil {
		writeError(w, http.StatusInternalServerError, "GeoIP-Filter nicht initialisiert")
		return
	}
	var body struct {
		IP string `json:"ip"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cc, blocked, reason, err := s.proxy.GeoIP().TestIP(body.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":      strings.TrimSpace(body.IP),
		"country": cc,
		"blocked": blocked,
		"reason":  reason,
		"enabled": s.store.Snapshot().Proxy.GeoIPEnabled,
	})
}

func (s *Server) handleUnbanProxyIP(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil || s.proxy.Fail2Ban() == nil {
		writeError(w, http.StatusInternalServerError, "Auto-Ban nicht initialisiert")
		return
	}
	ip := strings.TrimSpace(r.PathValue("ip"))
	if ip == "" {
		writeError(w, http.StatusBadRequest, "IP-Adresse fehlt")
		return
	}
	s.proxy.Fail2Ban().Unban(ip)
	s.handleGetProxyGuard(w, r)
}

func (s *Server) handleClearProxyBans(w http.ResponseWriter, r *http.Request) {
	if s.proxy != nil && s.proxy.Fail2Ban() != nil {
		s.proxy.Fail2Ban().ClearBans()
	}
	s.handleGetProxyGuard(w, r)
}

func (s *Server) handleGetIPBlock(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().Proxy
	var (
		entryCount   int
		blockedTotal uint64
		recent       = []proxy.BlockedEvent{}
	)
	if s.proxy != nil && s.proxy.Blocker() != nil {
		entryCount = s.proxy.Blocker().EntryCount()
		blockedTotal = s.proxy.Blocker().BlockedTotal()
		recent = s.proxy.Blocker().RecentBlocked(50)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ip_blocking_enabled": cfg.IPBlockingEnabled,
		"ip_block_action":     cfg.IPBlockAction,
		"allow_private_ips":   cfg.AllowPrivateIPs,
		"ip_blocklists":       cfg.IPBlocklists,
		"ip_blacklist":        cfg.IPBlacklist,
		"ip_whitelist":        cfg.IPWhitelist,
		"entry_count":         entryCount,
		"blocked_total":       blockedTotal,
		"recent_blocked":      recent,
	})
}

func (s *Server) handleUpdateIPBlockSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IPBlockingEnabled bool   `json:"ip_blocking_enabled"`
		IPBlockAction     string `json:"ip_block_action"`
		AllowPrivateIPs   bool   `json:"allow_private_ips"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.IPBlockAction != config.IPBlockAction403 && body.IPBlockAction != config.IPBlockActionDrop {
		writeError(w, http.StatusBadRequest, "Ungültige Aktion (erlaubt: 403, drop)")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Proxy.IPBlockingEnabled = body.IPBlockingEnabled
		c.Proxy.IPBlockAction = body.IPBlockAction
		c.Proxy.AllowPrivateIPs = body.AllowPrivateIPs
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.proxy != nil {
		s.proxy.Rebuild()
	}
	s.handleGetIPBlock(w, r)
}

func (s *Server) handleAddIPBlocklist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		Category    string `json:"category"`
		Description string `json:"description"`
		Enabled     bool   `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(body.Name)
	rawURL := strings.TrimSpace(body.URL)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Name darf nicht leer sein")
		return
	}
	parsedURL, err := url.ParseRequestURI(rawURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine gültige HTTP(S)-URL angeben")
		return
	}
	cat := strings.TrimSpace(body.Category)
	if cat == "" {
		cat = "Custom"
	}

	var created config.IPBlocklistEntry
	err = s.store.Update(func(c *config.Config) error {
		id := makeUniqueIPBlocklistID(name, c.Proxy.IPBlocklists)
		created = config.IPBlocklistEntry{
			ID:          id,
			Name:        name,
			Description: strings.TrimSpace(body.Description),
			Category:    cat,
			URL:         rawURL,
			Enabled:     body.Enabled,
			Builtin:     false,
		}
		c.Proxy.IPBlocklists = append(c.Proxy.IPBlocklists, created)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if created.Enabled && s.proxy != nil && s.proxy.Blocker() != nil {
		refreshed, rerr := s.proxy.Blocker().RefreshList(r.Context(), created.ID)
		if rerr != nil {
			writeJSON(w, http.StatusCreated, map[string]any{
				"blocklist":   refreshed,
				"warning":     rerr.Error(),
				"entry_count": s.proxy.Blocker().EntryCount(),
			})
			return
		}
		created = refreshed
	}

	entryCount := 0
	if s.proxy != nil && s.proxy.Blocker() != nil {
		entryCount = s.proxy.Blocker().EntryCount()
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"blocklist":   created,
		"entry_count": entryCount,
	})
}

func (s *Server) handleToggleIPBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.proxy == nil || s.proxy.Blocker() == nil {
		writeError(w, http.StatusInternalServerError, "IP-Blocker nicht initialisiert")
		return
	}

	updated, err := s.proxy.Blocker().ToggleList(r.Context(), id, body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":       err.Error(),
			"blocklist":   updated,
			"entry_count": s.proxy.Blocker().EntryCount(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"blocklist":   updated,
		"entry_count": s.proxy.Blocker().EntryCount(),
	})
}

func (s *Server) handleRefreshIPBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.proxy == nil || s.proxy.Blocker() == nil {
		writeError(w, http.StatusInternalServerError, "IP-Blocker nicht initialisiert")
		return
	}

	updated, err := s.proxy.Blocker().RefreshList(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":       err.Error(),
			"blocklist":   updated,
			"entry_count": s.proxy.Blocker().EntryCount(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"blocklist":   updated,
		"entry_count": s.proxy.Blocker().EntryCount(),
	})
}

func (s *Server) handleRefreshAllIPBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil || s.proxy.Blocker() == nil {
		writeError(w, http.StatusInternalServerError, "IP-Blocker nicht initialisiert")
		return
	}
	results := s.proxy.Blocker().RefreshAllEnabled(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"results":       results,
		"ip_blocklists": s.store.Snapshot().Proxy.IPBlocklists,
		"entry_count":   s.proxy.Blocker().EntryCount(),
	})
}

func (s *Server) handleDeleteIPBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.Update(func(c *config.Config) error {
		idx := -1
		for i, bl := range c.Proxy.IPBlocklists {
			if bl.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("IP-Blocklist %q nicht gefunden", id)
		}
		c.Proxy.IPBlocklists = append(c.Proxy.IPBlocklists[:idx], c.Proxy.IPBlocklists[idx+1:]...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	if s.proxy != nil && s.proxy.Blocker() != nil {
		s.proxy.Blocker().RemoveCache(id)
		s.proxy.Blocker().Rebuild()
	}
	s.handleGetIPBlock(w, r)
}

func (s *Server) handleAddManualIP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		List string `json:"list"` // "blacklist" or "whitelist"
		CIDR string `json:"cidr"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	norm, err := config.NormalizeIPOrCIDR(body.CIDR)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	list := strings.ToLower(strings.TrimSpace(body.List))
	if list != "blacklist" && list != "whitelist" {
		writeError(w, http.StatusBadRequest, "Parameter 'list' muss 'blacklist' oder 'whitelist' sein")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		if list == "whitelist" {
			c.Proxy.IPWhitelist = append(c.Proxy.IPWhitelist, norm)
			c.Proxy.IPBlacklist = removeString(c.Proxy.IPBlacklist, norm)
		} else {
			c.Proxy.IPBlacklist = append(c.Proxy.IPBlacklist, norm)
			c.Proxy.IPWhitelist = removeString(c.Proxy.IPWhitelist, norm)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.proxy != nil {
		s.proxy.Rebuild()
	}
	s.handleGetIPBlock(w, r)
}

func (s *Server) handleRemoveManualIP(w http.ResponseWriter, r *http.Request) {
	list := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("list")))
	rawCIDR := strings.TrimSpace(r.URL.Query().Get("cidr"))
	if rawCIDR == "" || (list != "blacklist" && list != "whitelist") {
		writeError(w, http.StatusBadRequest, "Parameter 'list' und 'cidr' erforderlich")
		return
	}
	norm, err := config.NormalizeIPOrCIDR(rawCIDR)
	if err != nil {
		norm = rawCIDR
	}

	if err := s.store.Update(func(c *config.Config) error {
		if list == "whitelist" {
			c.Proxy.IPWhitelist = removeString(c.Proxy.IPWhitelist, norm)
		} else {
			c.Proxy.IPBlacklist = removeString(c.Proxy.IPBlacklist, norm)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.proxy != nil {
		s.proxy.Rebuild()
	}
	s.handleGetIPBlock(w, r)
}

func (s *Server) handleTestIPBlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.proxy == nil || s.proxy.Blocker() == nil {
		writeError(w, http.StatusInternalServerError, "IP-Blocker nicht initialisiert")
		return
	}
	res, err := s.proxy.Blocker().CheckIP(body.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":              res,
		"ip_blocking_enabled": s.store.Snapshot().Proxy.IPBlockingEnabled,
	})
}

func makeUniqueIPBlocklistID(name string, existing []config.IPBlocklistEntry) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "ip-list"
	}
	used := make(map[string]struct{}, len(existing))
	for _, bl := range existing {
		used[bl.ID] = struct{}{}
	}
	if _, ok := used[base]; !ok {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, ok := used[cand]; !ok {
			return cand
		}
	}
}

func (s *Server) handleGetTLS(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().TLS
	hasToken := cfg.DNSToken != ""
	safeCfg := cfg
	safeCfg.DNSToken = ""
	safeCfg.DeployTargets = nil
	safeCfg.Certificates = nil

	var certStatus tlsmanager.CertStatus
	if s.tlsMgr != nil {
		certStatus = s.tlsMgr.Status()
	}

	s.tlsMu.Lock()
	running := s.httpsRunning
	httpsErr := s.httpsError
	s.tlsMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"config":        safeCfg,
		"has_dns_token": hasToken,
		"status":        certStatus,
		"https_running": running,
		"https_error":   httpsErr,
		"certificates":  s.buildCertOptions(),
	})
}

func (s *Server) handleUpdateTLS(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.TLSConfig
		Section    string `json:"section,omitempty"` // "https", "acme", or "" (full update)
		ClearToken bool   `json:"clear_token,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().TLS
	var candidate config.TLSConfig
	switch strings.ToLower(strings.TrimSpace(body.Section)) {
	case "https":
		candidate = prev
		candidate.Enabled = body.Enabled
		candidate.RedirectHTTP = body.RedirectHTTP
		candidate.Domain = body.Domain
		if body.DefaultCertID != "" {
			candidate.DefaultCertID = body.DefaultCertID
		}
		if strings.TrimSpace(body.HTTPSAddr) != "" {
			candidate.HTTPSAddr = body.HTTPSAddr
		}
		if strings.TrimSpace(body.HTTPAddr) != "" {
			candidate.HTTPAddr = body.HTTPAddr
		}
	case "acme":
		candidate = prev
		candidate.Email = body.Email
		if strings.TrimSpace(body.CertDir) != "" {
			candidate.CertDir = body.CertDir
		}
		candidate.DNSProvider = body.DNSProvider
		candidate.DNSWebhookURL = body.DNSWebhookURL
		if body.ClearToken {
			candidate.DNSToken = ""
		} else if strings.TrimSpace(body.DNSToken) != "" {
			candidate.DNSToken = body.DNSToken
		}
	default:
		candidate = body.TLSConfig
		if candidate.DNSToken == "" && !body.ClearToken {
			candidate.DNSToken = prev.DNSToken
		}
		candidate.DeployTargets = prev.DeployTargets
		candidate.Certificates = prev.Certificates
		if candidate.DefaultCertID == "" {
			candidate.DefaultCertID = prev.DefaultCertID
		}
	}

	if err := config.ValidateTLSConfig(&candidate); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.TLS = candidate
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var applyErr error
	if strings.EqualFold(strings.TrimSpace(body.Section), "acme") {
		if s.tlsMgr != nil {
			s.tlsMgr.Reload()
		}
	} else {
		applyErr = s.ApplyTLS(r.Context())
	}

	var certStatus tlsmanager.CertStatus
	if s.tlsMgr != nil {
		certStatus = s.tlsMgr.Status()
	}
	s.tlsMu.Lock()
	running := s.httpsRunning
	httpsErr := s.httpsError
	s.tlsMu.Unlock()

	safeCfg := s.store.Snapshot().TLS
	hasToken := safeCfg.DNSToken != ""
	safeCfg.DNSToken = ""
	safeCfg.DeployTargets = nil
	safeCfg.Certificates = nil

	resp := map[string]any{
		"config":        safeCfg,
		"has_dns_token": hasToken,
		"status":        certStatus,
		"https_running": running,
		"https_error":   httpsErr,
		"certificates":  s.buildCertOptions(),
	}
	if applyErr != nil {
		resp["warning"] = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

type safeDeployTarget struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Type               string `json:"type"`
	URL                string `json:"url"`
	CertID             string                          `json:"cert_id,omitempty"`
	Username           string                          `json:"username,omitempty"`
	HasPassword        bool                            `json:"has_password"`
	NodeName           string                          `json:"node_name,omitempty"`
	CertDesc           string                          `json:"cert_desc,omitempty"`
	CertPath           string                          `json:"cert_path,omitempty"`
	KeyPath            string                          `json:"key_path,omitempty"`
	ReloadCmd          string                          `json:"reload_cmd,omitempty"`
	HasP12Password     bool                            `json:"has_p12_password"`
	HasWebhookSecret   bool                            `json:"has_webhook_secret"`
	WebhookHeaders     map[string]string               `json:"webhook_headers,omitempty"`
	WebhookTemplate    string                          `json:"webhook_template,omitempty"`
	SetAsDefault       bool                            `json:"set_as_default"`
	InsecureSkipVerify bool                            `json:"insecure_skip_verify"`
	AutoDeploy         bool                            `json:"auto_deploy"`
	LastDeployed       string                          `json:"last_deployed,omitempty"`
	LastError          string                          `json:"last_error,omitempty"`
	LastVerifyAt       string                          `json:"last_verify_at,omitempty"`
	LastVerifyOK       *bool                           `json:"last_verify_ok,omitempty"`
	LastVerifyMsg      string                          `json:"last_verify_msg,omitempty"`
	RetryCount         int                             `json:"retry_count,omitempty"`
	NextRetryAt        string                          `json:"next_retry_at,omitempty"`
	History            []config.CertDeployHistoryEntry `json:"history,omitempty"`
}

func redactDeployTargets(targets []config.CertDeployTarget) []safeDeployTarget {
	out := make([]safeDeployTarget, 0, len(targets))
	for _, t := range targets {
		out = append(out, safeDeployTarget{
			ID:                 t.ID,
			Name:               t.Name,
			Type:               t.Type,
			URL:                t.URL,
			CertID:             t.CertID,
			Username:           t.Username,
			HasPassword:        t.Password != "",
			NodeName:           t.NodeName,
			CertDesc:           t.CertDesc,
			CertPath:           t.CertPath,
			KeyPath:            t.KeyPath,
			ReloadCmd:          t.ReloadCmd,
			HasP12Password:     t.P12Password != "",
			HasWebhookSecret:   t.WebhookSecret != "",
			WebhookHeaders:     t.WebhookHeaders,
			WebhookTemplate:    t.WebhookTemplate,
			SetAsDefault:       t.SetAsDefault,
			InsecureSkipVerify: t.InsecureSkipVerify,
			AutoDeploy:         t.AutoDeploy,
			LastDeployed:       t.LastDeployed,
			LastError:          t.LastError,
			LastVerifyAt:       t.LastVerifyAt,
			LastVerifyOK:       t.LastVerifyOK,
			LastVerifyMsg:      t.LastVerifyMsg,
			RetryCount:         t.RetryCount,
			NextRetryAt:        t.NextRetryAt,
			History:            t.History,
		})
	}
	return out
}

func (s *Server) handleGetTLSDeploy(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().TLS
	var certStatus tlsmanager.CertStatus
	hasAnyCert := false
	if s.tlsMgr != nil {
		certStatus = s.tlsMgr.Status()
		hasAnyCert = s.tlsMgr.HasAnyCert()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"targets":      redactDeployTargets(cfg.DeployTargets),
		"has_cert":     hasAnyCert,
		"subject":      certStatus.Subject,
		"days_left":    certStatus.DaysLeft,
		"certificates": s.buildCertOptions(),
	})
}

func (s *Server) handleUpsertTLSDeployTarget(w http.ResponseWriter, r *http.Request) {
	var body config.CertDeployTarget
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.CertID = strings.TrimSpace(body.CertID)

	prevTargets := s.store.Snapshot().TLS.DeployTargets
	isExisting := false
	// Preserve existing password and history when editing an existing target without typing a new password.
	if body.ID != "" {
		for _, existing := range prevTargets {
			if existing.ID == body.ID {
				isExisting = true
				if body.Password == "" {
					body.Password = existing.Password
				}
				if body.WebhookSecret == "" {
					body.WebhookSecret = existing.WebhookSecret
				}
				if body.P12Password == "" {
					body.P12Password = existing.P12Password
				}
				body.LastDeployed = existing.LastDeployed
				body.LastError = existing.LastError
				body.LastVerifyAt = existing.LastVerifyAt
				body.LastVerifyOK = existing.LastVerifyOK
				body.LastVerifyMsg = existing.LastVerifyMsg
				body.RetryCount = existing.RetryCount
				body.NextRetryAt = existing.NextRetryAt
				body.History = existing.History
				break
			}
		}
	}

	if err := config.ValidateDeployTarget(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if !isExisting {
		if !s.requireLimit(w, len(prevTargets), license.FreeMaxDeployTargets, "Auto-Deploy-Ziele") {
			return
		}
	}

	if err := s.store.Update(func(c *config.Config) error {
		if body.ID == "" {
			body.ID = makeUniqueDeployTargetID(body.Name, c.TLS.DeployTargets)
		}
		updated := false
		for i := range c.TLS.DeployTargets {
			if c.TLS.DeployTargets[i].ID == body.ID {
				c.TLS.DeployTargets[i] = body
				updated = true
				break
			}
		}
		if !updated {
			c.TLS.DeployTargets = append(c.TLS.DeployTargets, body)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.handleGetTLSDeploy(w, r)
}

func (s *Server) handleDeleteTLSDeployTarget(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Ziel-ID fehlt")
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		next := make([]config.CertDeployTarget, 0, len(c.TLS.DeployTargets))
		for _, t := range c.TLS.DeployTargets {
			if t.ID != id {
				next = append(next, t)
			}
		}
		c.TLS.DeployTargets = next
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetTLSDeploy(w, r)
}

func (s *Server) handleRunTLSDeployTarget(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Ziel-ID fehlt")
		return
	}
	res, err := s.tlsMgr.DeployToTarget(r.Context(), id)
	targets := redactDeployTargets(s.store.Snapshot().TLS.DeployTargets)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":   err.Error(),
			"result":  res,
			"targets": targets,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":  res,
		"targets": targets,
	})
}

func makeUniqueDeployTargetID(name string, existing []config.CertDeployTarget) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "target"
	}
	used := make(map[string]struct{}, len(existing))
	for _, t := range existing {
		used[t.ID] = struct{}{}
	}
	if _, ok := used[base]; !ok {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, ok := used[cand]; !ok {
			return cand
		}
	}
}

func (s *Server) handleObtainTLS(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeError(w, http.StatusInternalServerError, "TLS-Manager nicht initialisiert")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()

	st, err := s.tlsMgr.ObtainNow(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":  err.Error(),
			"status": st,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": st,
	})
}

func (s *Server) handleGetNotify(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().Notify
	safe := cfg
	hasNtfyToken := cfg.NtfyToken != ""
	hasTgToken := cfg.TelegramBotToken != ""
	hasDiscord := cfg.DiscordWebhook != ""
	hasWhToken := cfg.WebhookToken != ""
	safe.NtfyToken = ""
	safe.TelegramBotToken = ""
	safe.DiscordWebhook = ""
	safe.WebhookToken = ""

	history := []notify.DeliveryRecord{}
	if s.notifier != nil {
		history = s.notifier.History()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":              safe,
		"has_ntfy_token":      hasNtfyToken,
		"has_telegram_token":  hasTgToken,
		"has_discord_webhook": hasDiscord,
		"has_webhook_token":   hasWhToken,
		"history":             history,
	})
}

func (s *Server) handleUpdateNotify(w http.ResponseWriter, r *http.Request) {
	var body config.NotifyConfig
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().Notify
	if body.NtfyToken == "" {
		body.NtfyToken = prev.NtfyToken
	}
	if body.TelegramBotToken == "" {
		body.TelegramBotToken = prev.TelegramBotToken
	}
	if body.DiscordWebhook == "" {
		body.DiscordWebhook = prev.DiscordWebhook
	}
	if body.WebhookToken == "" {
		body.WebhookToken = prev.WebhookToken
	}

	if err := config.ValidateNotifyConfig(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Notify = body
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.handleGetNotify(w, r)
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeError(w, http.StatusInternalServerError, "Benachrichtigungs-Manager nicht initialisiert")
		return
	}
	if err := s.notifier.SendTest(r.Context()); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":   err.Error(),
			"history": s.notifier.History(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sent":    true,
		"history": s.notifier.History(),
	})
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	data, err := s.store.ExportJSON()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filename := fmt.Sprintf("local-dns-backup-%s.json", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 5<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Backup konnte nicht gelesen werden")
		return
	}
	if err := s.store.ImportJSON(data); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.blocklist.Rebuild()
	if s.devices != nil {
		s.devices.Rebuild()
		s.devices.ResetHostnameCache()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	if s.tlsMgr != nil {
		_ = s.ApplyTLS(r.Context())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"imported":        true,
		"blocked_domains": s.blocklist.BlockedCount(),
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("ungültiges JSON: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func extractDomainParam(w http.ResponseWriter, r *http.Request) string {
	if d := config.NormalizeDomain(r.URL.Query().Get("domain")); d != "" {
		return d
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(w, r, &body); err == nil {
		return config.NormalizeDomain(body.Domain)
	}
	return ""
}

func removeString(slice []string, target string) []string {
	out := make([]string, 0, len(slice))
	for _, s := range slice {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func makeUniqueID(name string, existing []config.BlocklistEntry) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "custom-list"
	}

	used := make(map[string]struct{}, len(existing))
	for _, bl := range existing {
		used[bl.ID] = struct{}{}
	}
	if _, exists := used[base]; !exists {
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if _, exists := used[candidate]; !exists {
			return candidate
		}
	}
}

func makeUniqueGroupID(name string, existing []config.Group) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "gruppe"
	}

	used := make(map[string]struct{}, len(existing))
	for _, g := range existing {
		used[g.ID] = struct{}{}
	}
	if _, exists := used[base]; !exists {
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if _, exists := used[candidate]; !exists {
			return candidate
		}
	}
}

func filterValidServiceIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		norm := strings.ToLower(strings.TrimSpace(id))
		if _, ok := devices.ServiceByID(norm); ok {
			out = append(out, norm)
		}
	}
	return out
}
