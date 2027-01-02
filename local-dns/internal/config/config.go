package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	BlockModeNull     = "null"
	BlockModeNXDomain = "nxdomain"
	BlockModePage     = "page"

	TLSModeHTTP01 = "http01"
	TLSModeDNS01  = "dns01"
	TLSModeManual = "manual"

	DeployTypeFritzBox  = "fritzbox"
	DeployTypeSynology  = "synology"
	DeployTypeProxmox   = "proxmox"
	DeployTypeTrueNAS   = "truenas"
	DeployTypeOPNsense  = "opnsense"
	DeployTypeUniFi     = "unifi"
	DeployTypeSSH       = "ssh"
	DeployTypeQNAP      = "qnap"
	DeployTypeUnraid    = "unraid"
	DeployTypePfSense   = "pfsense"
	DeployTypeNPM       = "npm"
	DeployTypePortainer = "portainer"
	DeployTypeWebhook   = "webhook"

	GeoIPModeAllow = "allow"
	GeoIPModeBlock = "block"

	IPBlockAction403  = "403"
	IPBlockActionDrop = "drop"

	YouTubeRestrictOff      = ""
	YouTubeRestrictModerate = "moderate"
	YouTubeRestrictStrict   = "strict"

	ClusterRoleStandalone = "standalone"
	ClusterRolePrimary    = "primary"
	ClusterRoleSecondary  = "secondary"
)

// APIToken represents a scoped, revocable bearer token for automations (Home Assistant, Homepage, Dashy, scripts).
// Only the SHA-256 hash of the token is persisted; the plaintext value is shown once upon creation.
type APIToken struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	TokenHash  string   `json:"token_hash"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
}

// UserAccount represents an additional role-scoped dashboard user (admin, parent, viewer).
type UserAccount struct {
	Username     string `json:"username"`
	Role         string `json:"role"` // "admin" | "parent" | "viewer"
	PasswordHash string `json:"password_hash"`
	CreatedAt    string `json:"created_at,omitempty"`
}

// AuthConfig holds optional password protection for the web dashboard and management API.
type AuthConfig struct {
	Enabled      bool          `json:"enabled"`
	Username     string        `json:"username"`
	PasswordHash string        `json:"password_hash,omitempty"`
	TOTPEnabled  bool          `json:"totp_enabled,omitempty"`
	TOTPSecret   string        `json:"totp_secret,omitempty"`
	APITokens    []APIToken    `json:"api_tokens,omitempty"`
	Users        []UserAccount `json:"users,omitempty"`
}

// RemoteDNSClient represents a single mobile/remote device allowed to use DoT (Android Private DNS) or DoH.
type RemoteDNSClient struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Token     string   `json:"token"` // DNS-label-safe 20-char random token [a-z0-9]
	GroupIDs  []string `json:"group_ids"`
	Enabled   bool     `json:"enabled"`
	Notes     string   `json:"notes,omitempty"`
	CreatedAt string   `json:"created_at,omitempty"`
}

// RemoteDNSConfig holds encrypted remote DNS (DoT on :853 & DoH on /dns-query/<token>) settings.
type RemoteDNSConfig struct {
	DoHEnabled bool              `json:"doh_enabled"`
	DoTEnabled bool              `json:"dot_enabled"`
	DoTAddr    string            `json:"dot_addr"`
	BaseDomain string            `json:"base_domain,omitempty"`
	Clients    []RemoteDNSClient `json:"clients"`
}

// HetznerDNSConfig configures direct management of public DNS zones & records at Hetzner
// (supports both the new Hetzner Cloud Console DNS API and legacy Hetzner DNS Console API).
type HetznerDNSConfig struct {
	Mode  string `json:"mode"` // "cloud" (api.hetzner.cloud/v1) or "legacy" (dns.hetzner.com/api/v1)
	Token string `json:"token,omitempty"`
}

// MikroTikConfig configures automatic pulling of DHCP leases (and optionally static DNS entries)
// from a MikroTik RouterOS v7+ router via its built-in REST API (/rest/ip/dhcp-server/lease).
type MikroTikConfig struct {
	Enabled            bool   `json:"enabled"`
	URL                string `json:"url,omitempty"`           // e.g. "https://192.168.88.1" or "http://192.168.88.1"
	Username           string `json:"username,omitempty"`      // RouterOS user with read,rest-api policy
	Password           string `json:"password,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`    // Accept self-signed RouterOS HTTPS cert in LAN
	DomainSuffix       string `json:"domain_suffix,omitempty"` // e.g. "home.arpa" or "lan" (empty = short hostnames only)
	IntervalSeconds    int    `json:"interval_seconds"`        // Sync interval in seconds (default 60)
	SyncDHCPLeases     bool     `json:"sync_dhcp_leases"`          // Pull /rest/ip/dhcp-server/lease
	SyncStaticDNS      bool     `json:"sync_static_dns"`           // Pull /rest/ip/dns/static (A, AAAA, CNAME)
	SyncARP            bool     `json:"sync_arp"`                  // Pull /rest/ip/arp (discovers static-IP devices without DHCP)
	SyncNeighbors      bool     `json:"sync_neighbors"`            // Pull /rest/ip/neighbor (LLDP/MNDP switches, APs, routers)
	UseCommentAsName   bool     `json:"use_comment_as_name"`       // Prefer DHCP lease comment over client host-name
	WriteBackComments  bool     `json:"write_back_comments"`       // Optional: write LocalDNS device names back as DHCP lease comments
	IncludeBoundOnly   bool     `json:"include_bound_only"`       // Only active (bound) leases vs. all static leases
	RegisterDNS        bool     `json:"register_dns"`             // Serve synced leases as local A & PTR DNS records
	AllowedServers     []string `json:"allowed_servers,omitempty"` // Optional whitelist of MikroTik DHCP server names (VLANs)
	AllowedCIDRs       []string `json:"allowed_cidrs,omitempty"`   // Optional whitelist of IPs or CIDR subnets (e.g. 192.168.10.0/24)
}

// FritzBoxConfig configures TR-064 host synchronization and optional router-level WAN timeouts
// against a local AVM FRITZ!Box router.
type FritzBoxConfig struct {
	Enabled            bool   `json:"enabled"`
	Host               string `json:"host,omitempty"`           // e.g. "fritz.box" or "192.168.178.1" or full URL
	Username           string `json:"username,omitempty"`       // FRITZ!Box TR-064 user
	Password           string `json:"password,omitempty"`
	UseHTTPS           bool   `json:"use_https"`                // default true (:49443); false -> :49000
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`     // default true for LAN self-signed cert
	IntervalSeconds    int    `json:"interval_seconds"`         // default 60 (10..3600)
	DomainSuffix       string `json:"domain_suffix,omitempty"`  // optional e.g. "fritz.box" or "lan"
	RegisterDNS        bool   `json:"register_dns"`             // serve synced hosts as local A & PTR records
	IncludeInactive    bool   `json:"include_inactive"`         // include offline known devices
	HardTimeoutEnabled bool   `json:"hard_timeout_enabled"`     // enforce group timeouts via X_AVM-DE_HostFilter:1
}

// DynDNSConfig configures the built-in dynamic DNS updater (IPv64, Hetzner Cloud, Cloudflare, DuckDNS, Custom).
type DynDNSConfig struct {
	Enabled         bool   `json:"enabled"`
	Provider        string `json:"provider"` // "ipv64", "hetzner-cloud", "cloudflare", "duckdns", "custom"
	Domain          string `json:"domain,omitempty"`
	Token           string `json:"token,omitempty"`
	CustomURL       string `json:"custom_url,omitempty"`
	UpdateIPv4      bool   `json:"update_ipv4"`
	UpdateIPv6      bool   `json:"update_ipv6"`
	IntervalMinutes int    `json:"interval_minutes"`
	LastIPv4        string `json:"last_ipv4,omitempty"`
	LastIPv6        string `json:"last_ipv6,omitempty"`
	LastUpdated     string `json:"last_updated,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

// NotifyConfig holds push notification settings (ntfy, Telegram, Discord, Webhook).
type NotifyConfig struct {
	Enabled          bool   `json:"enabled"`
	Provider         string `json:"provider"` // "ntfy", "telegram", "discord", "webhook"
	NtfyURL          string `json:"ntfy_url,omitempty"`
	NtfyToken        string `json:"ntfy_token,omitempty"`
	TelegramBotToken string `json:"telegram_bot_token,omitempty"`
	TelegramChatID   string `json:"telegram_chat_id,omitempty"`
	DiscordWebhook   string `json:"discord_webhook,omitempty"`
	WebhookURL       string `json:"webhook_url,omitempty"`
	WebhookToken     string `json:"webhook_token,omitempty"`
	OnBackendDown    bool   `json:"on_backend_down"`
	OnBackendUp      bool   `json:"on_backend_up"`
	OnTLSEvent       bool   `json:"on_tls_event"`
	OnDNSRebinding   bool   `json:"on_dns_rebinding"`
	OnSyncError      bool   `json:"on_sync_error"`
	OnNewDevice         bool   `json:"on_new_device"`
	OnAnomaly           bool   `json:"on_anomaly"`
	OnThreatDetected    bool   `json:"on_threat_detected"`
	AnomalyQPM          int    `json:"anomaly_qpm,omitempty"`          // Queries/min per client threshold (default 300)
	WeeklyReportEnabled bool   `json:"weekly_report_enabled"`          // Opt-in (default false — never spams Discord)
	WeeklyReportDay     int    `json:"weekly_report_day"`              // 0=Sunday .. 6=Saturday
	WeeklyReportHour    int    `json:"weekly_report_hour"`             // 0..23
	LastWeeklyReport    string `json:"last_weekly_report,omitempty"`
}

// UptimeTarget configures a monitored LAN host (TCP reachability check + optional Wake-on-LAN MAC).
type UptimeTarget struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Host         string `json:"host"`
	Port         int    `json:"port"`                    // TCP port to probe (e.g. 443, 80, 22, 8006, 8123)
	MAC          string `json:"mac,omitempty"`           // Optional MAC address for Wake-on-LAN button
	Enabled      bool   `json:"enabled"`
	NotifyOnDown bool   `json:"notify_on_down"`
}

// BackupConfig configures scheduled automatic config.json snapshots with rotation.
type BackupConfig struct {
	Enabled        bool   `json:"enabled"`
	IntervalHours  int    `json:"interval_hours"`  // default 24 (daily)
	RetentionCount int    `json:"retention_count"` // default 14 snapshots
	Dir            string `json:"dir,omitempty"`   // empty = <cache_dir>/backups
	NotifyOnBackup bool   `json:"notify_on_backup"`
}

// UpdateConfig configures GitHub Releases update checking and hardened systemd auto-updates.
type UpdateConfig struct {
	Enabled            bool   `json:"enabled"`
	AutoInstall        bool   `json:"auto_install"`
	IncludePrereleases bool   `json:"include_prereleases"`    // follow beta/RC pre-releases in addition to latest stable
	GitHubRepo         string `json:"github_repo"`            // e.g. "Niemand2006/local-dns"
	GitHubToken        string `json:"github_token,omitempty"` // optional read-only token for private repos
	CheckIntervalHours int    `json:"check_interval_hours"`   // default 6
	NotifyOnUpdate     bool   `json:"notify_on_update"`
	AutoUpdatePeers    bool   `json:"auto_update_peers"` // on Primary: automatically trigger Secondary cluster updates after upgrading
}

// MQTTConfig configures optional Home Assistant MQTT Discovery & live stats/pause integration.
type MQTTConfig struct {
	Enabled            bool   `json:"enabled"`
	Broker             string `json:"broker,omitempty"`           // e.g. "tcp://192.168.1.10:1883" or "tls://broker:8883"
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	ClientID           string `json:"client_id,omitempty"`        // default "localdns"
	BaseTopic          string `json:"base_topic,omitempty"`       // default "localdns"
	DiscoveryPrefix    string `json:"discovery_prefix,omitempty"` // default "homeassistant"
	PublishIntervalSec int    `json:"publish_interval_sec"`       // default 30 (min 5)
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
}

// DefaultDNSAllowedCIDRs returns the default private LAN / VPN / loopback subnets permitted on plain port 53.
func DefaultDNSAllowedCIDRs() []string {
	return []string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
		"fe80::/10",
	}
}

// CertDeployHistoryEntry stores one historical deployment attempt for a CertDeployTarget.
type CertDeployHistoryEntry struct {
	Timestamp string `json:"timestamp"`
	Trigger   string `json:"trigger"` // "auto", "manual", "retry", "dry-run"
	Success   bool   `json:"success"`
	Message   string `json:"message"`
}

// CertDeployTarget configures a 1-click / auto-renew certificate deployment target
// (FRITZ!Box, Synology NAS, Proxmox VE, TrueNAS, OPNsense, UniFi, SSH/Linux, QNAP, Unraid, pfSense, NPM, Portainer, or HTTP Webhook).
type CertDeployTarget struct {
	ID                 string                   `json:"id"`
	Name               string                   `json:"name"`
	Type               string                   `json:"type"`
	CertID             string                   `json:"cert_id,omitempty"` // "" or "default" = primary TLS cert; otherwise ManagedCertificate.ID
	URL                string                   `json:"url"`
	Username           string                   `json:"username,omitempty"`
	Password           string                   `json:"password,omitempty"`
	NodeName           string                   `json:"node_name,omitempty"`       // Proxmox VE node name (optional: auto-detects first node)
	CertDesc           string                   `json:"cert_desc,omitempty"`       // Synology/TrueNAS/NPM cert name or UniFi/SSH SHA256 host key fingerprint
	CertPath           string                   `json:"cert_path,omitempty"`       // Generic SSH: remote fullchain PEM path
	KeyPath            string                   `json:"key_path,omitempty"`        // Generic SSH: remote private key PEM path
	ReloadCmd          string                   `json:"reload_cmd,omitempty"`      // Generic SSH: optional command after install (e.g. systemctl reload nginx)
	P12Password        string                   `json:"p12_password,omitempty"`    // Optional PKCS#12 password for export / webhook payload
	WebhookSecret      string                   `json:"webhook_secret,omitempty"`  // Optional HMAC-SHA256 signing secret (X-LocalDNS-Signature)
	WebhookHeaders     map[string]string        `json:"webhook_headers,omitempty"` // Optional custom HTTP headers for webhook
	WebhookTemplate    string                   `json:"webhook_template,omitempty"`// Optional custom JSON/text template ({{cert_pem}}, {{key_pem}}, {{fullchain_pem}}, {{p12_base64}}, {{subject}}, {{not_after}})
	SetAsDefault       bool                     `json:"set_as_default"`            // Synology/TrueNAS: mark as default/UI cert; UniFi/SSH: chattr +i
	InsecureSkipVerify bool                     `json:"insecure_skip_verify"`      // Allow self-signed TLS / unpinned SSH host key on LAN targets
	AutoDeploy         bool                     `json:"auto_deploy"`               // Auto-deploy after Let's Encrypt renewal
	LastDeployed       string                   `json:"last_deployed,omitempty"`
	LastError          string                   `json:"last_error,omitempty"`
	LastVerifyAt       string                   `json:"last_verify_at,omitempty"`
	LastVerifyOK       *bool                    `json:"last_verify_ok,omitempty"`
	LastVerifyMsg      string                   `json:"last_verify_msg,omitempty"`
	RetryCount         int                      `json:"retry_count,omitempty"`
	NextRetryAt        string                   `json:"next_retry_at,omitempty"`
	History            []CertDeployHistoryEntry `json:"history,omitempty"`
}

// ManagedCertificate represents an additional independent TLS certificate
// (e.g. separate wildcard for Android DoT, a second domain, or an app-specific cert)
// with independent Let's Encrypt auto-renewal and per-route / per-deploy-target binding.
type ManagedCertificate struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Mode          string   `json:"mode"` // "dns01", "http01", "manual"
	Domains       []string `json:"domains"`
	Email         string   `json:"email,omitempty"`
	DNSProvider   string   `json:"dns_provider,omitempty"` // empty = inherit global TLS.DNSProvider & TLS.DNSToken
	DNSToken      string   `json:"dns_token,omitempty"`
	DNSWebhookURL string   `json:"dns_webhook_url,omitempty"`
	CertFile      string   `json:"cert_file,omitempty"`
	KeyFile       string   `json:"key_file,omitempty"`
	Staging       bool     `json:"staging"`
	AutoRenew     bool     `json:"auto_renew"`
}

// TLSConfig holds HTTPS & Let's Encrypt settings for the web interface.
type TLSConfig struct {
	Enabled       bool                 `json:"enabled"`
	Mode          string               `json:"mode"` // "http01", "dns01", "manual"
	HTTPSAddr     string               `json:"https_addr"`
	HTTPAddr      string               `json:"http_addr"`
	RedirectHTTP  bool                 `json:"redirect_http"`
	Domain        string               `json:"domain,omitempty"`
	ExtraDomains  []string             `json:"extra_domains,omitempty"` // Additional SANs & wildcards (e.g. "*.example.org")
	Email         string               `json:"email,omitempty"`
	Staging       bool                 `json:"staging"`
	CertDir       string               `json:"cert_dir"`
	DNSProvider   string               `json:"dns_provider,omitempty"` // "cloudflare", "duckdns", "hetzner-cloud", "hetzner", "webhook"
	DNSToken      string               `json:"dns_token,omitempty"`
	DNSWebhookURL string               `json:"dns_webhook_url,omitempty"`
	CertFile      string               `json:"cert_file,omitempty"`
	KeyFile       string               `json:"key_file,omitempty"`
	DefaultCertID     string               `json:"default_cert_id,omitempty"`
	DeployWindowStart string               `json:"deploy_window_start,omitempty"` // optional "HH:MM" (e.g. "03:00")
	DeployWindowEnd   string               `json:"deploy_window_end,omitempty"`   // optional "HH:MM" (e.g. "05:00")
	Certificates      []ManagedCertificate `json:"certificates,omitempty"`
	DeployTargets     []CertDeployTarget   `json:"deploy_targets,omitempty"`
}

// EffectiveDefaultCert returns the designated default certificate from Certificates
// (falling back to the first configured certificate if DefaultCertID is empty or missing).
func (t TLSConfig) EffectiveDefaultCert() *ManagedCertificate {
	if len(t.Certificates) == 0 {
		return nil
	}
	if id := strings.TrimSpace(t.DefaultCertID); id != "" {
		for i := range t.Certificates {
			if t.Certificates[i].ID == id {
				mc := t.Certificates[i]
				return &mc
			}
		}
	}
	mc := t.Certificates[0]
	return &mc
}

// PrimaryHost returns the primary non-wildcard hostname configured for HTTPS/Admin-UI,
// falling back to the first domain of the default certificate.
func (t TLSConfig) PrimaryHost() string {
	if d := strings.TrimPrefix(NormalizeDomain(t.Domain), "*."); d != "" {
		return d
	}
	if def := t.EffectiveDefaultCert(); def != nil {
		for _, dom := range def.Domains {
			norm := NormalizeDomain(dom)
			if norm != "" && !strings.HasPrefix(norm, "*.") {
				return norm
			}
		}
		for _, dom := range def.Domains {
			if stripped := strings.TrimPrefix(NormalizeDomain(dom), "*."); stripped != "" {
				return stripped
			}
		}
	}
	return ""
}

// BlocklistEntry describes a single clickable blocklist source.
type BlocklistEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
	DomainCount int    `json:"domain_count"`
	LastUpdated string `json:"last_updated,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

const (
	LocalRecordScopeAll    = "all"
	LocalRecordScopeLAN    = "lan"
	LocalRecordScopeRemote = "remote"
)

// NormalizeLocalRecordScope returns "lan", "remote", or "all".
func NormalizeLocalRecordScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case LocalRecordScopeLAN:
		return LocalRecordScopeLAN
	case LocalRecordScopeRemote:
		return LocalRecordScopeRemote
	default:
		return LocalRecordScopeAll
	}
}

// LocalRecord describes a custom local DNS entry (A, AAAA, or CNAME).
// Domain may be an exact hostname (e.g. "nas.home.arpa") or a wildcard (e.g. "*.lab.local").
// Scope enables Split-Horizon DNS: ""/"all" (everywhere), "lan" (local UDP/TCP only), "remote" (DoT/DoH only).
type LocalRecord struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	TTL    uint32 `json:"ttl"`
	Scope  string `json:"scope,omitempty"`
}

// TempAllowRule grants a time-limited allow exception for a single domain (or "*" for full bypass)
// globally, for a specific group, or for a specific device MAC / client IP.
type TempAllowRule struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`               // normalized domain or "*" (bypass blocking)
	GroupID   string `json:"group_id,omitempty"`   // optional: restrict to group ID
	DeviceMAC string `json:"device_mac,omitempty"` // optional: restrict to device MAC or remote client ID
	ClientIP  string `json:"client_ip,omitempty"`  // optional: restrict to client IP
	Note      string `json:"note,omitempty"`
	ExpiresAt string `json:"expires_at"` // RFC3339 UTC timestamp
}

// ExpiryTime parses ExpiresAt as UTC time.
func (r TempAllowRule) ExpiryTime() (time.Time, bool) {
	if strings.TrimSpace(r.ExpiresAt) == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(r.ExpiresAt))
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// IsActiveAt reports whether the temporary allow rule is still valid at the given time.
func (r TempAllowRule) IsActiveAt(now time.Time) bool {
	exp, ok := r.ExpiryTime()
	return ok && now.Before(exp)
}

// ConditionalForward routes queries for a specific domain suffix to a dedicated DNS server.
type ConditionalForward struct {
	Domain string `json:"domain"`
	Server string `json:"server"`
}

// GroupSchedule defines a recurring weekly time window during which a group's rules are active.
// Days uses Go's time.Weekday numbering: 0=Sunday .. 6=Saturday. Empty Days means every day.
// StartTime and EndTime use 24-hour "HH:MM" format. Overnight windows (e.g. 20:00 -> 07:00) are supported.
type GroupSchedule struct {
	Enabled   bool   `json:"enabled"`
	Days      []int  `json:"days"`
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
}

// IsActiveAt reports whether the schedule is active at the given local timestamp.
// If the schedule is nil or disabled, the group rules are always active (24/7).
func (s *GroupSchedule) IsActiveAt(now time.Time) bool {
	if s == nil || !s.Enabled {
		return true
	}

	startMin, ok1 := parseClockMinutes(s.StartTime)
	endMin, ok2 := parseClockMinutes(s.EndTime)
	if !ok1 || !ok2 {
		return true
	}
	if startMin == endMin {
		// Equal start & end means full 24h on the selected days.
		return s.hasDay(int(now.Weekday()))
	}

	curMin := now.Hour()*60 + now.Minute()
	today := int(now.Weekday())

	if startMin < endMin {
		// Same-day window (e.g. 08:00 -> 14:00)
		return s.hasDay(today) && curMin >= startMin && curMin < endMin
	}

	// Overnight window (e.g. 20:00 -> 07:00):
	// Active on selected day from startMin..23:59, AND on the following morning 00:00..endMin.
	if curMin >= startMin {
		return s.hasDay(today)
	}
	if curMin < endMin {
		yesterday := (today + 6) % 7
		return s.hasDay(yesterday)
	}
	return false
}

func (s *GroupSchedule) hasDay(day int) bool {
	if len(s.Days) == 0 {
		return true
	}
	for _, d := range s.Days {
		if d == day {
			return true
		}
	}
	return false
}

// ValidateSchedule normalizes and validates a GroupSchedule.
func ValidateSchedule(s *GroupSchedule) error {
	if s == nil {
		return nil
	}
	s.StartTime = strings.TrimSpace(s.StartTime)
	s.EndTime = strings.TrimSpace(s.EndTime)

	if s.StartTime == "" {
		s.StartTime = "20:00"
	}
	if s.EndTime == "" {
		s.EndTime = "07:00"
	}
	if _, ok := parseClockMinutes(s.StartTime); !ok {
		return fmt.Errorf("ungültige Startzeit %q (Format HH:MM)", s.StartTime)
	}
	if _, ok := parseClockMinutes(s.EndTime); !ok {
		return fmt.Errorf("ungültige Endzeit %q (Format HH:MM)", s.EndTime)
	}

	seen := make(map[int]struct{}, len(s.Days))
	cleaned := make([]int, 0, len(s.Days))
	for _, d := range s.Days {
		if d < 0 || d > 6 {
			return fmt.Errorf("ungültiger Wochentag %d (erlaubt: 0=So .. 6=Sa)", d)
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		cleaned = append(cleaned, d)
	}
	sort.Ints(cleaned)
	s.Days = cleaned
	return nil
}

func parseClockMinutes(hhmm string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(hhmm), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// GroupTimeBudget defines a daily, weekly, and/or monthly usage quota (in minutes) for services/domains in a group.
type GroupTimeBudget struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Services          []string `json:"services,omitempty"`
	CustomDomains     []string `json:"custom_domains,omitempty"`
	DailyMinutes      int      `json:"daily_minutes"`
	WeeklyMinutes     int      `json:"weekly_minutes,omitempty"`  // 0 = off, 1..10080 (7*1440)
	MonthlyMinutes    int      `json:"monthly_minutes,omitempty"` // 0 = off, 1..44640 (31*1440)
	Enabled           bool     `json:"enabled"`
	BonusDate         string   `json:"bonus_date,omitempty"`         // YYYY-MM-DD (server local time)
	BonusMinutes      int      `json:"bonus_minutes,omitempty"`      // Extra minutes granted for BonusDate
	ResetAt           string   `json:"reset_at,omitempty"`           // RFC3339: resets today's usage before this time (cluster-syncable)
	NotifyOnExhausted bool     `json:"notify_on_exhausted,omitempty"`
}

// TimeVoucher is a one-time redeemable reward code (e.g. "BONUS-4821") for /blocked.
type TimeVoucher struct {
	Code      string `json:"code"`
	Label     string `json:"label,omitempty"`
	Kind      string `json:"kind"` // "service_allow", "budget_bonus", "domain_allow"
	GroupID   string `json:"group_id,omitempty"`
	BudgetID  string `json:"budget_id,omitempty"`
	ServiceID string `json:"service_id,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Minutes   int    `json:"minutes"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
	UsedAt    string `json:"used_at,omitempty"`
	UsedBy    string `json:"used_by,omitempty"`
}

// VoucherTemplate is a reusable task/reward template to issue one or more TimeVouchers in 1 click.
type VoucherTemplate struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Kind          string `json:"kind"` // "service_allow", "budget_bonus", "domain_allow"
	GroupID       string `json:"group_id,omitempty"`
	BudgetID      string `json:"budget_id,omitempty"`
	ServiceID     string `json:"service_id,omitempty"`
	Domain        string `json:"domain,omitempty"`
	Minutes       int    `json:"minutes"`
	ExpiresInDays int    `json:"expires_in_days,omitempty"`
}

// ChoreTask defines a reusable household/school task children can mark done to earn Sparkonto minutes.
type ChoreTask struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Icon      string `json:"icon,omitempty"`
	Minutes   int    `json:"minutes"`
	GroupID   string `json:"group_id,omitempty"`
	MaxPerDay int    `json:"max_per_day,omitempty"` // default 1
	Enabled   bool   `json:"enabled"`
}

// ChoreClaim records a child's completion claim for a ChoreTask awaiting parent confirmation.
type ChoreClaim struct {
	ID          string `json:"id"`
	TaskID      string `json:"task_id"`
	TaskTitle   string `json:"task_title"`
	TaskIcon    string `json:"task_icon,omitempty"`
	GroupID     string `json:"group_id"`
	GroupName   string `json:"group_name,omitempty"`
	Minutes     int    `json:"minutes"`
	ClaimedBy   string `json:"claimed_by,omitempty"`
	ClientIP    string `json:"client_ip,omitempty"`
	Note        string `json:"note,omitempty"`
	Status      string `json:"status"` // "pending", "approved", "denied"
	CreatedAt   string `json:"created_at"`
	DecidedAt   string `json:"decided_at,omitempty"`
	DecidedBy   string `json:"decided_by,omitempty"`
	ParentReply string `json:"parent_reply,omitempty"`
}

// BankTransaction records one credit or withdrawal on a group's Medienzeit-Sparkonto.
type BankTransaction struct {
	ID           string `json:"id"`
	Timestamp    string `json:"timestamp"`
	DeltaMinutes int    `json:"delta_minutes"`
	BalanceAfter int    `json:"balance_after"`
	Reason       string `json:"reason"`
	Actor        string `json:"actor,omitempty"`
}

// CustomService defines a user-created 1-click blockable service usable in groups, budgets, vouchers, and portals.
type CustomService struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category,omitempty"`
	Icon     string   `json:"icon,omitempty"`
	Domains  []string `json:"domains"`
}

// Group defines a device group with per-group blocked services, custom domains,
// SafeSearch / YouTube Restricted Mode, optional schedule, and daily time budgets.
type Group struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Description       string            `json:"description,omitempty"`
	BlockedServices   []string          `json:"blocked_services"`
	CustomBlocked     []string          `json:"custom_blocked"`
	CustomAllowed     []string          `json:"custom_allowed,omitempty"`
	BypassBlocklists  bool              `json:"bypass_blocklists"`
	BypassUntil       string            `json:"bypass_until,omitempty"` // RFC3339 temporary pause timestamp for dashboard quick-toggle
	FocusUntil          string            `json:"focus_until,omitempty"`    // RFC3339 temporary focus/study mode timestamp (blocks distractions)
	TimeoutUntil          string            `json:"timeout_until,omitempty"`           // RFC3339 temporary full internet timeout timestamp (e.g. mealtime)
	TimeoutReason         string            `json:"timeout_reason,omitempty"`          // Optional label shown on /blocked during timeout
	ScheduleOverrideUntil string            `json:"schedule_override_until,omitempty"` // RFC3339 one-time bedtime/schedule extension timestamp
	BankMinutes           int               `json:"bank_minutes,omitempty"`            // Saved Medienzeit-Sparkonto balance in minutes
	BankMaxMinutes        int               `json:"bank_max_minutes,omitempty"`        // Optional cap for Sparkonto (default 240)
	BankHistory           []BankTransaction `json:"bank_history,omitempty"`            // Recent Sparkonto transactions (newest kept, max 40)
	SafeSearch        bool              `json:"safe_search"`
	YouTubeRestricted string            `json:"youtube_restricted,omitempty"` // "", "moderate", "strict"
	Upstreams           []string          `json:"upstreams,omitempty"`          // Optional per-group custom upstream DNS resolvers
	Schedule            *GroupSchedule    `json:"schedule,omitempty"`
	TimeBudgets         []GroupTimeBudget `json:"time_budgets,omitempty"`
	AllowPortalRequests bool              `json:"allow_portal_requests,omitempty"` // Allow other LAN devices to pick this group's devices on /blocked
}

// Device identifies a LAN client by its MAC address and assigns it to one or more groups.
type Device struct {
	MAC      string   `json:"mac"`
	Name     string   `json:"name"`
	GroupIDs []string `json:"group_ids"`
	LastIP   string   `json:"last_ip,omitempty"`
	Notes    string   `json:"notes,omitempty"`
}

// ProxyRoute maps a hostname (and optional path prefix) to an internal backend HTTP(S) service.
type ProxyRoute struct {
	ID                 string            `json:"id"`
	Domain             string            `json:"domain"`
	PathPrefix         string            `json:"path_prefix,omitempty"`
	Target             string            `json:"target"`
	Enabled            bool              `json:"enabled"`
	ForceHTTPS         bool              `json:"force_https"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify"`
	PreserveHost       bool              `json:"preserve_host"`
	AutoTLS            bool              `json:"auto_tls"`
	CertID             string            `json:"cert_id,omitempty"` // "" = auto SNI match; otherwise bind ManagedCertificate.ID
	AuthEnabled        bool              `json:"auth_enabled"`
	AuthUsername       string            `json:"auth_username,omitempty"`
	AuthPasswordHash   string            `json:"auth_password_hash,omitempty"`
	AuthBypassLAN      bool              `json:"auth_bypass_lan"`
	MaintenanceMode    bool              `json:"maintenance_mode"`
	MaintenanceMsg     string            `json:"maintenance_msg,omitempty"`
	AllowedIPs         []string          `json:"allowed_ips,omitempty"`
	CustomHeaders      map[string]string `json:"custom_headers,omitempty"`
	Notes              string            `json:"notes,omitempty"`
}

// IPBlocklistEntry describes a downloadable IP/CIDR blocklist (e.g. from IPv64.net) for the reverse proxy.
type IPBlocklistEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
	EntryCount  int    `json:"entry_count"`
	LastUpdated string `json:"last_updated,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// ProxyConfig holds settings for the built-in HTTP/HTTPS reverse proxy, health checks,
// IP firewall, GeoIP country filter, rate limiting, and auto-ban (Mini-Fail2Ban).
type ProxyConfig struct {
	Enabled            bool               `json:"enabled"`
	HTTPAddr           string             `json:"http_addr"`
	ServerIP           string             `json:"server_ip,omitempty"`
	HealthCheckSeconds int                `json:"health_check_seconds"` // 0 = disabled, default 30
	Routes             []ProxyRoute       `json:"routes"`
	IPBlockingEnabled  bool               `json:"ip_blocking_enabled"`
	IPBlockAction      string             `json:"ip_block_action"`
	AllowPrivateIPs    bool               `json:"allow_private_ips"`
	IPBlocklists       []IPBlocklistEntry `json:"ip_blocklists"`
	IPBlacklist        []string           `json:"ip_blacklist"`
	IPWhitelist        []string           `json:"ip_whitelist"`
	RateLimitEnabled   bool               `json:"rate_limit_enabled"`
	RateLimitRPM       int                `json:"rate_limit_rpm"`
	AutoBanEnabled     bool               `json:"auto_ban_enabled"`
	AutoBanThreshold   int                `json:"auto_ban_threshold"`
	AutoBanWindowSec   int                `json:"auto_ban_window_sec"`
	AutoBanDurationMin int                `json:"auto_ban_duration_min"`
	AutoBanNotify      bool               `json:"auto_ban_notify"`
	GeoIPEnabled       bool               `json:"geoip_enabled"`
	GeoIPMode          string             `json:"geoip_mode"` // "allow" or "block"
	GeoIPCountries     []string           `json:"geoip_countries"`
}

// ClusterSyncScopes controls which configuration sections a Secondary site accepts from its Primary.
// Site-local settings (router_addr, ports, DynDNS, local cert deploy targets, auth, node identity) are never overwritten.
type ClusterSyncScopes struct {
	SyncBlocklists   bool `json:"sync_blocklists"`
	SyncGroups       bool `json:"sync_groups"`
	SyncDevices      bool `json:"sync_devices"`
	SyncRemoteDNS    bool `json:"sync_remote_dns"`
	SyncIPFirewall   bool `json:"sync_ip_firewall"`
	SyncUpstreams    bool `json:"sync_upstreams"`
	SyncTLSCert       bool `json:"sync_tls_cert"`
	SyncDeployTargets bool `json:"sync_deploy_targets"`
	SyncLocalRecords  bool `json:"sync_local_records"`
	SyncProxyRoutes  bool `json:"sync_proxy_routes"`
	SyncNotify       bool `json:"sync_notify"`
	SyncHetznerDNS   bool `json:"sync_hetzner_dns"`
}

// DefaultClusterScopes returns safe defaults for Multi-Site synchronization across different subnets.
func DefaultClusterScopes() ClusterSyncScopes {
	return ClusterSyncScopes{
		SyncBlocklists:   true,
		SyncGroups:       true,
		SyncDevices:      true,
		SyncRemoteDNS:    true,
		SyncIPFirewall:   true,
		SyncUpstreams:    true,
		SyncTLSCert:      true,
		SyncLocalRecords: false,
		SyncProxyRoutes:  false,
	}
}

// ClusterPeerConfig defines an optional Push target on a Primary node (e.g. reachable over Site-to-Site VPN or HTTPS).
type ClusterPeerConfig struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	Enabled            bool   `json:"enabled"`
}

// ClusterFailoverConfig enables automatic Multi-Site DNS Failover on a Secondary when its Primary goes offline.
type ClusterFailoverConfig struct {
	Enabled            bool   `json:"enabled"`
	ThresholdFailures  int    `json:"threshold_failures"` // consecutive failed primary checks before failover (default 3)
	Provider           string `json:"provider"`           // ipv64, hetzner-cloud, cloudflare, duckdns, custom
	Domain             string `json:"domain"`
	Token              string `json:"token,omitempty"`
	CustomURL          string `json:"custom_url,omitempty"`
	UpdateIPv4         bool   `json:"update_ipv4"`
	UpdateIPv6         bool   `json:"update_ipv6"`
	FailbackOnRecovery bool   `json:"failback_on_recovery"`        // tell Primary to reclaim DNS via its DynDNS once back online
	MultiIPActive      bool   `json:"multi_ip_active,omitempty"`   // Active-Active: publish both Primary & Secondary public IPs (Hetzner Cloud / Cloudflare)
	PrimaryPublicIP    string `json:"primary_public_ip,omitempty"` // Optional manual override for Primary's public IPv4 (empty = auto via Cluster Sync)
}

// ClusterConfig configures Multi-Site Primary / Secondary synchronization across different subnets.
type ClusterConfig struct {
	Role                string                `json:"role"` // "standalone", "primary", "secondary"
	NodeID              string                `json:"node_id"`
	NodeName            string                `json:"node_name"`
	SiteLabel           string                `json:"site_label,omitempty"`
	SharedSecret        string                `json:"shared_secret,omitempty"`
	PrimaryURL          string                `json:"primary_url,omitempty"`
	InsecureSkipVerify  bool                  `json:"insecure_skip_verify"`
	PollIntervalSeconds int                   `json:"poll_interval_seconds"`
	Scopes              ClusterSyncScopes     `json:"scopes"`
	Failover            ClusterFailoverConfig `json:"failover"`
	NotifyOnOffline     bool                  `json:"notify_on_offline"`
	Peers               []ClusterPeerConfig   `json:"peers"`
}

// Config holds the persistent server configuration stored in config.json.
type Config struct {
	DNSAddr                  string               `json:"dns_addr"`
	WebAddr                  string               `json:"web_addr"`
	Upstreams                []string             `json:"upstreams"`
	SmartUpstreamEnabled     bool                 `json:"smart_upstream_enabled"`
	BlockingEnabled          bool                 `json:"blocking_enabled"`
	CNAMECloakingEnabled     bool                 `json:"cname_cloaking_enabled"`
	DNSRebindingProtection   bool                 `json:"dns_rebinding_protection"`
	DNSRebindingAllowlist    []string             `json:"dns_rebinding_allowlist,omitempty"`
	BlockFirefoxCanary       bool                 `json:"block_firefox_canary"`
	BlockApplePrivateRelay   bool                 `json:"block_apple_private_relay"`
	BlockDDR                 bool                 `json:"block_ddr"`
	BlockPageEnabled         bool                 `json:"block_page_enabled,omitempty"`
	BlockPageURL             string               `json:"block_page_url,omitempty"`      // Public/LAN base URL used in approval links
	BlockPageIP              string               `json:"block_page_ip,omitempty"`       // Optional IPv4 returned when block_mode == "page"
	BlockPageHTTPSCA         bool                 `json:"block_page_https_ca,omitempty"` // Optional local Root-CA for HTTPS blockpage SNI certs
	BlockPageTitle           string               `json:"block_page_title,omitempty"`          // Optional custom heading for /blocked portal
	BlockPageTheme           string               `json:"block_page_theme,omitempty"`          // Optional default theme: "dark" (default) or "light"
	BlockPageParentPINHash   string               `json:"block_page_parent_pin_hash,omitempty"` // Optional bcrypt hash for 4-8 digit Parent PIN on /blocked
	Vouchers                 []TimeVoucher        `json:"vouchers,omitempty"`                   // Redeemable one-time bonus/unlock codes for /blocked
	VoucherTemplates         []VoucherTemplate    `json:"voucher_templates,omitempty"`          // Reusable task/reward voucher templates
	ChoreTasks               []ChoreTask          `json:"chore_tasks,omitempty"`                // Reusable chores rewarded with Sparkonto minutes
	ChoreClaims              []ChoreClaim         `json:"chore_claims,omitempty"`               // Child chore completion claims awaiting parent decision
	CustomServices           []CustomService      `json:"custom_services,omitempty"`            // User-defined 1-click blockable services
	DismissedMACs            []string             `json:"dismissed_macs,omitempty"`             // Known MACs dismissed from the unknown-device guard banner
	OnboardingCompleted      bool                 `json:"onboarding_completed,omitempty"`       // Whether the first-run setup wizard was completed or skipped
	HolidayModeUntil         string               `json:"holiday_mode_until,omitempty"`         // RFC3339 global weekend/holiday mode relaxing daily time budgets
	HolidayModeLabel         string               `json:"holiday_mode_label,omitempty"`         // Optional label (e.g. "Wochenende", "Osterferien")
	ThreatDetectionEnabled   bool                 `json:"threat_detection_enabled"`
	ThreatAutoBlock          bool                 `json:"threat_auto_block"`
	DNSACLEnabled            bool                 `json:"dns_acl_enabled"`
	DNSAllowedCIDRs          []string             `json:"dns_allowed_cidrs,omitempty"`
	PauseUntil               string               `json:"pause_until,omitempty"`
	BlockMode                string               `json:"block_mode"`
	CacheDir                 string               `json:"cache_dir"`
	CacheEnabled             bool                 `json:"cache_enabled"`
	CacheMaxEntries          int                  `json:"cache_max_entries"`
	CacheMinTTLSec           int                  `json:"cache_min_ttl_sec"`
	CacheMaxTTLSec           int                  `json:"cache_max_ttl_sec"`
	CachePrefetchEnabled     bool                 `json:"cache_prefetch_enabled"`
	CacheServeStaleEnabled   bool                 `json:"cache_serve_stale_enabled"`
	CacheServeStaleMaxAgeSec int                  `json:"cache_serve_stale_max_age_sec"`
	QueryLogRetentionDays    int                  `json:"query_log_retention_days"`
	AutoUpdateHours          int                  `json:"auto_update_hours"`
	RouterAddr               string               `json:"router_addr,omitempty"`
	Backup                   BackupConfig         `json:"backup"`
	Update                   UpdateConfig         `json:"update"`
	Blocklists               []BlocklistEntry     `json:"blocklists"`
	Whitelist                []string             `json:"whitelist"`
	Blacklist                []string             `json:"blacklist"`
	RegexBlacklist           []string             `json:"regex_blacklist"`
	TempAllows               []TempAllowRule      `json:"temp_allows,omitempty"`
	LocalRecords             []LocalRecord        `json:"local_records"`
	ConditionalForwards      []ConditionalForward `json:"conditional_forwards"`
	Groups                   []Group              `json:"groups"`
	Devices                  []Device             `json:"devices"`
	TLS                      TLSConfig            `json:"tls"`
	Proxy                    ProxyConfig          `json:"proxy"`
	RemoteDNS                RemoteDNSConfig      `json:"remote_dns"`
	DynDNS                   DynDNSConfig         `json:"dyndns"`
	HetznerDNS               HetznerDNSConfig     `json:"hetzner_dns"`
	MikroTik                 MikroTikConfig       `json:"mikrotik"`
	FritzBox                 FritzBoxConfig       `json:"fritzbox"`
	Cluster                  ClusterConfig        `json:"cluster"`
	Notify                   NotifyConfig         `json:"notify"`
	UptimeTargets            []UptimeTarget       `json:"uptime_targets,omitempty"`
	MQTT                     MQTTConfig           `json:"mqtt"`
	Auth                     AuthConfig           `json:"auth"`
	LicenseKey               string               `json:"license_key,omitempty"`
	LicenseCheckoutURL       string               `json:"license_checkout_url,omitempty"`
}

// IsBlockingActive returns true if global blocklists are enabled and not currently paused.
func (c Config) IsBlockingActive(now time.Time) bool {
	if !c.BlockingEnabled {
		return false
	}
	if paused, _, _ := c.PauseStatus(now); paused {
		return false
	}
	return true
}

// PauseStatus reports whether a timed blocklist pause is currently active.
func (c Config) PauseStatus(now time.Time) (paused bool, until time.Time, remainingSec int) {
	if !c.BlockingEnabled || strings.TrimSpace(c.PauseUntil) == "" {
		return false, time.Time{}, 0
	}
	t, err := time.Parse(time.RFC3339, c.PauseUntil)
	if err != nil {
		return false, time.Time{}, 0
	}
	if !now.Before(t) {
		return false, time.Time{}, 0
	}
	rem := int(t.Sub(now).Seconds())
	if rem < 1 {
		rem = 1
	}
	return true, t, rem
}

// Store provides thread-safe access and atomic persistence for Config.
type Store struct {
	mu       sync.RWMutex
	path     string
	cfg      Config
	onChange []func()
}

// AddOnChange registers a callback invoked asynchronously after every successful Update or ImportJSON.
func (s *Store) AddOnChange(fn func()) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.onChange = append(s.onChange, fn)
	s.mu.Unlock()
}

func (s *Store) notifyChange(callbacks []func()) {
	for _, fn := range callbacks {
		go fn()
	}
}

// DefaultConfig returns a ready-to-use configuration with curated one-click blocklists.
func DefaultConfig() Config {
	return Config{
		DNSAddr:              ":53",
		WebAddr:              ":8080",
		Upstreams:                []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"},
		SmartUpstreamEnabled:     true,
		BlockingEnabled:          true,
		CNAMECloakingEnabled:     true,
		DNSRebindingProtection:   true,
		DNSRebindingAllowlist:    []string{"plex.direct"},
		BlockFirefoxCanary:       true,
		BlockApplePrivateRelay:   false,
		BlockDDR:                 true,
		DNSACLEnabled:            true,
		DNSAllowedCIDRs:          DefaultDNSAllowedCIDRs(),
		BlockMode:                BlockModeNull,
		CacheDir:                 "cache",
		CacheEnabled:             true,
		CacheMaxEntries:          4096,
		CacheMinTTLSec:           5,
		CacheMaxTTLSec:           3600,
		CachePrefetchEnabled:     true,
		CacheServeStaleEnabled:   true,
		CacheServeStaleMaxAgeSec: 86400,
		QueryLogRetentionDays:    7,
		AutoUpdateHours:          24,
		RouterAddr:               "",
		Backup: BackupConfig{
			Enabled:        true,
			IntervalHours:  24,
			RetentionCount: 14,
		},
		Update: UpdateConfig{
			Enabled:            true,
			AutoInstall:        false,
			GitHubRepo:         "Niemand2006/local-dns",
			CheckIntervalHours: 6,
			NotifyOnUpdate:     true,
		},
		Blocklists:               DefaultBlocklists(),
		Whitelist:                []string{},
		Blacklist:                []string{},
		RegexBlacklist:           []string{},
		TempAllows:               []TempAllowRule{},
		LocalRecords:             []LocalRecord{},
		ConditionalForwards: []ConditionalForward{},
		Groups: []Group{
			{
				ID:                "kinder",
				Name:              "Kinder",
				Description:       "Beispielgruppe für Kinder: Social Media & normales YouTube gesperrt, YouTube Kids bleibt frei.",
				BlockedServices:   []string{"tiktok", "snapchat", "reddit", "youtube_main"},
				CustomBlocked:     []string{},
				SafeSearch:        true,
				YouTubeRestricted: YouTubeRestrictStrict,
			},
			{
				ID:              "fokus",
				Name:            "Fokus / Arbeit",
				Description:     "Beispielgruppe: Ablenkende Plattformen während der Arbeit sperren.",
				BlockedServices: []string{"tiktok", "instagram", "facebook", "twitch"},
				CustomBlocked:   []string{},
			},
		},
		Devices: []Device{},
		TLS: TLSConfig{
			Enabled:      false,
			Mode:         TLSModeHTTP01,
			HTTPSAddr:    ":443",
			HTTPAddr:     ":80",
			RedirectHTTP: true,
			CertDir:      "certs",
			DNSProvider:  "cloudflare",
		},
		Proxy: ProxyConfig{
			Enabled:            false,
			HTTPAddr:           ":80",
			HealthCheckSeconds: 30,
			Routes:             []ProxyRoute{},
			IPBlockingEnabled:  false,
			IPBlockAction:      IPBlockAction403,
			AllowPrivateIPs:    true,
			IPBlocklists:       DefaultIPBlocklists(),
			IPBlacklist:        []string{},
			IPWhitelist:        []string{},
			RateLimitEnabled:   false,
			RateLimitRPM:       120,
			AutoBanEnabled:     false,
			AutoBanThreshold:   10,
			AutoBanWindowSec:   120,
			AutoBanDurationMin: 30,
			AutoBanNotify:      true,
			GeoIPEnabled:       false,
			GeoIPMode:          GeoIPModeAllow,
			GeoIPCountries:     []string{"DE", "AT", "CH"},
		},
		RemoteDNS: RemoteDNSConfig{
			DoHEnabled: false,
			DoTEnabled: false,
			DoTAddr:    ":853",
			Clients:    []RemoteDNSClient{},
		},
		DynDNS: DynDNSConfig{
			Enabled:         false,
			Provider:        "ipv64",
			UpdateIPv4:      true,
			UpdateIPv6:      false,
			IntervalMinutes: 5,
		},
		HetznerDNS: HetznerDNSConfig{
			Mode: "cloud",
		},
		MikroTik: MikroTikConfig{
			Enabled:            false,
			InsecureSkipVerify: true,
			DomainSuffix:       "",
			IntervalSeconds:    60,
			SyncDHCPLeases:     true,
			SyncStaticDNS:      false,
			SyncARP:            true,
			SyncNeighbors:      true,
			UseCommentAsName:   false,
			IncludeBoundOnly:   true,
			RegisterDNS:        true,
		},
		FritzBox: FritzBoxConfig{
			Enabled:            false,
			Host:               "fritz.box",
			UseHTTPS:           true,
			InsecureSkipVerify: true,
			IntervalSeconds:    60,
			RegisterDNS:        true,
			IncludeInactive:    true,
		},
		Notify: NotifyConfig{
			Enabled:       false,
			Provider:      "ntfy",
			OnBackendDown: true,
			OnBackendUp:   true,
			OnTLSEvent:    true,
		},
		Cluster: ClusterConfig{
			Role:                ClusterRoleStandalone,
			NodeID:              GenerateClusterNodeID(),
			NodeName:            defaultHostName(),
			PollIntervalSeconds: 60,
			Scopes:              DefaultClusterScopes(),
			Failover: ClusterFailoverConfig{
				Enabled:            false,
				ThresholdFailures:  3,
				Provider:           "hetzner-cloud",
				UpdateIPv4:         true,
				FailbackOnRecovery: true,
			},
			NotifyOnOffline:     true,
			Peers:               []ClusterPeerConfig{},
		},
		Auth: AuthConfig{
			Enabled:  false,
			Username: "admin",
		},
	}
}

// DefaultBlocklists returns curated, verified one-click DNS blocklists across Ads/Trackers,
// Security, Telemetry, Social Media, and Family Protection / Gambling.
func DefaultBlocklists() []BlocklistEntry {
	return []BlocklistEntry{
		// --- Werbung & Tracker ---
		{
			ID:          "stevenblack",
			Name:        "StevenBlack Unified Hosts",
			Description: "Bewährte Standardliste gegen Werbung, Tracker und bekannte Malware-Domains.",
			Category:    "Werbung & Tracker",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
			Enabled:     true,
			Builtin:     true,
		},
		{
			ID:          "oisd-small",
			Name:        "OISD Small",
			Description: "Kompakte, stark kuratierte Allround-Liste mit minimalen False-Positives.",
			Category:    "Werbung & Tracker",
			URL:         "https://small.oisd.nl/domainswild",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "oisd-big",
			Name:        "OISD Big",
			Description: "Große, sehr beliebte Allround-Blockliste gegen Werbung, Tracker und Phishing bei extrem wenigen Fehlblockaden.",
			Category:    "Werbung & Tracker",
			URL:         "https://big.oisd.nl/domainswild",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "adguard-dns",
			Name:        "AdGuard DNS Filter",
			Description: "Offizieller AdGuard-Filter im ABP-Format gegen Anzeigen und Web-Tracker.",
			Category:    "Werbung & Tracker",
			URL:         "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "peter-lowe",
			Name:        "Peter Lowe's Ad & Tracking List",
			Description: "Extrem leichte, seit Jahrzehnten bewährte Klassiker-Liste gegen Werbeserver und Tracker.",
			Category:    "Werbung & Tracker",
			URL:         "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "easyprivacy",
			Name:        "EasyPrivacy (Firebog)",
			Description: "Bekannte Anti-Tracking-Liste gegen Web-Analyse, Zählpixel und Nutzerprofile.",
			Category:    "Werbung & Tracker",
			URL:         "https://v.firebog.net/hosts/Easyprivacy.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "easylist",
			Name:        "EasyList (Firebog)",
			Description: "Klassische Werbeblocker-Liste gegen Banner, Anzeigen-Netzwerke und Popups.",
			Category:    "Werbung & Tracker",
			URL:         "https://v.firebog.net/hosts/Easylist.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "adaway",
			Name:        "AdAway Default Blocklist",
			Description: "Schlanke, sehr zuverlässige Liste speziell gegen mobile Werbung (Android / iOS).",
			Category:    "Werbung & Tracker",
			URL:         "https://adaway.org/hosts.txt",
			Enabled:     false,
			Builtin:     true,
		},

		// --- Malware & Phishing ---
		{
			ID:          "urlhaus-malware",
			Name:        "URLHaus Malware Hosts",
			Description: "Aktive Malware-Verteilungsdomains aus der abuse.ch URLHaus-Datenbank.",
			Category:    "Malware & Phishing",
			URL:         "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
			Enabled:     true,
			Builtin:     true,
		},
		{
			ID:          "phishing-filter",
			Name:        "Phishing Domains Filter",
			Description: "Täglich aktualisierte Liste bekannter Phishing-Seiten (malware-filter / PhishTank & OpenPhish).",
			Category:    "Malware & Phishing",
			URL:         "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "phishing-army",
			Name:        "Phishing Army",
			Description: "Blockiert bekannte Phishing-Seiten zum Schutz von Zugangsdaten.",
			Category:    "Malware & Phishing",
			URL:         "https://phishing.army/download/phishing_army_blocklist.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "stevenblack-fakenews",
			Name:        "StevenBlack Fake News & Scam",
			Description: "Blockiert bekannte Fake-News- und Desinformations-Domains.",
			Category:    "Malware & Phishing",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-only/hosts",
			Enabled:     false,
			Builtin:     true,
		},

		// --- Sicherheit ---
		{
			ID:          "doh-bypass",
			Name:        "HaGeZi Encrypted DNS / DoH Bypass",
			Description: "Blockiert öffentliche DNS-over-HTTPS/DoT-Server (z. B. dns.google, cloudflare-dns.com), damit Browser nicht an LocalDNS vorbeiauflösen.",
			Category:    "Sicherheit",
			URL:         "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/doh.txt",
			Enabled:     true,
			Builtin:     true,
		},

		// --- Telemetrie ---
		{
			ID:          "windows-spyblocker",
			Name:        "WindowsSpyBlocker (Telemetrie)",
			Description: "Reduziert Windows-Diagnose-, Telemetrie- und Tracking-Verbindungen (crazy-max/WindowsSpyBlocker).",
			Category:    "Telemetrie",
			URL:         "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
			Enabled:     false,
			Builtin:     true,
		},

		// --- Social Media ---
		{
			ID:          "stevenblack-social",
			Name:        "StevenBlack Social Media",
			Description: "Blockiert große Social-Media-Plattformen (Facebook, Instagram, Twitter/X, TikTok u. a.).",
			Category:    "Social Media",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
			Enabled:     false,
			Builtin:     true,
		},

		// --- Jugendschutz & Glücksspiel ---
		{
			ID:          "oisd-nsfw",
			Name:        "OISD NSFW (Jugendschutz)",
			Description: "Kuratierte Jugendschutz-Blockliste gegen Erwachsenen- und pornografische Inhalte.",
			Category:    "Jugendschutz & Glücksspiel",
			URL:         "https://nsfw.oisd.nl/domainswild",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "stevenblack-porn",
			Name:        "StevenBlack Adult / Porn",
			Description: "Blockiert bekannte Erwachsenen-Webseiten als ergänzender Jugendschutzfilter.",
			Category:    "Jugendschutz & Glücksspiel",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "stevenblack-gambling",
			Name:        "StevenBlack Gambling",
			Description: "Blockiert bekannte Glücksspiel- und Casino-Domains.",
			Category:    "Jugendschutz & Glücksspiel",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
			Enabled:     false,
			Builtin:     true,
		},
	}
}

// DefaultIPBlocklists returns curated IPv4+IPv6 IP/CIDR blocklists (featuring IPv64.net).
func DefaultIPBlocklists() []IPBlocklistEntry {
	return []IPBlocklistEntry{
		{
			ID:          "ipv64-firehol-l1",
			Name:        "IPv64 — FireHOL Level 1",
			Description: "Empfohlene Basis-Schutzliste (IPv4 + IPv6) gegen bekannte Angreifer, Botnets und Bogons mit sehr wenigen False-Positives.",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_firehole_l1.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "ipv64-honeypot",
			Name:        "IPv64 — Honeypot Blocklist (v64)",
			Description: "Community-gepflegte IPv64.net-Honeypot-Liste mit aktuell aktiven Scannern und Angreifern.",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_v64.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "ipv64-spamhaus-drop",
			Name:        "IPv64 — Spamhaus DROP",
			Description: "Blockiert von Spamhaus gemeldete kriminelle und gekaperte Netzblöcke (IPv4 + IPv6).",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_spamhaus_drop.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "ipv64-blocklistde",
			Name:        "IPv64 — Blocklist.de (48h)",
			Description: "IPs, die in den letzten 48 Stunden durch Web-, SSH- oder Bruteforce-Angriffe aufgefallen sind.",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_blocklistde_all.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "ipv64-feodo",
			Name:        "IPv64 — Abuse.ch Feodo Tracker",
			Description: "Bekannte Botnet-Command-&-Control-Server aus dem Abuse.ch Feodo Tracker.",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_feodo.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "ipv64-all-notor",
			Name:        "IPv64 — Alle Hauptlisten (ohne Tor)",
			Description: "Kombinierte IPv64.net-Gesamtliste aller gängigen Angreifer-Feeds (IPv4 + IPv6, ohne Tor-Exit-Nodes).",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_all_notor.txt",
			Enabled:     false,
			Builtin:     true,
		},
		{
			ID:          "ipv64-tor-exit",
			Name:        "IPv64 — Tor Exit Nodes",
			Description: "Blockiert eingehende Proxy-Verbindungen über bekannte Tor-Exit-Nodes.",
			Category:    "IPv64.net",
			URL:         "https://ipv64.net/blocklists/ipv64_blocklist_tor_exit.txt",
			Enabled:     false,
			Builtin:     true,
		},
	}
}

// Load reads config.json from disk or creates it with defaults if it does not exist.
func Load(path string) (*Store, error) {
	store := &Store{
		path: path,
		cfg:  DefaultConfig(),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := store.saveLocked(); err != nil {
				return nil, fmt.Errorf("create default config: %w", err)
			}
			return store, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	// Start from defaults so newly introduced fields (e.g. cache_enabled, auto_update_hours)
	// get sensible defaults when upgrading an older config.json.
	loaded := DefaultConfig()
	loaded.Blocklists = nil
	loaded.Groups = nil
	loaded.Proxy.IPBlocklists = nil
	if err := json.Unmarshal(data, &loaded); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	normalizeConfig(&loaded)
	store.cfg = loaded
	return store, nil
}

// ExportJSON returns the formatted JSON representation of the current configuration.
func (s *Store) ExportJSON() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ImportJSON validates, normalizes, and atomically replaces the configuration from a JSON backup.
// Security-sensitive filesystem paths and existing admin auth credentials are protected against tampering.
func (s *Store) ImportJSON(data []byte) error {
	var imported Config
	if err := json.Unmarshal(data, &imported); err != nil {
		return fmt.Errorf("ungültige Backup-JSON: %w", err)
	}
	if err := ValidateSafePath(imported.CacheDir); err != nil {
		return fmt.Errorf("ungültiger Cache-Pfad im Backup: %w", err)
	}
	if err := ValidateSafePath(imported.Backup.Dir); err != nil {
		return fmt.Errorf("ungültiger Backup-Ordner im Backup: %w", err)
	}
	if err := ValidateSafePath(imported.TLS.CertDir); err != nil {
		return fmt.Errorf("ungültiger Zertifikat-Ordner im Backup: %w", err)
	}
	if err := ValidateSafePath(imported.TLS.CertFile); err != nil {
		return fmt.Errorf("ungültiger CertFile-Pfad im Backup: %w", err)
	}
	if err := ValidateSafePath(imported.TLS.KeyFile); err != nil {
		return fmt.Errorf("ungültiger KeyFile-Pfad im Backup: %w", err)
	}
	for _, mc := range imported.TLS.Certificates {
		if mc.ID != "" {
			if err := ValidateSafeCertID(mc.ID); err != nil {
				return fmt.Errorf("ungültige Zertifikat-ID %q im Backup: %w", mc.ID, err)
			}
		}
		if err := ValidateSafePath(mc.CertFile); err != nil {
			return fmt.Errorf("ungültiger CertFile-Pfad im Backup: %w", err)
		}
		if err := ValidateSafePath(mc.KeyFile); err != nil {
			return fmt.Errorf("ungültiger KeyFile-Pfad im Backup: %w", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Preserve current auth credentials if backup does not include a password hash,
	// preventing accidental downgrade of password protection on restore.
	if s.cfg.Auth.Enabled && imported.Auth.PasswordHash == "" {
		imported.Auth = s.cfg.Auth
	}
	normalizeConfig(&imported)

	prev := s.cfg
	s.cfg = imported
	if err := s.saveLocked(); err != nil {
		s.cfg = prev
		return err
	}
	cbs := append([]func(){}, s.onChange...)
	s.notifyChange(cbs)
	return nil
}

// ValidateSafePath rejects path traversal sequences ("..") and null bytes.
func ValidateSafePath(p string) error {
	if p == "" {
		return nil
	}
	if strings.ContainsRune(p, '\x00') {
		return errors.New("Pfad enthält ungültige Null-Bytes")
	}
	cleaned := filepath.Clean(p)
	for _, part := range strings.Split(filepath.ToSlash(cleaned), "/") {
		if part == ".." {
			return errors.New("Pfad darf kein '..' enthalten")
		}
	}
	return nil
}

// Path returns the file path of the configuration file.
func (s *Store) Path() string {
	return s.path
}

// Snapshot returns a deep copy of the current configuration.
func (s *Store) Snapshot() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// Update atomically applies fn to a copy of the configuration and saves it to disk.
func (s *Store) Update(fn func(*Config) error) error {
	s.mu.Lock()
	candidate := cloneConfig(s.cfg)
	if err := fn(&candidate); err != nil {
		s.mu.Unlock()
		return err
	}
	normalizeConfig(&candidate)

	prev := s.cfg
	s.cfg = candidate
	if err := s.saveLocked(); err != nil {
		s.cfg = prev
		s.mu.Unlock()
		return err
	}
	cbs := append([]func(){}, s.onChange...)
	s.mu.Unlock()

	s.notifyChange(cbs)
	return nil
}

// NormalizeDomain converts a domain to canonical lowercase without leading or trailing dots.
func NormalizeDomain(domain string) string {
	d := strings.TrimSpace(strings.ToLower(domain))
	d = strings.Trim(d, ".")
	return d
}

// ValidateDomain performs a basic syntactic validation of a DNS domain name.
func ValidateDomain(domain string) error {
	d := NormalizeDomain(domain)
	if d == "" || len(d) > 253 {
		return errors.New("ungültige Domainlänge")
	}
	if !strings.Contains(d, ".") {
		return errors.New("Domain muss mindestens einen Punkt enthalten")
	}
	labels := strings.Split(d, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("ungültiges Domain-Label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("Domain-Label darf nicht mit '-' beginnen oder enden")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !valid {
				return fmt.Errorf("ungültiges Zeichen %q in Domain", c)
			}
		}
	}
	return nil
}

// NormalizeUpstream validates and normalizes an upstream server string.
// Supported formats:
//   - Plain UDP/TCP:  1.1.1.1:53 or 1.1.1.1
//   - DNS-over-TLS:   tls://1.1.1.1:853 or tls://dns.quad9.net (default port 853)
//   - DNS-over-HTTPS: https://1.1.1.1/dns-query or https://dns.quad9.net/dns-query
func NormalizeUpstream(addr string) (string, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return "", errors.New("leerer Upstream-Eintrag")
	}

	lower := strings.ToLower(a)
	if strings.HasPrefix(lower, "https://") {
		u, err := url.ParseRequestURI(a)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("ungültige DoH-URL %q (Beispiel: https://1.1.1.1/dns-query)", addr)
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/dns-query"
		}
		return u.String(), nil
	}

	if strings.HasPrefix(lower, "tls://") {
		u, err := url.Parse(a)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("ungültige DoT-Adresse %q (Beispiel: tls://1.1.1.1:853)", addr)
		}
		port := u.Port()
		if port == "" {
			port = "853"
		}
		return "tls://" + net.JoinHostPort(u.Hostname(), port), nil
	}

	if _, _, err := net.SplitHostPort(a); err == nil {
		return a, nil
	}
	// If it's a bare IPv6 address or IPv4/hostname without port, append :53.
	if ip := net.ParseIP(a); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	if strings.Contains(a, ":") {
		return "", fmt.Errorf("ungültiger Upstream %q", addr)
	}
	return net.JoinHostPort(a, "53"), nil
}

// NormalizeMAC parses and normalizes a MAC address to lowercase colon-separated form (aa:bb:cc:dd:ee:ff).
func NormalizeMAC(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", errors.New("MAC-Adresse darf nicht leer sein")
	}
	hw, err := net.ParseMAC(cleaned)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("ungültige MAC-Adresse %q (Beispiel: AA:BB:CC:DD:EE:FF)", raw)
	}
	return strings.ToLower(hw.String()), nil
}

// ValidateLocalRecord normalizes and validates a local DNS record (supports exact and wildcard "*.example.local").
func ValidateLocalRecord(rec *LocalRecord) error {
	rec.Domain = NormalizeDomain(rec.Domain)
	if strings.HasPrefix(rec.Domain, "*.") {
		base := strings.TrimPrefix(rec.Domain, "*.")
		if err := ValidateDomain(base); err != nil {
			return fmt.Errorf("Wildcard-Domain ungültig: %w", err)
		}
		rec.Domain = "*." + base
	} else {
		if err := ValidateDomain(rec.Domain); err != nil {
			return fmt.Errorf("Domain ungültig: %w", err)
		}
	}

	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	rec.Value = strings.TrimSpace(rec.Value)
	if rec.TTL == 0 {
		rec.TTL = 300
	}

	switch rec.Type {
	case "A":
		ip := net.ParseIP(rec.Value)
		if ip == nil || ip.To4() == nil {
			return errors.New("für A-Einträge ist eine gültige IPv4-Adresse erforderlich")
		}
		rec.Value = ip.To4().String()
	case "AAAA":
		ip := net.ParseIP(rec.Value)
		if ip == nil || ip.To4() != nil {
			return errors.New("für AAAA-Einträge ist eine gültige IPv6-Adresse erforderlich")
		}
		rec.Value = ip.String()
	case "CNAME":
		rec.Value = NormalizeDomain(rec.Value)
		if err := ValidateDomain(rec.Value); err != nil {
			return fmt.Errorf("CNAME-Ziel ungültig: %w", err)
		}
	default:
		return fmt.Errorf("nicht unterstützter Record-Typ %q (erlaubt: A, AAAA, CNAME)", rec.Type)
	}

	rawScope := strings.ToLower(strings.TrimSpace(rec.Scope))
	switch rawScope {
	case "", LocalRecordScopeAll:
		rec.Scope = ""
	case LocalRecordScopeLAN, LocalRecordScopeRemote:
		rec.Scope = rawScope
	default:
		return fmt.Errorf("ungültiger Split-Horizon-Scope %q (erlaubt: all, lan, remote)", rec.Scope)
	}
	return nil
}

// ValidateTempAllowRule normalizes and validates a time-limited allow rule.
func ValidateTempAllowRule(r *TempAllowRule) error {
	if r == nil {
		return errors.New("Regel darf nicht leer sein")
	}
	r.ID = strings.TrimSpace(r.ID)
	r.Domain = strings.TrimSpace(r.Domain)
	if r.Domain == "" {
		r.Domain = "*"
	}
	if r.Domain != "*" {
		r.Domain = NormalizeDomain(r.Domain)
		if err := ValidateDomain(r.Domain); err != nil {
			return fmt.Errorf("Domain ungültig: %w", err)
		}
	}
	r.GroupID = strings.TrimSpace(r.GroupID)
	r.DeviceMAC = strings.TrimSpace(r.DeviceMAC)
	if r.DeviceMAC != "" {
		normMAC, err := NormalizeMAC(r.DeviceMAC)
		if err != nil {
			return fmt.Errorf("ungültige MAC-Adresse: %w", err)
		}
		r.DeviceMAC = normMAC
	}
	r.ClientIP = strings.TrimSpace(r.ClientIP)
	if r.ClientIP != "" {
		ip := net.ParseIP(r.ClientIP)
		if ip == nil {
			return fmt.Errorf("ungültige Client-IP %q", r.ClientIP)
		}
		r.ClientIP = ip.String()
	}
	if r.Domain == "*" && r.GroupID == "" && r.DeviceMAC == "" && r.ClientIP == "" {
		return errors.New("für eine komplette Freigabe ('*') muss eine Gruppe, ein Gerät oder eine IP angegeben werden")
	}
	r.Note = strings.TrimSpace(r.Note)
	if len(r.Note) > 120 {
		r.Note = r.Note[:120]
	}
	exp, ok := r.ExpiryTime()
	if !ok {
		return errors.New("ungültiger Ablaufzeitpunkt (RFC3339 erforderlich)")
	}
	r.ExpiresAt = exp.Format(time.RFC3339)
	return nil
}

// ValidateTimeBudgets normalizes and validates daily time budgets for a group.
func ValidateTimeBudgets(budgets []GroupTimeBudget) error {
	if len(budgets) > 16 {
		return errors.New("maximal 16 Zeitbudgets pro Gruppe erlaubt")
	}
	usedIDs := make(map[string]struct{}, len(budgets))
	for i := range budgets {
		b := &budgets[i]
		b.ID = strings.TrimSpace(b.ID)
		b.Name = strings.TrimSpace(b.Name)
		if b.Name == "" {
			b.Name = "Zeitbudget"
		}
		if len(b.Name) > 80 {
			b.Name = b.Name[:80]
		}
		if b.DailyMinutes < 0 || b.DailyMinutes > 1440 {
			return fmt.Errorf("Zeitbudget %q: Tageslimit muss zwischen 0 und 1440 Minuten liegen", b.Name)
		}
		if b.WeeklyMinutes < 0 || b.WeeklyMinutes > 10080 {
			return fmt.Errorf("Zeitbudget %q: Wochenlimit muss zwischen 0 und 10080 Minuten liegen", b.Name)
		}
		if b.MonthlyMinutes < 0 || b.MonthlyMinutes > 44640 {
			return fmt.Errorf("Zeitbudget %q: Monatslimit muss zwischen 0 und 44640 Minuten liegen", b.Name)
		}
		if b.DailyMinutes == 0 && b.WeeklyMinutes == 0 && b.MonthlyMinutes == 0 {
			return fmt.Errorf("Zeitbudget %q: mindestens ein Tages-, Wochen- oder Monatslimit (> 0 Minuten) erforderlich", b.Name)
		}
		if b.BonusMinutes < 0 {
			b.BonusMinutes = 0
		}
		if b.BonusMinutes > 1440 {
			b.BonusMinutes = 1440
		}
		b.BonusDate = strings.TrimSpace(b.BonusDate)
		if b.BonusDate != "" {
			if _, err := time.Parse("2006-01-02", b.BonusDate); err != nil {
				b.BonusDate = ""
				b.BonusMinutes = 0
			}
		} else {
			b.BonusMinutes = 0
		}
		b.ResetAt = strings.TrimSpace(b.ResetAt)
		if b.ResetAt != "" {
			if t, err := time.Parse(time.RFC3339, b.ResetAt); err != nil {
				b.ResetAt = ""
			} else {
				b.ResetAt = t.UTC().Format(time.RFC3339)
			}
		}

		// Normalize & dedup services (lowercase trimmed).
		if len(b.Services) > 0 {
			seenSvc := make(map[string]struct{}, len(b.Services))
			normSvc := make([]string, 0, len(b.Services))
			for _, raw := range b.Services {
				sid := strings.ToLower(strings.TrimSpace(raw))
				if sid == "" {
					continue
				}
				if _, dup := seenSvc[sid]; dup {
					continue
				}
				seenSvc[sid] = struct{}{}
				normSvc = append(normSvc, sid)
			}
			sort.Strings(normSvc)
			b.Services = normSvc
		} else {
			b.Services = nil
		}

		// Normalize & dedup custom domains.
		if len(b.CustomDomains) > 0 {
			seenDom := make(map[string]struct{}, len(b.CustomDomains))
			normDom := make([]string, 0, len(b.CustomDomains))
			for _, raw := range b.CustomDomains {
				d := NormalizeDomain(raw)
				if d == "" {
					continue
				}
				if _, dup := seenDom[d]; dup {
					continue
				}
				seenDom[d] = struct{}{}
				normDom = append(normDom, d)
			}
			sort.Strings(normDom)
			b.CustomDomains = normDom
		} else {
			b.CustomDomains = nil
		}

		if len(b.Services) == 0 && len(b.CustomDomains) == 0 {
			return fmt.Errorf("Zeitbudget %q: mindestens ein Dienst oder eine Domain erforderlich", b.Name)
		}

		// Ensure unique non-empty ID.
		if b.ID == "" {
			n := i + 1
			for {
				cand := fmt.Sprintf("tb-%d", n)
				if _, exists := usedIDs[cand]; !exists {
					b.ID = cand
					break
				}
				n++
			}
		} else if _, dup := usedIDs[b.ID]; dup {
			n := 2
			base := b.ID
			for {
				cand := fmt.Sprintf("%s-%d", base, n)
				if _, exists := usedIDs[cand]; !exists {
					b.ID = cand
					break
				}
				n++
			}
		}
		usedIDs[b.ID] = struct{}{}
	}
	return nil
}

// ValidateConditionalForward normalizes and validates a conditional forwarding rule.
func ValidateConditionalForward(cf *ConditionalForward) error {
	d := NormalizeDomain(cf.Domain)
	d = strings.TrimPrefix(d, "*.")
	if d == "" || len(d) > 253 {
		return errors.New("ungültige Domain für Conditional Forwarding")
	}
	// Allow single-label local TLDs like "lan", "local", "home" as well as multi-label like "fritz.box".
	for _, label := range strings.Split(d, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("ungültiges Domain-Label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !valid {
				return fmt.Errorf("ungültiges Zeichen %q in Domain", c)
			}
		}
	}
	srv, err := NormalizeUpstream(cf.Server)
	if err != nil {
		return fmt.Errorf("Ziel-DNS ungültig: %w", err)
	}
	cf.Domain = d
	cf.Server = srv
	return nil
}

// NormalizeIPOrCIDR validates and canonicalizes an IPv4/IPv6 address or CIDR prefix.
func NormalizeIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("IP-Adresse oder CIDR darf nicht leer sein")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("ungültiges CIDR-Netz %q (Beispiel: 185.220.101.0/24)", raw)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
		}
		return p.String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("ungültige IP-Adresse %q (Beispiel: 185.220.101.1 oder 2001:db8::1)", raw)
	}
	addr = addr.Unmap()
	return addr.String(), nil
}

// ValidateNotifyConfig normalizes and validates push notification settings.
func ValidateNotifyConfig(n *NotifyConfig) error {
	n.Provider = strings.ToLower(strings.TrimSpace(n.Provider))
	if n.Provider == "" {
		n.Provider = "ntfy"
	}
	n.NtfyURL = strings.TrimSpace(n.NtfyURL)
	n.NtfyToken = strings.TrimSpace(n.NtfyToken)
	n.TelegramBotToken = strings.TrimSpace(n.TelegramBotToken)
	n.TelegramChatID = strings.TrimSpace(n.TelegramChatID)
	n.DiscordWebhook = strings.TrimSpace(n.DiscordWebhook)
	n.WebhookURL = strings.TrimSpace(n.WebhookURL)
	n.WebhookToken = strings.TrimSpace(n.WebhookToken)

	if !n.Enabled {
		return nil
	}

	switch n.Provider {
	case "ntfy":
		u, err := url.ParseRequestURI(n.NtfyURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("für ntfy ist eine gültige Topic-URL erforderlich (z. B. https://ntfy.sh/mein-topic)")
		}
	case "telegram":
		if n.TelegramBotToken == "" || n.TelegramChatID == "" {
			return errors.New("für Telegram sind Bot-Token und Chat-ID erforderlich")
		}
	case "discord":
		u, err := url.ParseRequestURI(n.DiscordWebhook)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("für Discord ist eine gültige Webhook-URL erforderlich")
		}
	case "webhook":
		u, err := url.ParseRequestURI(n.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("für Webhook ist eine gültige HTTP(S)-URL erforderlich")
		}
	default:
		return fmt.Errorf("unbekannter Benachrichtigungs-Anbieter %q (erlaubt: ntfy, telegram, discord, webhook)", n.Provider)
	}
	return nil
}

// NormalizeYouTubeRestrict normalizes YouTube Restricted Mode values.
func NormalizeYouTubeRestrict(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case YouTubeRestrictModerate:
		return YouTubeRestrictModerate
	case YouTubeRestrictStrict:
		return YouTubeRestrictStrict
	default:
		return YouTubeRestrictOff
	}
}

// NormalizeProxyPathPrefix normalizes an optional route path prefix ("", "/api", "/app").
func NormalizeProxyPathPrefix(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	return p
}

// ValidateProxyRoute normalizes and validates a reverse proxy route.
func ValidateProxyRoute(r *ProxyRoute) error {
	r.Domain = NormalizeDomain(r.Domain)
	if err := ValidateDomain(r.Domain); err != nil {
		return fmt.Errorf("Proxy-Domain ungültig: %w", err)
	}
	r.PathPrefix = NormalizeProxyPathPrefix(r.PathPrefix)
	if strings.ContainsAny(r.PathPrefix, " \t\r\n?#") {
		return errors.New("Pfad-Präfix darf keine Leerzeichen, '?' oder '#' enthalten")
	}
	r.Target = strings.TrimSpace(r.Target)
	u, err := url.ParseRequestURI(r.Target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("Ziel-URL muss mit http:// oder https:// beginnen und einen Host enthalten (z. B. http://192.168.1.50:8123)")
	}
	r.Notes = strings.TrimSpace(r.Notes)
	r.MaintenanceMsg = strings.TrimSpace(r.MaintenanceMsg)
	if len(r.AllowedIPs) > 0 {
		cleanedIPs := make([]string, 0, len(r.AllowedIPs))
		for _, rawIP := range r.AllowedIPs {
			s := strings.TrimSpace(rawIP)
			if s == "" {
				continue
			}
			norm, err := NormalizeIPOrCIDR(s)
			if err != nil {
				return fmt.Errorf("ungültige IP/CIDR in Route-Allowlist: %w", err)
			}
			cleanedIPs = append(cleanedIPs, norm)
		}
		r.AllowedIPs = dedupSortedIPs(cleanedIPs)
	} else {
		r.AllowedIPs = nil
	}
	if len(r.CustomHeaders) > 0 {
		cleanedHdrs := make(map[string]string, len(r.CustomHeaders))
		for k, v := range r.CustomHeaders {
			hk := strings.TrimSpace(k)
			hv := strings.TrimSpace(v)
			if hk == "" || strings.ContainsAny(hk, " \t\r\n:") || strings.ContainsAny(hv, "\r\n") {
				return fmt.Errorf("ungültiger Custom-Header %q", k)
			}
			cleanedHdrs[hk] = hv
		}
		if len(cleanedHdrs) == 0 {
			r.CustomHeaders = nil
		} else {
			r.CustomHeaders = cleanedHdrs
		}
	}
	return nil
}

// ValidateTLSConfig normalizes and validates TLSConfig settings.
func ValidateTLSConfig(t *TLSConfig) error {
	t.Mode = strings.ToLower(strings.TrimSpace(t.Mode))
	if t.Mode == "" {
		t.Mode = TLSModeHTTP01
	}
	if t.Mode != TLSModeHTTP01 && t.Mode != TLSModeDNS01 && t.Mode != TLSModeManual {
		return fmt.Errorf("ungültiger TLS-Modus %q (erlaubt: http01, dns01, manual)", t.Mode)
	}

	t.HTTPSAddr = strings.TrimSpace(t.HTTPSAddr)
	if t.HTTPSAddr == "" {
		t.HTTPSAddr = ":443"
	}
	t.HTTPAddr = strings.TrimSpace(t.HTTPAddr)
	if t.HTTPAddr == "" {
		t.HTTPAddr = ":80"
	}
	t.CertDir = strings.TrimSpace(t.CertDir)
	if t.CertDir == "" {
		t.CertDir = "certs"
	}
	if err := ValidateSafePath(t.CertDir); err != nil {
		return fmt.Errorf("Zertifikat-Ordner ungültig: %w", err)
	}
	if err := ValidateSafePath(t.CertFile); err != nil {
		return fmt.Errorf("CertFile-Pfad ungültig: %w", err)
	}
	if err := ValidateSafePath(t.KeyFile); err != nil {
		return fmt.Errorf("KeyFile-Pfad ungültig: %w", err)
	}

	t.Domain = NormalizeDomain(t.Domain)
	t.ExtraDomains = dedupSortedTLSDomains(t.ExtraDomains)
	t.Email = strings.TrimSpace(t.Email)
	t.DNSProvider = strings.ToLower(strings.TrimSpace(t.DNSProvider))
	t.DNSToken = strings.TrimSpace(t.DNSToken)
	t.DNSWebhookURL = strings.TrimSpace(t.DNSWebhookURL)
	t.CertFile = strings.TrimSpace(t.CertFile)
	t.KeyFile = strings.TrimSpace(t.KeyFile)
	t.DefaultCertID = strings.TrimSpace(t.DefaultCertID)

	if t.Domain != "" {
		if err := ValidateTLSDomain(t.Domain, true); err != nil {
			return fmt.Errorf("Admin-UI Domain ungültig: %w", err)
		}
	}
	if t.DNSProvider != "" {
		switch t.DNSProvider {
		case "cloudflare", "duckdns", "hetzner-cloud", "hetzner":
		case "webhook":
			if t.DNSWebhookURL != "" {
				u, err := url.ParseRequestURI(t.DNSWebhookURL)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return errors.New("für DNS-01 Webhook ist eine gültige HTTP(S)-URL erforderlich")
				}
			}
		default:
			return fmt.Errorf("unbekannter DNS-01 Anbieter %q (erlaubt: cloudflare, duckdns, hetzner-cloud, hetzner, webhook)", t.DNSProvider)
		}
	}

	if !t.Enabled {
		return nil
	}

	// Unified certificate mode: when certificates are managed in TLS.Certificates (or no legacy primary domain/cert is set),
	// global TLS settings only configure listeners and shared ACME defaults.
	if len(t.Certificates) > 0 || (t.Domain == "" && t.CertFile == "" && t.KeyFile == "") {
		return nil
	}

	switch t.Mode {
	case TLSModeHTTP01:
		if strings.HasPrefix(t.Domain, "*.") {
			return errors.New("Wildcard-Zertifikate (*.domain) erfordern Let's Encrypt DNS-01 (HTTP-01 unterstützt keine Wildcards)")
		}
		if err := ValidateDomain(t.Domain); err != nil {
			return fmt.Errorf("für Let's Encrypt HTTP-01 ist eine gültige Domain erforderlich: %w", err)
		}
		for _, extra := range t.ExtraDomains {
			if strings.HasPrefix(extra, "*.") {
				return errors.New("Wildcard-Domains in den zusätzlichen SAN-Domains erfordern den Modus DNS-01")
			}
			if err := ValidateDomain(extra); err != nil {
				return fmt.Errorf("ungültige zusätzliche Domain %q: %w", extra, err)
			}
		}
	case TLSModeDNS01:
		if err := ValidateTLSDomain(t.Domain, true); err != nil {
			return fmt.Errorf("für Let's Encrypt DNS-01 ist eine gültige Domain oder Wildcard (*.domain.de) erforderlich: %w", err)
		}
		for _, extra := range t.ExtraDomains {
			if err := ValidateTLSDomain(extra, true); err != nil {
				return fmt.Errorf("ungültige zusätzliche SAN-Domain %q: %w", extra, err)
			}
		}
		switch t.DNSProvider {
		case "cloudflare", "duckdns", "hetzner-cloud", "hetzner":
			if t.DNSToken == "" {
				return fmt.Errorf("für DNS-01 Anbieter %q ist ein API-Token erforderlich", t.DNSProvider)
			}
		case "webhook":
			u, err := url.ParseRequestURI(t.DNSWebhookURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return errors.New("für DNS-01 Webhook ist eine gültige HTTP(S)-URL erforderlich")
			}
		default:
			return fmt.Errorf("unbekannter DNS-01 Anbieter %q (erlaubt: cloudflare, duckdns, hetzner-cloud, hetzner, webhook)", t.DNSProvider)
		}
	case TLSModeManual:
		if t.CertFile == "" || t.KeyFile == "" {
			return errors.New("für eigene Zertifikate müssen Zertifikat-Pfad (cert.pem) und Key-Pfad (key.pem) angegeben sein")
		}
	}

	return nil
}

// ValidateSafeCertID enforces a strict filesystem-safe identifier for managed TLS certificates
// so certificate IDs can never cause path traversal or directory collisions.
func ValidateSafeCertID(raw string) error {
	id := strings.ToLower(strings.TrimSpace(raw))
	if id == "" || len(id) > 64 {
		return errors.New("Zertifikat-ID muss 1–64 Zeichen lang sein")
	}
	if id == "default" || id == "primary" {
		return fmt.Errorf("Zertifikat-ID %q ist reserviert", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && (c == '-' || c == '_'))
		if !ok {
			return fmt.Errorf("ungültiges Zeichen %q in Zertifikat-ID (erlaubt: a-z, 0-9, -, _)", c)
		}
	}
	return nil
}

// ValidateManagedCertificate normalizes and validates an additional managed certificate entry.
func ValidateManagedCertificate(mc *ManagedCertificate, globalTLS TLSConfig) error {
	mc.ID = strings.ToLower(strings.TrimSpace(mc.ID))
	if mc.ID != "" {
		if err := ValidateSafeCertID(mc.ID); err != nil {
			return err
		}
	}
	mc.Name = strings.TrimSpace(mc.Name)
	if mc.Name == "" {
		return errors.New("Zertifikat-Name darf nicht leer sein")
	}
	mc.Mode = strings.ToLower(strings.TrimSpace(mc.Mode))
	if mc.Mode == "" {
		mc.Mode = TLSModeDNS01
	}
	switch mc.Mode {
	case TLSModeDNS01, TLSModeHTTP01, TLSModeManual:
	default:
		return fmt.Errorf("ungültiger Zertifikat-Modus %q (erlaubt: dns01, http01, manual)", mc.Mode)
	}
	mc.Domains = dedupSortedTLSDomains(mc.Domains)
	mc.Email = strings.TrimSpace(mc.Email)
	mc.DNSProvider = strings.ToLower(strings.TrimSpace(mc.DNSProvider))
	mc.DNSToken = strings.TrimSpace(mc.DNSToken)
	mc.DNSWebhookURL = strings.TrimSpace(mc.DNSWebhookURL)
	mc.CertFile = strings.TrimSpace(mc.CertFile)
	mc.KeyFile = strings.TrimSpace(mc.KeyFile)

	if err := ValidateSafePath(mc.CertFile); err != nil {
		return fmt.Errorf("CertFile-Pfad ungültig: %w", err)
	}
	if err := ValidateSafePath(mc.KeyFile); err != nil {
		return fmt.Errorf("KeyFile-Pfad ungültig: %w", err)
	}

	switch mc.Mode {
	case TLSModeManual:
		if mc.CertFile == "" || mc.KeyFile == "" {
			return errors.New("für eigene Zertifikate müssen Zertifikat-Pfad (cert.pem) und Key-Pfad (key.pem) angegeben sein")
		}
	case TLSModeHTTP01:
		if len(mc.Domains) == 0 {
			return errors.New("mindestens eine Domain muss angegeben sein")
		}
		for _, d := range mc.Domains {
			if strings.HasPrefix(d, "*.") {
				return errors.New("Wildcard-Domains (*.domain.de) erfordern den Modus DNS-01")
			}
			if err := ValidateDomain(d); err != nil {
				return fmt.Errorf("ungültige Domain %q: %w", d, err)
			}
		}
	case TLSModeDNS01:
		if len(mc.Domains) == 0 {
			return errors.New("mindestens eine Domain oder Wildcard (*.domain.de) muss angegeben sein")
		}
		for _, d := range mc.Domains {
			if err := ValidateTLSDomain(d, true); err != nil {
				return fmt.Errorf("ungültige Domain %q: %w", d, err)
			}
		}
		effProvider := mc.DNSProvider
		effToken := mc.DNSToken
		effWebhook := mc.DNSWebhookURL
		if effProvider == "" {
			effProvider = strings.ToLower(strings.TrimSpace(globalTLS.DNSProvider))
		}
		if effToken == "" && effProvider == strings.ToLower(strings.TrimSpace(globalTLS.DNSProvider)) {
			effToken = strings.TrimSpace(globalTLS.DNSToken)
		}
		if effWebhook == "" && effProvider == "webhook" {
			effWebhook = strings.TrimSpace(globalTLS.DNSWebhookURL)
		}
		switch effProvider {
		case "cloudflare", "duckdns", "hetzner-cloud", "hetzner":
			if effToken == "" {
				return fmt.Errorf("für DNS-01 Anbieter %q ist ein API-Token erforderlich (hier oder global unter HTTPS-Einstellungen)", effProvider)
			}
		case "webhook":
			u, err := url.ParseRequestURI(effWebhook)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return errors.New("für DNS-01 Webhook ist eine gültige HTTP(S)-URL erforderlich")
			}
		default:
			return errors.New("bitte einen DNS-01 Anbieter auswählen (oder global unter HTTPS & Let's Encrypt konfigurieren)")
		}
	}
	return nil
}

// ValidateTLSDomain validates a certificate domain, optionally allowing a single leading wildcard ("*.example.org").
func ValidateTLSDomain(raw string, allowWildcard bool) error {
	d := NormalizeDomain(raw)
	if strings.HasPrefix(d, "*.") {
		if !allowWildcard {
			return errors.New("Wildcards sind in diesem Modus nicht erlaubt")
		}
		base := strings.TrimPrefix(d, "*.")
		if !strings.Contains(base, ".") {
			return errors.New("Wildcard-Basisdomain muss mindestens einen Punkt enthalten (z. B. *.meinedomain.de)")
		}
		return ValidateDomain(base)
	}
	return ValidateDomain(d)
}

func dedupSortedTLSDomains(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// NormalizeListenAddr validates and normalizes a TCP/UDP listen address (accepts "8080", ":8080", "0.0.0.0:8080", "[::]:53").
func NormalizeListenAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("Port / Listen-Adresse darf nicht leer sein")
	}
	if portNum, err := strconv.Atoi(s); err == nil {
		if portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("ungültige Portnummer %d (erlaubt: 1–65535)", portNum)
		}
		return ":" + strconv.Itoa(portNum), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("ungültige Adresse %q (Beispiele: :53, :8080, 127.0.0.1:5353)", raw)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("ungültiger Port %q in %q (erlaubt: 1–65535)", portStr, raw)
	}
	if host != "" && net.ParseIP(host) == nil {
		return "", fmt.Errorf("ungültige Bind-IP %q in %q (leer lassen für alle Interfaces, z. B. :%d)", host, raw, portNum)
	}
	if host == "" {
		return ":" + strconv.Itoa(portNum), nil
	}
	return net.JoinHostPort(host, strconv.Itoa(portNum)), nil
}

// GenerateClusterSecret creates a 256-bit random hex shared secret for Cluster HMAC authentication.
func GenerateClusterSecret() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// GenerateClusterNodeID creates a short stable random identifier for a cluster node.
func GenerateClusterNodeID() string {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "node-000000"
	}
	return "node-" + hex.EncodeToString(raw[:])
}

func defaultHostName() string {
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return "LocalDNS-Node"
}

// ValidateClusterConfig normalizes and validates Multi-Site Cluster settings.
func ValidateClusterConfig(c *ClusterConfig) error {
	c.Role = strings.ToLower(strings.TrimSpace(c.Role))
	if c.Role == "" {
		c.Role = ClusterRoleStandalone
	}
	switch c.Role {
	case ClusterRoleStandalone, ClusterRolePrimary, ClusterRoleSecondary:
	default:
		return fmt.Errorf("ungültige Cluster-Rolle %q (erlaubt: standalone, primary, secondary)", c.Role)
	}
	c.NodeID = strings.TrimSpace(c.NodeID)
	if c.NodeID == "" {
		c.NodeID = GenerateClusterNodeID()
	}
	c.NodeName = strings.TrimSpace(c.NodeName)
	if c.NodeName == "" {
		c.NodeName = defaultHostName()
	}
	c.SiteLabel = strings.TrimSpace(c.SiteLabel)
	c.SharedSecret = strings.TrimSpace(c.SharedSecret)
	c.PrimaryURL = strings.TrimRight(strings.TrimSpace(c.PrimaryURL), "/")
	if c.PollIntervalSeconds < 5 {
		c.PollIntervalSeconds = 60
	}
	if c.PollIntervalSeconds > 3600 {
		c.PollIntervalSeconds = 3600
	}
	if c.Peers == nil {
		c.Peers = []ClusterPeerConfig{}
	}

	if c.Role == ClusterRolePrimary || c.Role == ClusterRoleSecondary {
		if len(c.SharedSecret) < 16 {
			return errors.New("für den Cluster-Betrieb ist ein gemeinsamer Cluster-Key (mind. 16 Zeichen) erforderlich")
		}
	}
	if c.Role == ClusterRoleSecondary {
		u, err := url.ParseRequestURI(c.PrimaryURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("für Secondary-Nodes ist eine gültige Primary-URL erforderlich (z. B. https://dns.meinedomain.de oder http://192.168.178.2:8080)")
		}
	}
	// Normalize & validate optional Multi-Site DNS Failover settings
	if c.Failover.ThresholdFailures < 1 {
		c.Failover.ThresholdFailures = 3
	}
	if c.Failover.ThresholdFailures > 60 {
		c.Failover.ThresholdFailures = 60
	}
	if c.Failover.Provider == "" {
		c.Failover.Provider = "hetzner-cloud"
	}
	if !c.Failover.UpdateIPv4 && !c.Failover.UpdateIPv6 {
		c.Failover.UpdateIPv4 = true
	}
	c.Failover.PrimaryPublicIP = strings.TrimSpace(c.Failover.PrimaryPublicIP)
	if c.Failover.PrimaryPublicIP != "" {
		addr, err := netip.ParseAddr(c.Failover.PrimaryPublicIP)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("DNS-Failover Primary Öffentliche IPv4 ist ungültig: %q", c.Failover.PrimaryPublicIP)
		}
		c.Failover.PrimaryPublicIP = addr.String()
	}
	if c.Failover.Enabled {
		dyn := DynDNSConfig{
			Enabled:    true,
			Provider:   c.Failover.Provider,
			Domain:     c.Failover.Domain,
			Token:      c.Failover.Token,
			CustomURL:  c.Failover.CustomURL,
			UpdateIPv4: c.Failover.UpdateIPv4,
			UpdateIPv6: c.Failover.UpdateIPv6,
		}
		if err := ValidateDynDNSConfig(&dyn); err != nil {
			return fmt.Errorf("DNS-Failover Konfiguration ungültig: %w", err)
		}
		c.Failover.Provider = dyn.Provider
		c.Failover.Domain = dyn.Domain
		c.Failover.Token = dyn.Token
		c.Failover.CustomURL = dyn.CustomURL
		if c.Failover.MultiIPActive && c.Failover.Provider != "hetzner-cloud" && c.Failover.Provider != "cloudflare" {
			return errors.New("Active-Active Multi-IP-DNS wird aktuell nur für Hetzner Cloud DNS und Cloudflare unterstützt")
		}
	}
	return nil
}

// GenerateRemoteToken creates a cryptographically random 20-character DNS-label-safe token ([a-z0-9], ~103 bits entropy).
func GenerateRemoteToken() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789" // unambiguous lowercase alphanumeric (31 chars, ~99 bits for 20 chars)
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	out := make([]byte, len(raw))
	for i, b := range raw {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

// ValidateDynDNSConfig validates DynDNS settings.
func ValidateDynDNSConfig(d *DynDNSConfig) error {
	d.Provider = strings.ToLower(strings.TrimSpace(d.Provider))
	if d.Provider == "" {
		d.Provider = "ipv64"
	}
	d.Domain = NormalizeDomain(d.Domain)
	d.Token = strings.TrimSpace(d.Token)
	d.CustomURL = strings.TrimSpace(d.CustomURL)
	if d.IntervalMinutes < 1 {
		d.IntervalMinutes = 5
	}
	if d.IntervalMinutes > 1440 {
		d.IntervalMinutes = 1440
	}
	if !d.UpdateIPv4 && !d.UpdateIPv6 {
		d.UpdateIPv4 = true
	}
	if !d.Enabled {
		return nil
	}
	switch d.Provider {
	case "ipv64", "hetzner-cloud", "cloudflare", "duckdns":
		if err := ValidateDomain(d.Domain); err != nil {
			return fmt.Errorf("DynDNS Domain ungültig: %w", err)
		}
		if d.Token == "" {
			return fmt.Errorf("für DynDNS-Anbieter %q ist ein API-Token / Update-Key erforderlich", d.Provider)
		}
	case "custom":
		u, err := url.ParseRequestURI(d.CustomURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("für Custom-DynDNS ist eine gültige HTTP(S)-URL erforderlich (Platzhalter: {ip}, {ip6}, {domain})")
		}
	default:
		return fmt.Errorf("unbekannter DynDNS-Anbieter %q (erlaubt: ipv64, hetzner-cloud, cloudflare, duckdns, custom)", d.Provider)
	}
	return nil
}

// ValidateDeployTarget normalizes and validates a certificate deploy target.
func ValidateDeployTarget(t *CertDeployTarget) error {
	t.ID = strings.TrimSpace(t.ID)
	t.Name = strings.TrimSpace(t.Name)
	t.Type = strings.ToLower(strings.TrimSpace(t.Type))
	t.URL = strings.TrimRight(strings.TrimSpace(t.URL), "/")
	t.Username = strings.TrimSpace(t.Username)
	t.NodeName = strings.TrimSpace(t.NodeName)
	t.CertDesc = strings.TrimSpace(t.CertDesc)
	t.CertPath = strings.TrimSpace(t.CertPath)
	t.KeyPath = strings.TrimSpace(t.KeyPath)
	t.ReloadCmd = strings.TrimSpace(t.ReloadCmd)

	switch t.Type {
	case DeployTypeFritzBox, DeployTypeSynology, DeployTypeProxmox, DeployTypeTrueNAS, DeployTypeOPNsense, DeployTypeUniFi,
		DeployTypeSSH, DeployTypeQNAP, DeployTypeUnraid, DeployTypePfSense, DeployTypeNPM, DeployTypePortainer, DeployTypeWebhook:
	default:
		return fmt.Errorf("unbekannter Ziel-Typ %q", t.Type)
	}
	if t.Name == "" {
		switch t.Type {
		case DeployTypeFritzBox:
			t.Name = "FRITZ!Box"
		case DeployTypeSynology:
			t.Name = "Synology NAS"
		case DeployTypeProxmox:
			t.Name = "Proxmox VE"
		case DeployTypeTrueNAS:
			t.Name = "TrueNAS"
		case DeployTypeOPNsense:
			t.Name = "OPNsense"
		case DeployTypeUniFi:
			t.Name = "UniFi Cloud Key"
		case DeployTypeSSH:
			t.Name = "SSH-/Linux-Server"
		case DeployTypeQNAP:
			t.Name = "QNAP NAS"
		case DeployTypeUnraid:
			t.Name = "Unraid"
		case DeployTypePfSense:
			t.Name = "pfSense"
		case DeployTypeNPM:
			t.Name = "Nginx Proxy Manager"
		case DeployTypePortainer:
			t.Name = "Portainer"
		default:
			t.Name = "Webhook-Ziel"
		}
	}
	if t.URL == "" {
		return errors.New("Ziel-URL darf nicht leer sein")
	}
	if t.Type == DeployTypeUniFi || t.Type == DeployTypeSSH || t.Type == DeployTypeUnraid {
		if !strings.Contains(t.URL, "://") {
			t.URL = "ssh://" + t.URL
		}
		u, err := url.Parse(t.URL)
		if err != nil || (u.Scheme != "ssh" && u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("ungültige SSH-Adresse %q (z. B. ssh://192.168.1.5:22 oder 192.168.1.5)", t.URL)
		}
		if t.Username == "" {
			t.Username = "root"
		}
	} else {
		u, err := url.Parse(t.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("ungültige Ziel-URL %q (muss mit http:// oder https:// beginnen)", t.URL)
		}
	}
	if t.Type == DeployTypeSSH && (t.CertPath == "" || t.KeyPath == "") {
		return errors.New("für SSH-/Linux-Server sind Zielpfad für Zertifikat (cert_path) und Private-Key (key_path) erforderlich")
	}
	if t.Type == DeployTypeSynology && t.Username == "" {
		return errors.New("für Synology NAS ist ein Admin-Benutzername erforderlich")
	}
	if t.Type == DeployTypeQNAP && t.Username == "" {
		return errors.New("für QNAP NAS ist ein Admin-Benutzername erforderlich")
	}
	if t.Type == DeployTypeNPM && t.Username == "" {
		return errors.New("für Nginx Proxy Manager ist die E-Mail/Benutzername erforderlich")
	}
	if t.Type == DeployTypeProxmox && t.Username == "" {
		return errors.New("für Proxmox VE ist ein Benutzername oder Token-Name (z. B. root@pam!localdns) erforderlich")
	}
	if t.Type == DeployTypeOPNsense && t.Username == "" {
		return errors.New("für OPNsense ist der API-Key (im Feld Benutzername) erforderlich")
	}
	if t.Type != DeployTypeWebhook && t.Password == "" {
		return errors.New("Passwort bzw. API-Token für das Zielgerät darf nicht leer sein")
	}
	return nil
}

// ValidateMQTTConfig normalizes and validates Home Assistant MQTT integration settings.
func ValidateMQTTConfig(m *MQTTConfig) error {
	m.Broker = strings.TrimSpace(m.Broker)
	m.Username = strings.TrimSpace(m.Username)
	m.ClientID = strings.TrimSpace(m.ClientID)
	m.BaseTopic = strings.Trim(strings.TrimSpace(m.BaseTopic), "/")
	m.DiscoveryPrefix = strings.Trim(strings.TrimSpace(m.DiscoveryPrefix), "/")
	if m.ClientID == "" {
		m.ClientID = "localdns"
	}
	if m.BaseTopic == "" {
		m.BaseTopic = "localdns"
	}
	if m.DiscoveryPrefix == "" {
		m.DiscoveryPrefix = "homeassistant"
	}
	if m.PublishIntervalSec <= 0 {
		m.PublishIntervalSec = 30
	}
	if m.PublishIntervalSec < 5 {
		m.PublishIntervalSec = 5
	}
	if m.PublishIntervalSec > 3600 {
		m.PublishIntervalSec = 3600
	}
	if !m.Enabled && m.Broker == "" {
		return nil
	}
	if m.Broker == "" {
		return errors.New("MQTT-Broker-URL darf nicht leer sein (z. B. tcp://192.168.1.10:1883)")
	}
	raw := m.Broker
	if !strings.Contains(raw, "://") {
		raw = "tcp://" + raw
		m.Broker = raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "tcp" && u.Scheme != "mqtt" && u.Scheme != "tls" && u.Scheme != "mqtts") || u.Hostname() == "" {
		return fmt.Errorf("ungültige MQTT-Broker-URL %q (erlaubt: tcp://, mqtt://, tls://, mqtts://)", m.Broker)
	}
	return nil
}

// NormalizeGitHubRepo converts "https://github.com/owner/repo.git" or "owner/repo" into "owner/repo".
func NormalizeGitHubRepo(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://github.com/")
	s = strings.TrimPrefix(s, "http://github.com/")
	s = strings.TrimPrefix(s, "github.com/")
	s = strings.TrimSuffix(s, ".git")
	s = strings.Trim(s, "/")
	return s
}

// ValidateUpdateConfig normalizes and validates GitHub auto-updater settings.
func ValidateUpdateConfig(u *UpdateConfig) error {
	u.GitHubRepo = NormalizeGitHubRepo(u.GitHubRepo)
	u.GitHubToken = strings.TrimSpace(u.GitHubToken)
	if u.CheckIntervalHours <= 0 {
		u.CheckIntervalHours = 6
	}
	if u.CheckIntervalHours > 168 {
		u.CheckIntervalHours = 168
	}
	if !u.Enabled && u.GitHubRepo == "" {
		return nil
	}
	parts := strings.Split(u.GitHubRepo, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("GitHub-Repository muss das Format 'benutzer/repository' haben (z. B. Niemand2006/local-dns)")
	}
	for _, seg := range parts {
		if seg == "." || seg == ".." {
			return errors.New("ungültiger GitHub-Repository-Name")
		}
		for _, r := range seg {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
				return fmt.Errorf("ungültiges Zeichen %q im GitHub-Repository-Namen", r)
			}
		}
	}
	return nil
}

// NormalizeCountryCodes validates and deduplicates ISO-3166-1 alpha-2 country codes (e.g. "DE", "AT", "CH").
func NormalizeCountryCodes(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		cc := strings.ToUpper(strings.TrimSpace(raw))
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			continue
		}
		if _, dup := seen[cc]; dup {
			continue
		}
		seen[cc] = struct{}{}
		out = append(out, cc)
	}
	sort.Strings(out)
	return out
}

// ValidateMikroTikConfig normalizes and validates RouterOS v7 REST API sync settings.
func ValidateMikroTikConfig(m *MikroTikConfig) error {
	m.URL = strings.TrimRight(strings.TrimSpace(m.URL), "/")
	m.Username = strings.TrimSpace(m.Username)
	m.DomainSuffix = strings.Trim(NormalizeDomain(m.DomainSuffix), ".")
	if m.IntervalSeconds < 10 {
		m.IntervalSeconds = 60
	} else if m.IntervalSeconds > 3600 {
		m.IntervalSeconds = 3600
	}
	if m.DomainSuffix != "" {
		// Allow single-label LAN suffixes like "lan" or "home" as well as multi-label ones like "home.arpa".
		if err := ValidateDomain("host." + m.DomainSuffix); err != nil {
			return fmt.Errorf("MikroTik Domain-Endung ungültig: %w", err)
		}
	}
	if len(m.AllowedServers) > 0 {
		seen := make(map[string]struct{}, len(m.AllowedServers))
		cleaned := make([]string, 0, len(m.AllowedServers))
		for _, raw := range m.AllowedServers {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			key := strings.ToLower(s)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			cleaned = append(cleaned, s)
		}
		m.AllowedServers = cleaned
	} else {
		m.AllowedServers = nil
	}
	if len(m.AllowedCIDRs) > 0 {
		seen := make(map[string]struct{}, len(m.AllowedCIDRs))
		cleaned := make([]string, 0, len(m.AllowedCIDRs))
		for _, raw := range m.AllowedCIDRs {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			norm, err := NormalizeIPOrCIDR(s)
			if err != nil {
				return fmt.Errorf("ungültiger MikroTik IP-/Subnetz-Filter %q: %w", s, err)
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			cleaned = append(cleaned, norm)
		}
		m.AllowedCIDRs = cleaned
	} else {
		m.AllowedCIDRs = nil
	}
	if m.URL != "" {
		u, err := url.ParseRequestURI(m.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("MikroTik URL muss mit http:// oder https:// beginnen (z. B. https://192.168.88.1)")
		}
	}
	if !m.Enabled {
		return nil
	}
	if m.URL == "" {
		return errors.New("MikroTik Router-URL darf nicht leer sein")
	}
	if m.Username == "" {
		return errors.New("MikroTik Benutzername darf nicht leer sein")
	}
	if !m.SyncDHCPLeases && !m.SyncStaticDNS {
		return errors.New("mindestens DHCP-Leases oder statische DNS-Einträge müssen aktiviert sein")
	}
	return nil
}

// ValidateFritzBoxConfig normalizes and validates FRITZ!Box TR-064 sync settings.
func ValidateFritzBoxConfig(f *FritzBoxConfig) error {
	f.Host = strings.TrimRight(strings.TrimSpace(f.Host), "/")
	f.Username = strings.TrimSpace(f.Username)
	f.DomainSuffix = strings.Trim(NormalizeDomain(f.DomainSuffix), ".")
	if f.IntervalSeconds < 10 {
		f.IntervalSeconds = 60
	} else if f.IntervalSeconds > 3600 {
		f.IntervalSeconds = 3600
	}
	if f.DomainSuffix != "" {
		if err := ValidateDomain("host." + f.DomainSuffix); err != nil {
			return fmt.Errorf("FRITZ!Box Domain-Endung ungültig: %w", err)
		}
	}
	if f.Host != "" && strings.Contains(f.Host, "://") {
		u, err := url.ParseRequestURI(f.Host)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("FRITZ!Box URL muss mit http:// oder https:// beginnen (z. B. https://192.168.178.1:49443)")
		}
	}
	if !f.Enabled {
		return nil
	}
	if f.Host == "" {
		return errors.New("FRITZ!Box Adresse darf nicht leer sein (z. B. fritz.box oder 192.168.178.1)")
	}
	if f.Password == "" {
		return errors.New("FRITZ!Box Passwort darf nicht leer sein")
	}
	return nil
}

// ValidateCustomService normalizes and validates a user-defined 1-click blockable service.
// All custom service IDs use the "custom_" prefix so built-in service IDs can never be shadowed.
func ValidateCustomService(cs *CustomService) error {
	cs.Name = strings.TrimSpace(cs.Name)
	if cs.Name == "" {
		return errors.New("Name für eigenen Dienst darf nicht leer sein")
	}
	if len([]rune(cs.Name)) > 60 {
		cs.Name = string([]rune(cs.Name)[:60])
	}
	cs.Category = strings.TrimSpace(cs.Category)
	if cs.Category == "" {
		cs.Category = "Eigene Dienste"
	} else if len([]rune(cs.Category)) > 40 {
		cs.Category = string([]rune(cs.Category)[:40])
	}
	cs.Icon = strings.TrimSpace(cs.Icon)
	if cs.Icon == "" {
		cs.Icon = "🧩"
	} else if len([]rune(cs.Icon)) > 8 {
		cs.Icon = string([]rune(cs.Icon)[:8])
	}

	rawID := strings.ToLower(strings.TrimSpace(cs.ID))
	if rawID == "" {
		rawID = "custom_" + slugifyServiceID(cs.Name)
	}
	if !strings.HasPrefix(rawID, "custom_") {
		return errors.New("Eigene Dienst-ID muss mit 'custom_' beginnen")
	}
	slug := slugifyServiceID(strings.TrimPrefix(rawID, "custom_"))
	if slug == "" {
		slug = "service"
	}
	cs.ID = "custom_" + slug

	seen := make(map[string]struct{}, len(cs.Domains))
	cleaned := make([]string, 0, len(cs.Domains))
	for _, raw := range cs.Domains {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if err := ValidateDomain(d); err != nil {
			return fmt.Errorf("ungültige Domain %q: %w", raw, err)
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		cleaned = append(cleaned, d)
	}
	if len(cleaned) == 0 {
		return errors.New("mindestens eine gültige Domain für den eigenen Dienst erforderlich")
	}
	if len(cleaned) > 100 {
		return errors.New("maximal 100 Domains pro eigenem Dienst erlaubt")
	}
	sort.Strings(cleaned)
	cs.Domains = cleaned
	return nil
}

func slugifyServiceID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
		} else if b.Len() > 0 && !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if len(out) > 40 {
		out = strings.TrimRight(out[:40], "_")
	}
	return out
}

// ValidateRegex verifies that a regex pattern compiles cleanly.
func ValidateRegex(pattern string) (string, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return "", errors.New("Regex-Muster darf nicht leer sein")
	}
	if len(p) > 256 {
		return "", errors.New("Regex-Muster ist zu lang (max. 256 Zeichen)")
	}
	if _, err := regexp.Compile(p); err != nil {
		return "", fmt.Errorf("ungültige Regex: %w", err)
	}
	return p, nil
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create config dir: %w", err)
		}
	}

	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmpPath := s.path + ".tmp"
	// Restrict config.json permissions to owner-only (0600) because it stores API tokens and password hashes.
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		// Fallback for older filesystems where rename over existing file may fail.
		_ = os.Remove(s.path)
		if err2 := os.Rename(tmpPath, s.path); err2 != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("replace config: %w", err2)
		}
	}
	return nil
}

func normalizeConfig(cfg *Config) {
	def := DefaultConfig()
	if strings.TrimSpace(cfg.DNSAddr) == "" {
		cfg.DNSAddr = def.DNSAddr
	}
	if strings.TrimSpace(cfg.WebAddr) == "" {
		cfg.WebAddr = def.WebAddr
	}
	if strings.TrimSpace(cfg.CacheDir) == "" {
		cfg.CacheDir = def.CacheDir
	}
	if cfg.BlockMode != BlockModeNull && cfg.BlockMode != BlockModeNXDomain && cfg.BlockMode != BlockModePage {
		cfg.BlockMode = BlockModeNull
	}
	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = def.Upstreams
	} else {
		cleaned := make([]string, 0, len(cfg.Upstreams))
		seen := make(map[string]struct{}, len(cfg.Upstreams))
		for _, u := range cfg.Upstreams {
			if norm, err := NormalizeUpstream(u); err == nil {
				if _, ok := seen[norm]; !ok {
					seen[norm] = struct{}{}
					cleaned = append(cleaned, norm)
				}
			}
		}
		if len(cleaned) == 0 {
			cfg.Upstreams = def.Upstreams
		} else {
			cfg.Upstreams = cleaned
		}
	}
	if cfg.CacheMaxEntries <= 0 {
		cfg.CacheMaxEntries = def.CacheMaxEntries
	}
	if cfg.CacheMaxEntries > 100000 {
		cfg.CacheMaxEntries = 100000
	}
	if cfg.CacheMinTTLSec <= 0 {
		cfg.CacheMinTTLSec = 5
	}
	if cfg.CacheMinTTLSec > 3600 {
		cfg.CacheMinTTLSec = 3600
	}
	if cfg.CacheMaxTTLSec <= 0 {
		cfg.CacheMaxTTLSec = 3600
	}
	if cfg.CacheMaxTTLSec < 60 {
		cfg.CacheMaxTTLSec = 60
	}
	if cfg.CacheMaxTTLSec > 86400 {
		cfg.CacheMaxTTLSec = 86400
	}
	if cfg.CacheMinTTLSec > cfg.CacheMaxTTLSec {
		cfg.CacheMinTTLSec = cfg.CacheMaxTTLSec
	}
	if cfg.DNSAllowedCIDRs == nil {
		cfg.DNSAllowedCIDRs = DefaultDNSAllowedCIDRs()
	} else {
		cfg.DNSAllowedCIDRs = dedupSortedIPs(cfg.DNSAllowedCIDRs)
	}
	if cfg.Backup.IntervalHours <= 0 {
		cfg.Backup.IntervalHours = 24
	}
	if cfg.Backup.IntervalHours > 720 {
		cfg.Backup.IntervalHours = 720
	}
	if cfg.Backup.RetentionCount <= 0 {
		cfg.Backup.RetentionCount = 14
	}
	if cfg.Backup.RetentionCount > 90 {
		cfg.Backup.RetentionCount = 90
	}
	cfg.Backup.Dir = strings.TrimSpace(cfg.Backup.Dir)
	if strings.TrimSpace(cfg.Update.GitHubRepo) == "" && cfg.Update.CheckIntervalHours == 0 {
		// Fresh upgrade from an older config.json: enable update checks against the default repo.
		cfg.Update.Enabled = true
		cfg.Update.GitHubRepo = "Niemand2006/local-dns"
		cfg.Update.CheckIntervalHours = 6
		cfg.Update.NotifyOnUpdate = true
	} else {
		cfg.Update.GitHubRepo = NormalizeGitHubRepo(cfg.Update.GitHubRepo)
		if cfg.Update.CheckIntervalHours <= 0 {
			cfg.Update.CheckIntervalHours = 6
		}
		if cfg.Update.CheckIntervalHours > 168 {
			cfg.Update.CheckIntervalHours = 168
		}
	}
	cfg.Update.GitHubToken = strings.TrimSpace(cfg.Update.GitHubToken)
	if cfg.CacheServeStaleMaxAgeSec <= 0 {
		cfg.CacheServeStaleMaxAgeSec = 86400
	}
	if cfg.CacheServeStaleMaxAgeSec < 60 {
		cfg.CacheServeStaleMaxAgeSec = 60
	}
	if cfg.CacheServeStaleMaxAgeSec > 604800 {
		cfg.CacheServeStaleMaxAgeSec = 604800
	}
	if cfg.QueryLogRetentionDays < 0 {
		cfg.QueryLogRetentionDays = 0
	}
	if cfg.QueryLogRetentionDays > 90 {
		cfg.QueryLogRetentionDays = 90
	}
	cfg.DNSRebindingAllowlist = dedupSortedDomains(cfg.DNSRebindingAllowlist)
	if cfg.AutoUpdateHours < 0 {
		cfg.AutoUpdateHours = 0
	}
	if strings.TrimSpace(cfg.RouterAddr) != "" {
		if norm, err := NormalizeUpstream(cfg.RouterAddr); err == nil {
			cfg.RouterAddr = norm
		} else {
			cfg.RouterAddr = ""
		}
	}
	if cfg.Blocklists == nil {
		cfg.Blocklists = def.Blocklists
	} else if len(cfg.Blocklists) > 0 {
		// Remove deprecated / broken built-in lists (legacy tiktok-native and broken HaGeZi GitHub URLs).
		filteredBL := make([]BlocklistEntry, 0, len(cfg.Blocklists))
		for _, bl := range cfg.Blocklists {
			idLower := strings.ToLower(strings.TrimSpace(bl.ID))
			urlLower := strings.ToLower(strings.TrimSpace(bl.URL))
			if bl.Builtin && (idLower == "tiktok-native" || strings.HasPrefix(idLower, "hagezi-") || strings.Contains(urlLower, "hagezi/dns-blocklists")) {
				continue
			}
			filteredBL = append(filteredBL, bl)
		}
		cfg.Blocklists = filteredBL

		// Automatically surface newly added built-in one-click blocklists on upgrades (always disabled by default).
		seenID := make(map[string]struct{}, len(cfg.Blocklists))
		seenURL := make(map[string]struct{}, len(cfg.Blocklists))
		for _, bl := range cfg.Blocklists {
			seenID[strings.ToLower(strings.TrimSpace(bl.ID))] = struct{}{}
			seenURL[strings.ToLower(strings.TrimSpace(bl.URL))] = struct{}{}
		}
		for _, builtin := range DefaultBlocklists() {
			idKey := strings.ToLower(strings.TrimSpace(builtin.ID))
			urlKey := strings.ToLower(strings.TrimSpace(builtin.URL))
			if _, ok := seenID[idKey]; ok {
				continue
			}
			if _, ok := seenURL[urlKey]; ok {
				continue
			}
			if idKey != "doh-bypass" {
				builtin.Enabled = false
			}
			cfg.Blocklists = append(cfg.Blocklists, builtin)
			seenID[idKey] = struct{}{}
			seenURL[urlKey] = struct{}{}
		}
	}
	cfg.Whitelist = dedupSortedDomains(cfg.Whitelist)
	cfg.Blacklist = dedupSortedDomains(cfg.Blacklist)
	cfg.RegexBlacklist = dedupValidRegexes(cfg.RegexBlacklist)
	if cfg.TempAllows == nil {
		cfg.TempAllows = []TempAllowRule{}
	} else {
		cleanedTA := make([]TempAllowRule, 0, len(cfg.TempAllows))
		seenTA := make(map[string]struct{}, len(cfg.TempAllows))
		for _, ta := range cfg.TempAllows {
			if err := ValidateTempAllowRule(&ta); err != nil {
				continue
			}
			if ta.ID == "" {
				ta.ID = fmt.Sprintf("ta-%d", len(cleanedTA)+1)
			}
			if _, dup := seenTA[ta.ID]; dup {
				continue
			}
			seenTA[ta.ID] = struct{}{}
			cleanedTA = append(cleanedTA, ta)
		}
		cfg.TempAllows = cleanedTA
	}
	if cfg.LocalRecords == nil {
		cfg.LocalRecords = []LocalRecord{}
	} else {
		for i := range cfg.LocalRecords {
			if NormalizeLocalRecordScope(cfg.LocalRecords[i].Scope) == LocalRecordScopeAll {
				cfg.LocalRecords[i].Scope = ""
			} else {
				cfg.LocalRecords[i].Scope = NormalizeLocalRecordScope(cfg.LocalRecords[i].Scope)
			}
		}
	}
	if cfg.ConditionalForwards == nil {
		cfg.ConditionalForwards = []ConditionalForward{}
	} else {
		cleanedCF := make([]ConditionalForward, 0, len(cfg.ConditionalForwards))
		seenCF := make(map[string]struct{}, len(cfg.ConditionalForwards))
		for _, cf := range cfg.ConditionalForwards {
			if err := ValidateConditionalForward(&cf); err != nil {
				continue
			}
			if _, dup := seenCF[cf.Domain]; dup {
				continue
			}
			seenCF[cf.Domain] = struct{}{}
			cleanedCF = append(cleanedCF, cf)
		}
		sort.Slice(cleanedCF, func(i, j int) bool {
			return cleanedCF[i].Domain < cleanedCF[j].Domain
		})
		cfg.ConditionalForwards = cleanedCF
	}
	if cfg.Groups == nil {
		cfg.Groups = []Group{}
	}
	validGroupIDs := make(map[string]struct{}, len(cfg.Groups))
	for i := range cfg.Groups {
		cfg.Groups[i].Name = strings.TrimSpace(cfg.Groups[i].Name)
		cfg.Groups[i].Description = strings.TrimSpace(cfg.Groups[i].Description)
		cfg.Groups[i].BlockedServices = dedupSortedStrings(cfg.Groups[i].BlockedServices)
		cfg.Groups[i].CustomBlocked = dedupSortedDomains(cfg.Groups[i].CustomBlocked)
		cfg.Groups[i].CustomAllowed = dedupSortedDomains(cfg.Groups[i].CustomAllowed)
		cfg.Groups[i].YouTubeRestricted = NormalizeYouTubeRestrict(cfg.Groups[i].YouTubeRestricted)
		if cfg.Groups[i].Schedule != nil {
			if err := ValidateSchedule(cfg.Groups[i].Schedule); err != nil {
				cfg.Groups[i].Schedule = nil
			}
		}
		if len(cfg.Groups[i].TimeBudgets) > 0 {
			cleanedTB := make([]GroupTimeBudget, 0, len(cfg.Groups[i].TimeBudgets))
			for _, tb := range cfg.Groups[i].TimeBudgets {
				single := []GroupTimeBudget{tb}
				if ValidateTimeBudgets(single) == nil {
					cleanedTB = append(cleanedTB, single[0])
				}
			}
			if len(cleanedTB) > 0 {
				_ = ValidateTimeBudgets(cleanedTB)
				cfg.Groups[i].TimeBudgets = cleanedTB
			} else {
				cfg.Groups[i].TimeBudgets = nil
			}
		}
		if cfg.Groups[i].ID != "" {
			validGroupIDs[cfg.Groups[i].ID] = struct{}{}
		}
	}
	if cfg.Devices == nil {
		cfg.Devices = []Device{}
	}
	cleanedDevices := make([]Device, 0, len(cfg.Devices))
	seenMACs := make(map[string]struct{}, len(cfg.Devices))
	for _, dev := range cfg.Devices {
		mac, err := NormalizeMAC(dev.MAC)
		if err != nil {
			continue
		}
		if _, dup := seenMACs[mac]; dup {
			continue
		}
		seenMACs[mac] = struct{}{}
		dev.MAC = mac
		dev.Name = strings.TrimSpace(dev.Name)
		dev.Notes = strings.TrimSpace(dev.Notes)
		dev.LastIP = strings.TrimSpace(dev.LastIP)
		filteredGroups := make([]string, 0, len(dev.GroupIDs))
		seenG := make(map[string]struct{}, len(dev.GroupIDs))
		for _, gid := range dev.GroupIDs {
			if _, ok := validGroupIDs[gid]; !ok {
				continue
			}
			if _, dup := seenG[gid]; dup {
				continue
			}
			seenG[gid] = struct{}{}
			filteredGroups = append(filteredGroups, gid)
		}
		sort.Strings(filteredGroups)
		dev.GroupIDs = filteredGroups
		cleanedDevices = append(cleanedDevices, dev)
	}
	cfg.Devices = cleanedDevices

	if cfg.TLS.Mode != TLSModeHTTP01 && cfg.TLS.Mode != TLSModeDNS01 && cfg.TLS.Mode != TLSModeManual {
		cfg.TLS.Mode = TLSModeHTTP01
	}
	if strings.TrimSpace(cfg.TLS.HTTPSAddr) == "" {
		cfg.TLS.HTTPSAddr = ":443"
	}
	if strings.TrimSpace(cfg.TLS.HTTPAddr) == "" {
		cfg.TLS.HTTPAddr = ":80"
	}
	if strings.TrimSpace(cfg.TLS.CertDir) == "" {
		cfg.TLS.CertDir = "certs"
	}
	cfg.TLS.Domain = NormalizeDomain(cfg.TLS.Domain)
	cfg.TLS.ExtraDomains = dedupSortedTLSDomains(cfg.TLS.ExtraDomains)
	cfg.TLS.DefaultCertID = strings.TrimSpace(cfg.TLS.DefaultCertID)
	if cfg.TLS.Certificates == nil {
		cfg.TLS.Certificates = []ManagedCertificate{}
	} else {
		for i := range cfg.TLS.Certificates {
			cfg.TLS.Certificates[i].Domains = dedupSortedTLSDomains(cfg.TLS.Certificates[i].Domains)
		}
	}
	// Seamless one-time migration from legacy single-certificate TLS config into the unified Certificates list.
	if len(cfg.TLS.Certificates) == 0 && (cfg.TLS.Domain != "" || (cfg.TLS.Mode == TLSModeManual && cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "")) {
		var migDomains []string
		if cfg.TLS.Domain != "" {
			migDomains = append(migDomains, cfg.TLS.Domain)
		}
		migDomains = append(migDomains, cfg.TLS.ExtraDomains...)
		migDomains = dedupSortedTLSDomains(migDomains)

		name := cfg.TLS.Domain
		if name == "" {
			name = "Standard-Zertifikat"
		}
		mig := ManagedCertificate{
			ID:        "default-cert",
			Name:      name,
			Mode:      cfg.TLS.Mode,
			Domains:   migDomains,
			CertFile:  cfg.TLS.CertFile,
			KeyFile:   cfg.TLS.KeyFile,
			Staging:   cfg.TLS.Staging,
			AutoRenew: true,
		}
		cfg.TLS.Certificates = []ManagedCertificate{mig}
		cfg.TLS.DefaultCertID = mig.ID
		cfg.TLS.ExtraDomains = nil
		cfg.TLS.CertFile = ""
		cfg.TLS.KeyFile = ""
		if strings.HasPrefix(cfg.TLS.Domain, "*.") {
			cfg.TLS.Domain = ""
		}
	}
	// Ensure DefaultCertID always points to an existing certificate when at least one is configured.
	if len(cfg.TLS.Certificates) > 0 {
		foundDef := false
		for _, mc := range cfg.TLS.Certificates {
			if mc.ID == cfg.TLS.DefaultCertID {
				foundDef = true
				break
			}
		}
		if !foundDef {
			cfg.TLS.DefaultCertID = cfg.TLS.Certificates[0].ID
		}
	} else {
		cfg.TLS.DefaultCertID = ""
	}
	if cfg.TLS.DeployTargets == nil {
		cfg.TLS.DeployTargets = []CertDeployTarget{}
	}

	if strings.TrimSpace(cfg.Proxy.HTTPAddr) == "" {
		cfg.Proxy.HTTPAddr = ":80"
	}
	if cfg.Proxy.HealthCheckSeconds < 0 {
		cfg.Proxy.HealthCheckSeconds = 0
	}
	if cfg.Notify.Provider == "" {
		cfg.Notify.Provider = "ntfy"
	}
	if strings.TrimSpace(cfg.RemoteDNS.DoTAddr) == "" {
		cfg.RemoteDNS.DoTAddr = ":853"
	}
	cfg.RemoteDNS.BaseDomain = strings.TrimPrefix(NormalizeDomain(cfg.RemoteDNS.BaseDomain), "*.")
	if cfg.RemoteDNS.Clients == nil {
		cfg.RemoteDNS.Clients = []RemoteDNSClient{}
	}
	for i := range cfg.RemoteDNS.Clients {
		cfg.RemoteDNS.Clients[i].Name = strings.TrimSpace(cfg.RemoteDNS.Clients[i].Name)
		cfg.RemoteDNS.Clients[i].Token = strings.ToLower(strings.TrimSpace(cfg.RemoteDNS.Clients[i].Token))
		if cfg.RemoteDNS.Clients[i].GroupIDs == nil {
			cfg.RemoteDNS.Clients[i].GroupIDs = []string{}
		}
	}
	if cfg.DynDNS.Provider == "" {
		cfg.DynDNS.Provider = "ipv64"
	}
	if cfg.DynDNS.IntervalMinutes <= 0 {
		cfg.DynDNS.IntervalMinutes = 5
	}
	if !cfg.DynDNS.UpdateIPv4 && !cfg.DynDNS.UpdateIPv6 {
		cfg.DynDNS.UpdateIPv4 = true
	}
	if cfg.Cluster.Role != ClusterRolePrimary && cfg.Cluster.Role != ClusterRoleSecondary {
		cfg.Cluster.Role = ClusterRoleStandalone
	}
	if strings.TrimSpace(cfg.Cluster.NodeID) == "" {
		cfg.Cluster.NodeID = GenerateClusterNodeID()
	}
	if strings.TrimSpace(cfg.Cluster.NodeName) == "" {
		cfg.Cluster.NodeName = defaultHostName()
	}
	if cfg.Cluster.PollIntervalSeconds < 5 {
		cfg.Cluster.PollIntervalSeconds = 60
	}
	if cfg.Cluster.Peers == nil {
		cfg.Cluster.Peers = []ClusterPeerConfig{}
	}
	if cfg.Cluster.Failover.ThresholdFailures < 1 {
		cfg.Cluster.Failover.ThresholdFailures = 3
	}
	if cfg.Cluster.Failover.Provider == "" {
		cfg.Cluster.Failover.Provider = "hetzner-cloud"
	}
	if !cfg.Cluster.Failover.UpdateIPv4 && !cfg.Cluster.Failover.UpdateIPv6 {
		cfg.Cluster.Failover.UpdateIPv4 = true
	}
	cfg.HetznerDNS.Mode = strings.ToLower(strings.TrimSpace(cfg.HetznerDNS.Mode))
	if cfg.HetznerDNS.Mode != "legacy" {
		cfg.HetznerDNS.Mode = "cloud"
	}
	cfg.HetznerDNS.Token = strings.TrimSpace(cfg.HetznerDNS.Token)
	cfg.MikroTik.URL = strings.TrimRight(strings.TrimSpace(cfg.MikroTik.URL), "/")
	cfg.MikroTik.Username = strings.TrimSpace(cfg.MikroTik.Username)
	cfg.MikroTik.DomainSuffix = strings.Trim(NormalizeDomain(cfg.MikroTik.DomainSuffix), ".")
	if cfg.MikroTik.IntervalSeconds < 10 {
		cfg.MikroTik.IntervalSeconds = 60
	} else if cfg.MikroTik.IntervalSeconds > 3600 {
		cfg.MikroTik.IntervalSeconds = 3600
	}
	if !cfg.MikroTik.Enabled && cfg.MikroTik.URL == "" && !cfg.MikroTik.SyncDHCPLeases && !cfg.MikroTik.SyncStaticDNS {
		// Initialize sensible defaults for existing config.json files upgraded from older versions.
		cfg.MikroTik.InsecureSkipVerify = true
		cfg.MikroTik.SyncDHCPLeases = true
		cfg.MikroTik.IncludeBoundOnly = true
		cfg.MikroTik.RegisterDNS = true
	}
	cfg.FritzBox.Host = strings.TrimRight(strings.TrimSpace(cfg.FritzBox.Host), "/")
	cfg.FritzBox.Username = strings.TrimSpace(cfg.FritzBox.Username)
	cfg.FritzBox.DomainSuffix = strings.Trim(NormalizeDomain(cfg.FritzBox.DomainSuffix), ".")
	if cfg.FritzBox.IntervalSeconds < 10 {
		cfg.FritzBox.IntervalSeconds = 60
	} else if cfg.FritzBox.IntervalSeconds > 3600 {
		cfg.FritzBox.IntervalSeconds = 3600
	}
	if !cfg.FritzBox.Enabled && cfg.FritzBox.Host == "" && cfg.FritzBox.Username == "" && !cfg.FritzBox.UseHTTPS && !cfg.FritzBox.RegisterDNS && !cfg.FritzBox.IncludeInactive {
		cfg.FritzBox.Host = "fritz.box"
		cfg.FritzBox.UseHTTPS = true
		cfg.FritzBox.InsecureSkipVerify = true
		cfg.FritzBox.RegisterDNS = true
		cfg.FritzBox.IncludeInactive = true
	}
	for i := range cfg.ChoreTasks {
		t := &cfg.ChoreTasks[i]
		t.ID = strings.TrimSpace(t.ID)
		t.Title = strings.TrimSpace(t.Title)
		t.Icon = strings.TrimSpace(t.Icon)
		if t.Icon == "" {
			t.Icon = "⭐"
		}
		if t.Minutes < 5 {
			t.Minutes = 5
		} else if t.Minutes > 120 {
			t.Minutes = 120
		}
		if t.MaxPerDay < 1 {
			t.MaxPerDay = 1
		} else if t.MaxPerDay > 10 {
			t.MaxPerDay = 10
		}
		t.GroupID = strings.TrimSpace(t.GroupID)
	}
	if len(cfg.ChoreClaims) > 100 {
		cfg.ChoreClaims = cfg.ChoreClaims[len(cfg.ChoreClaims)-100:]
	}
	for i := range cfg.Groups {
		if len(cfg.Groups[i].BankHistory) > 40 {
			cfg.Groups[i].BankHistory = cfg.Groups[i].BankHistory[len(cfg.Groups[i].BankHistory)-40:]
		}
	}
	if len(cfg.CustomServices) > 0 {
		seenCS := make(map[string]struct{}, len(cfg.CustomServices))
		cleanedCS := make([]CustomService, 0, len(cfg.CustomServices))
		for _, rawCS := range cfg.CustomServices {
			if len(cleanedCS) >= 64 {
				break
			}
			cs := rawCS
			if ValidateCustomService(&cs) != nil {
				continue
			}
			if _, dup := seenCS[cs.ID]; dup {
				continue
			}
			seenCS[cs.ID] = struct{}{}
			cleanedCS = append(cleanedCS, cs)
		}
		if len(cleanedCS) > 0 {
			cfg.CustomServices = cleanedCS
		} else {
			cfg.CustomServices = nil
		}
	}
	if len(cfg.DismissedMACs) > 0 {
		seenMAC := make(map[string]struct{}, len(cfg.DismissedMACs))
		cleanedMACs := make([]string, 0, len(cfg.DismissedMACs))
		for _, raw := range cfg.DismissedMACs {
			norm, err := NormalizeMAC(raw)
			if err != nil {
				continue
			}
			if _, dup := seenMAC[norm]; dup {
				continue
			}
			seenMAC[norm] = struct{}{}
			cleanedMACs = append(cleanedMACs, norm)
		}
		sort.Strings(cleanedMACs)
		cfg.DismissedMACs = cleanedMACs
	} else {
		cfg.DismissedMACs = nil
	}
	if !cfg.OnboardingCompleted && (cfg.Auth.Enabled || len(cfg.Devices) > 0 || cfg.MikroTik.Enabled || cfg.FritzBox.Enabled || cfg.TLS.Enabled || strings.TrimSpace(cfg.LicenseKey) != "") {
		cfg.OnboardingCompleted = true
	}
	if strings.TrimSpace(cfg.Auth.Username) == "" {
		cfg.Auth.Username = "admin"
	}
	if cfg.Auth.Enabled && strings.TrimSpace(cfg.Auth.PasswordHash) == "" {
		cfg.Auth.Enabled = false
	}
	if cfg.Proxy.IPBlockAction != IPBlockAction403 && cfg.Proxy.IPBlockAction != IPBlockActionDrop {
		cfg.Proxy.IPBlockAction = IPBlockAction403
	}
	if cfg.Proxy.IPBlocklists == nil {
		cfg.Proxy.IPBlocklists = DefaultIPBlocklists()
	}
	cfg.Proxy.IPBlacklist = dedupSortedIPs(cfg.Proxy.IPBlacklist)
	cfg.Proxy.IPWhitelist = dedupSortedIPs(cfg.Proxy.IPWhitelist)
	cfg.Proxy.ServerIP = strings.TrimSpace(cfg.Proxy.ServerIP)
	if cfg.Proxy.RateLimitRPM <= 0 {
		cfg.Proxy.RateLimitRPM = 120
	}
	if cfg.Proxy.RateLimitRPM > 60000 {
		cfg.Proxy.RateLimitRPM = 60000
	}
	if cfg.Proxy.AutoBanThreshold <= 0 {
		cfg.Proxy.AutoBanThreshold = 10
	}
	if cfg.Proxy.AutoBanWindowSec <= 0 {
		cfg.Proxy.AutoBanWindowSec = 120
	}
	if cfg.Proxy.AutoBanDurationMin <= 0 {
		cfg.Proxy.AutoBanDurationMin = 30
	}
	if cfg.Proxy.GeoIPMode != GeoIPModeAllow && cfg.Proxy.GeoIPMode != GeoIPModeBlock {
		cfg.Proxy.GeoIPMode = GeoIPModeAllow
	}
	cfg.Proxy.GeoIPCountries = NormalizeCountryCodes(cfg.Proxy.GeoIPCountries)
	if cfg.Proxy.Routes == nil {
		cfg.Proxy.Routes = []ProxyRoute{}
	} else {
		cleanedRoutes := make([]ProxyRoute, 0, len(cfg.Proxy.Routes))
		seenKeys := make(map[string]struct{}, len(cfg.Proxy.Routes))
		for _, rt := range cfg.Proxy.Routes {
			if err := ValidateProxyRoute(&rt); err != nil {
				continue
			}
			key := rt.Domain + "|" + rt.PathPrefix
			if _, dup := seenKeys[key]; dup {
				continue
			}
			seenKeys[key] = struct{}{}
			cleanedRoutes = append(cleanedRoutes, rt)
		}
		sort.Slice(cleanedRoutes, func(i, j int) bool {
			if cleanedRoutes[i].Domain != cleanedRoutes[j].Domain {
				return cleanedRoutes[i].Domain < cleanedRoutes[j].Domain
			}
			return len(cleanedRoutes[i].PathPrefix) > len(cleanedRoutes[j].PathPrefix)
		})
		cfg.Proxy.Routes = cleanedRoutes
	}
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(strings.ToLower(raw))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func dedupSortedDomains(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func dedupValidRegexes(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		p, err := ValidateRegex(raw)
		if err != nil {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func dedupSortedIPs(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		norm, err := NormalizeIPOrCIDR(raw)
		if err != nil {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

func cloneConfig(src Config) Config {
	dst := src
	dst.Upstreams = append([]string(nil), src.Upstreams...)
	dst.Blocklists = append([]BlocklistEntry(nil), src.Blocklists...)
	dst.Whitelist = append([]string(nil), src.Whitelist...)
	dst.Blacklist = append([]string(nil), src.Blacklist...)
	dst.RegexBlacklist = append([]string(nil), src.RegexBlacklist...)
	dst.DNSRebindingAllowlist = append([]string(nil), src.DNSRebindingAllowlist...)
	dst.DNSAllowedCIDRs = append([]string(nil), src.DNSAllowedCIDRs...)
	dst.TempAllows = append([]TempAllowRule(nil), src.TempAllows...)
	dst.LocalRecords = append([]LocalRecord(nil), src.LocalRecords...)
	dst.ConditionalForwards = append([]ConditionalForward(nil), src.ConditionalForwards...)
	dst.TLS.ExtraDomains = append([]string(nil), src.TLS.ExtraDomains...)
	dst.TLS.Certificates = make([]ManagedCertificate, len(src.TLS.Certificates))
	for i, mc := range src.TLS.Certificates {
		mc.Domains = append([]string(nil), mc.Domains...)
		dst.TLS.Certificates[i] = mc
	}
	dst.TLS.DeployTargets = make([]CertDeployTarget, len(src.TLS.DeployTargets))
	for i, dt := range src.TLS.DeployTargets {
		if len(dt.WebhookHeaders) > 0 {
			hc := make(map[string]string, len(dt.WebhookHeaders))
			for k, v := range dt.WebhookHeaders {
				hc[k] = v
			}
			dt.WebhookHeaders = hc
		}
		if len(dt.History) > 0 {
			dt.History = append([]CertDeployHistoryEntry(nil), dt.History...)
		}
		if dt.LastVerifyOK != nil {
			v := *dt.LastVerifyOK
			dt.LastVerifyOK = &v
		}
		dst.TLS.DeployTargets[i] = dt
	}
	dst.Proxy.Routes = make([]ProxyRoute, len(src.Proxy.Routes))
	for i, rt := range src.Proxy.Routes {
		if len(rt.AllowedIPs) > 0 {
			rt.AllowedIPs = append([]string(nil), rt.AllowedIPs...)
		}
		if len(rt.CustomHeaders) > 0 {
			hc := make(map[string]string, len(rt.CustomHeaders))
			for k, v := range rt.CustomHeaders {
				hc[k] = v
			}
			rt.CustomHeaders = hc
		}
		dst.Proxy.Routes[i] = rt
	}
	dst.Proxy.IPBlocklists = append([]IPBlocklistEntry(nil), src.Proxy.IPBlocklists...)
	dst.Proxy.IPBlacklist = append([]string(nil), src.Proxy.IPBlacklist...)
	dst.Proxy.IPWhitelist = append([]string(nil), src.Proxy.IPWhitelist...)
	dst.Proxy.GeoIPCountries = append([]string(nil), src.Proxy.GeoIPCountries...)
	dst.RemoteDNS.Clients = make([]RemoteDNSClient, len(src.RemoteDNS.Clients))
	for i, rc := range src.RemoteDNS.Clients {
		rc.GroupIDs = append([]string(nil), rc.GroupIDs...)
		dst.RemoteDNS.Clients[i] = rc
	}
	dst.Cluster.Peers = append([]ClusterPeerConfig(nil), src.Cluster.Peers...)
	dst.UptimeTargets = append([]UptimeTarget(nil), src.UptimeTargets...)
	dst.MikroTik.AllowedServers = append([]string(nil), src.MikroTik.AllowedServers...)
	dst.MikroTik.AllowedCIDRs = append([]string(nil), src.MikroTik.AllowedCIDRs...)
	dst.Groups = make([]Group, len(src.Groups))
	for i, g := range src.Groups {
		var schedCopy *GroupSchedule
		if g.Schedule != nil {
			schedCopy = &GroupSchedule{
				Enabled:   g.Schedule.Enabled,
				Days:      append([]int(nil), g.Schedule.Days...),
				StartTime: g.Schedule.StartTime,
				EndTime:   g.Schedule.EndTime,
			}
		}
		var budgetsCopy []GroupTimeBudget
		if len(g.TimeBudgets) > 0 {
			budgetsCopy = make([]GroupTimeBudget, len(g.TimeBudgets))
			for j, b := range g.TimeBudgets {
				budgetsCopy[j] = GroupTimeBudget{
					ID:                b.ID,
					Name:              b.Name,
					Services:          append([]string(nil), b.Services...),
					CustomDomains:     append([]string(nil), b.CustomDomains...),
					DailyMinutes:      b.DailyMinutes,
					WeeklyMinutes:     b.WeeklyMinutes,
					MonthlyMinutes:    b.MonthlyMinutes,
					Enabled:           b.Enabled,
					BonusDate:         b.BonusDate,
					BonusMinutes:      b.BonusMinutes,
					ResetAt:           b.ResetAt,
					NotifyOnExhausted: b.NotifyOnExhausted,
				}
			}
		}
		dst.Groups[i] = Group{
			ID:                g.ID,
			Name:              g.Name,
			Description:       g.Description,
			BlockedServices:   append([]string(nil), g.BlockedServices...),
			CustomBlocked:     append([]string(nil), g.CustomBlocked...),
			CustomAllowed:     append([]string(nil), g.CustomAllowed...),
			BypassBlocklists:  g.BypassBlocklists,
			BypassUntil:       g.BypassUntil,
			FocusUntil:        g.FocusUntil,
			TimeoutUntil:          g.TimeoutUntil,
			TimeoutReason:         g.TimeoutReason,
			ScheduleOverrideUntil: g.ScheduleOverrideUntil,
			BankMinutes:           g.BankMinutes,
			BankMaxMinutes:        g.BankMaxMinutes,
			BankHistory:           append([]BankTransaction(nil), g.BankHistory...),
			SafeSearch:        g.SafeSearch,
			YouTubeRestricted: g.YouTubeRestricted,
			Upstreams:           append([]string(nil), g.Upstreams...),
			Schedule:            schedCopy,
			TimeBudgets:         budgetsCopy,
			AllowPortalRequests: g.AllowPortalRequests,
		}
	}
	dst.Devices = make([]Device, len(src.Devices))
	for i, d := range src.Devices {
		dst.Devices[i] = Device{
			MAC:      d.MAC,
			Name:     d.Name,
			GroupIDs: append([]string(nil), d.GroupIDs...),
			LastIP:   d.LastIP,
			Notes:    d.Notes,
		}
	}
	if len(src.Vouchers) > 0 {
		dst.Vouchers = append([]TimeVoucher(nil), src.Vouchers...)
	}
	if len(src.VoucherTemplates) > 0 {
		dst.VoucherTemplates = append([]VoucherTemplate(nil), src.VoucherTemplates...)
	}
	if len(src.ChoreTasks) > 0 {
		dst.ChoreTasks = append([]ChoreTask(nil), src.ChoreTasks...)
	}
	if len(src.ChoreClaims) > 0 {
		dst.ChoreClaims = append([]ChoreClaim(nil), src.ChoreClaims...)
	}
	if len(src.CustomServices) > 0 {
		dst.CustomServices = make([]CustomService, len(src.CustomServices))
		for i, cs := range src.CustomServices {
			dst.CustomServices[i] = CustomService{
				ID:       cs.ID,
				Name:     cs.Name,
				Category: cs.Category,
				Icon:     cs.Icon,
				Domains:  append([]string(nil), cs.Domains...),
			}
		}
	}
	if len(src.DismissedMACs) > 0 {
		dst.DismissedMACs = append([]string(nil), src.DismissedMACs...)
	}
	return dst
}
