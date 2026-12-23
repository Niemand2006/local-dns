package mikrotik

import (
	"bytes"
	"context"
	"crypto/tls"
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
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/notify"
)

const (
	httpTimeout   = 10 * time.Second
	maxBodyBytes  = 4 * 1024 * 1024
	dynamicDNSTTL = 60
)

// LeaseInfo describes a single DHCP lease imported from MikroTik RouterOS.
type LeaseInfo struct {
	ID               string `json:"id,omitempty"`
	IP               string `json:"ip"`
	MAC              string `json:"mac,omitempty"`
	HostName         string `json:"host_name,omitempty"`
	Comment          string `json:"comment,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	FQDN             string `json:"fqdn,omitempty"`
	Status           string `json:"status,omitempty"`
	Server           string `json:"server,omitempty"`
	Dynamic          bool   `json:"dynamic"`
	Vendor           string `json:"vendor,omitempty"`
	RandomMAC        bool   `json:"random_mac,omitempty"`
	DeviceHint       string `json:"device_hint,omitempty"`
	DeviceHintDomain string `json:"device_hint_domain,omitempty"`
	LastSeen         string `json:"last_seen,omitempty"`
}

// ARPInfo describes a live ARP table entry from /rest/ip/arp (including static-IP devices without DHCP).
type ARPInfo struct {
	IP               string `json:"ip"`
	MAC              string `json:"mac"`
	Interface        string `json:"interface,omitempty"`
	Comment          string `json:"comment,omitempty"`
	Status           string `json:"status,omitempty"`
	Dynamic          bool   `json:"dynamic"`
	HasDHCP          bool   `json:"has_dhcp"`
	HostName         string `json:"host_name,omitempty"`
	Vendor           string `json:"vendor,omitempty"`
	RandomMAC        bool   `json:"random_mac,omitempty"`
	DeviceHint       string `json:"device_hint,omitempty"`
	DeviceHintDomain string `json:"device_hint_domain,omitempty"`
	LastSeen         string `json:"last_seen,omitempty"`
}

// NeighborInfo describes an LLDP/MNDP/CDP network neighbor from /rest/ip/neighbor (switches, APs, routers).
type NeighborInfo struct {
	Identity  string `json:"identity,omitempty"`
	IP        string `json:"ip,omitempty"`
	MAC       string `json:"mac,omitempty"`
	Interface string `json:"interface,omitempty"`
	Platform  string `json:"platform,omitempty"`
	Board     string `json:"board,omitempty"`
	Version   string `json:"version,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
}

// StaticRecord describes a static DNS entry imported from /rest/ip/dns/static.
type StaticRecord struct {
	Domain  string `json:"domain"`
	Type    string `json:"type"` // "A", "AAAA", "CNAME"
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

// HostMapping is pushed into devices.Manager so VLAN clients have MAC & hostname immediately.
type HostMapping struct {
	IP       string
	MAC      string
	Hostname string
}

// Status summarizes the live state of the MikroTik synchronization.
type Status struct {
	Enabled          bool           `json:"enabled"`
	URL              string         `json:"url,omitempty"`
	DomainSuffix     string         `json:"domain_suffix,omitempty"`
	LastSync         string         `json:"last_sync,omitempty"`
	LastSuccess      string         `json:"last_success,omitempty"`
	LastError        string         `json:"last_error,omitempty"`
	LeaseCount       int            `json:"lease_count"`
	ARPCount         int            `json:"arp_count"`
	StaticIPCount    int            `json:"static_ip_count"`
	NeighborCount    int            `json:"neighbor_count"`
	FilteredOutCount int            `json:"filtered_out_count"`
	DNSRecordCount   int            `json:"dns_record_count"`
	StaticDNSCount   int            `json:"static_dns_count"`
	AvailableServers []string       `json:"available_servers"`
	Leases           []LeaseInfo    `json:"leases"`
	ARPEntries       []ARPInfo      `json:"arp_entries"`
	Neighbors        []NeighborInfo `json:"neighbors"`
	StaticRecords    []StaticRecord `json:"static_records"`
}

type dnsEntry struct {
	a     []net.IP
	aaaa  []net.IP
	cname string
	src   string // "MikroTik DHCP" or "MikroTik DNS"
}

type routerLeaseJSON struct {
	ID               string `json:".id"`
	Address          string `json:"address"`
	ActiveAddress    string `json:"active-address"`
	MACAddress       string `json:"mac-address"`
	ActiveMACAddress string `json:"active-mac-address"`
	HostName         string `json:"host-name"`
	Comment          string `json:"comment"`
	Status           string `json:"status"`
	Server           string `json:"server"`
	Dynamic          string `json:"dynamic"`
	Disabled         string `json:"disabled"`
}

type routerStaticDNSJSON struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	CNAME    string `json:"cname"`
	Type     string `json:"type"`
	Comment  string `json:"comment"`
	Disabled string `json:"disabled"`
	Regexp   string `json:"regexp"`
}

type routerARPJSON struct {
	Address    string `json:"address"`
	MACAddress string `json:"mac-address"`
	Interface  string `json:"interface"`
	Comment    string `json:"comment"`
	Status     string `json:"status"`
	Complete   string `json:"complete"`
	Dynamic    string `json:"dynamic"`
	Disabled   string `json:"disabled"`
	Invalid    string `json:"invalid"`
}

type routerNeighborJSON struct {
	Address       string `json:"address"`
	Address4      string `json:"address4"`
	MACAddress    string `json:"mac-address"`
	Identity      string `json:"identity"`
	Interface     string `json:"interface"`
	InterfaceName string `json:"interface-name"`
	Platform      string `json:"platform"`
	Board         string `json:"board"`
	Version       string `json:"version"`
}

// Manager periodically pulls DHCP leases and optional static DNS records from MikroTik RouterOS v7+
// and serves them as live in-memory DNS records (A, AAAA, CNAME, PTR) and client identity hints.
type Manager struct {
	store *config.Store

	opMu sync.Mutex
	mu   sync.RWMutex

	records          map[string]*dnsEntry // normalized domain -> records
	ptrByArpa        map[string]string    // reverse arpa name -> target FQDN
	leases           []LeaseInfo
	arpEntries       []ARPInfo
	neighbors        []NeighborInfo
	staticRecords    []StaticRecord
	availableServers []string
	filteredOutCount int
	lastSync         string
	lastSuccess   string
	lastError         string
	lastSummary       string
	consecutiveErrors int
	notifier          *notify.Manager

	onSynced func([]HostMapping)
	wakeCh   chan struct{}
}

// SetNotifier attaches an optional push notification manager for repeated MikroTik sync failures.
func (m *Manager) SetNotifier(n *notify.Manager) {
	m.mu.Lock()
	m.notifier = n
	m.mu.Unlock()
}

// New creates a new MikroTik RouterOS v7 sync manager.
func New(store *config.Store) *Manager {
	return &Manager{
		store:     store,
		records:   make(map[string]*dnsEntry),
		ptrByArpa: make(map[string]string),
		wakeCh:    make(chan struct{}, 1),
	}
}

// SetOnSynced registers a callback invoked with updated IP/MAC/Hostname mappings after every sync.
func (m *Manager) SetOnSynced(fn func([]HostMapping)) {
	m.mu.Lock()
	m.onSynced = fn
	m.mu.Unlock()
}

// NotifyConfigChanged wakes the background worker so updated MikroTik settings apply immediately.
func (m *Manager) NotifyConfigChanged() {
	cfg := m.store.Snapshot().MikroTik
	if !cfg.Enabled {
		m.clearCache()
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Start launches the periodic RouterOS v7 sync loop.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		// Brief startup delay so DNS/web listeners are up first.
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}

		for {
			cfg := m.store.Snapshot().MikroTik
			if cfg.Enabled {
				_, _ = m.SyncNow(ctx)
			}
			interval := time.Duration(cfg.IntervalSeconds) * time.Second
			if interval < 10*time.Second {
				interval = 60 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-m.wakeCh:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
}

func (m *Manager) clearCache() {
	m.mu.Lock()
	m.records = make(map[string]*dnsEntry)
	m.ptrByArpa = make(map[string]string)
	m.leases = nil
	m.arpEntries = nil
	m.neighbors = nil
	m.staticRecords = nil
	m.availableServers = nil
	m.filteredOutCount = 0
	m.lastError = ""
	m.mu.Unlock()
}

// Status returns a snapshot of the latest sync state and imported entries for the web UI.
func (m *Manager) Status() Status {
	cfg := m.store.Snapshot().MikroTik
	m.mu.RLock()
	defer m.mu.RUnlock()

	leases := make([]LeaseInfo, len(m.leases))
	copy(leases, m.leases)
	arpEntries := make([]ARPInfo, len(m.arpEntries))
	copy(arpEntries, m.arpEntries)
	neighbors := make([]NeighborInfo, len(m.neighbors))
	copy(neighbors, m.neighbors)
	statics := make([]StaticRecord, len(m.staticRecords))
	copy(statics, m.staticRecords)
	availServers := make([]string, len(m.availableServers))
	copy(availServers, m.availableServers)

	staticIPCount := 0
	for _, a := range arpEntries {
		if !a.HasDHCP {
			staticIPCount++
		}
	}

	return Status{
		Enabled:          cfg.Enabled,
		URL:              cfg.URL,
		DomainSuffix:     cfg.DomainSuffix,
		LastSync:         m.lastSync,
		LastSuccess:      m.lastSuccess,
		LastError:        m.lastError,
		LeaseCount:       len(leases),
		ARPCount:         len(arpEntries),
		StaticIPCount:    staticIPCount,
		NeighborCount:    len(neighbors),
		FilteredOutCount: m.filteredOutCount,
		DNSRecordCount:   len(m.records),
		StaticDNSCount:   len(statics),
		AvailableServers: availServers,
		Leases:           leases,
		ARPEntries:       arpEntries,
		Neighbors:        neighbors,
		StaticRecords:    statics,
	}
}

// SyncNow immediately connects to the configured MikroTik RouterOS v7 REST API and refreshes leases & DNS records.
func (m *Manager) SyncNow(ctx context.Context) (Status, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	cfg := m.store.Snapshot().MikroTik
	if cfg.URL == "" {
		return m.Status(), errors.New("MikroTik Router-URL ist nicht konfiguriert")
	}
	if cfg.Username == "" {
		return m.Status(), errors.New("MikroTik Benutzername ist nicht konfiguriert")
	}
	if !cfg.SyncDHCPLeases && !cfg.SyncStaticDNS && !cfg.SyncARP && !cfg.SyncNeighbors {
		return m.Status(), errors.New("keine Sync-Quelle (DHCP, ARP, Nachbarn oder statisches DNS) aktiviert")
	}

	client := m.newHTTPClient(cfg)

	nowStr := time.Now().UTC().Format(time.RFC3339)

	var leases []LeaseInfo
	var arpEntries []ARPInfo
	var neighbors []NeighborInfo
	var statics []StaticRecord
	var availServers []string
	var filteredOut int
	records := make(map[string]*dnsEntry)
	ptrMap := make(map[string]string)
	var hostMappings []HostMapping
	cidrMatcher := newIPFilter(cfg.AllowedCIDRs)

	if cfg.SyncDHCPLeases {
		rawLeases, err := fetchRouterOSJSON[routerLeaseJSON](ctx, client, cfg, "/rest/ip/dhcp-server/lease")
		if err != nil {
			m.recordError(nowStr, fmt.Sprintf("DHCP-Leases abrufen fehlgeschlagen: %v", err))
			return m.Status(), err
		}
		leases, hostMappings, availServers, filteredOut = processLeases(rawLeases, cfg, cidrMatcher, records, ptrMap)
	}

	if cfg.SyncNeighbors {
		rawNeighbors, err := fetchRouterOSJSON[routerNeighborJSON](ctx, client, cfg, "/rest/ip/neighbor")
		if err != nil {
			log.Printf("[mikrotik] Warnung beim Abrufen von /rest/ip/neighbor: %v", err)
		} else {
			neighbors = processNeighbors(rawNeighbors, cidrMatcher)
		}
	}

	// Build neighbor identity lookup by MAC and IP to enrich nameless DHCP/ARP entries automatically.
	neighborByMAC := make(map[string]string, len(neighbors))
	neighborByIP := make(map[string]string, len(neighbors))
	for _, nb := range neighbors {
		if nb.Identity != "" {
			if nb.MAC != "" {
				neighborByMAC[nb.MAC] = nb.Identity
			}
			if nb.IP != "" {
				neighborByIP[nb.IP] = nb.Identity
			}
		}
	}
	for i := range leases {
		if leases[i].DisplayName == "" {
			if id := neighborByMAC[leases[i].MAC]; id != "" {
				leases[i].DisplayName = id
			} else if id := neighborByIP[leases[i].IP]; id != "" {
				leases[i].DisplayName = id
			}
		}
	}

	if cfg.SyncARP {
		rawARP, err := fetchRouterOSJSON[routerARPJSON](ctx, client, cfg, "/rest/ip/arp")
		if err != nil {
			log.Printf("[mikrotik] Warnung beim Abrufen von /rest/ip/arp: %v", err)
		} else {
			var arpMappings []HostMapping
			arpEntries, arpMappings = processARPEntries(rawARP, leases, neighborByMAC, neighborByIP, cidrMatcher)
			hostMappings = append(hostMappings, arpMappings...)
		}
	}

	if cfg.SyncStaticDNS {
		rawStatic, err := fetchRouterOSJSON[routerStaticDNSJSON](ctx, client, cfg, "/rest/ip/dns/static")
		if err != nil {
			m.recordError(nowStr, fmt.Sprintf("Statische DNS-Einträge abrufen fehlgeschlagen: %v", err))
			return m.Status(), err
		}
		statics = processStaticDNS(rawStatic, cidrMatcher, records, ptrMap)
	}

	summary := fmt.Sprintf("leases=%d arp=%d nb=%d filtered=%d dns=%d static=%d", len(leases), len(arpEntries), len(neighbors), filteredOut, len(records), len(statics))
	m.mu.Lock()
	m.records = records
	m.ptrByArpa = ptrMap
	m.leases = leases
	m.arpEntries = arpEntries
	m.neighbors = neighbors
	m.staticRecords = statics
	m.availableServers = availServers
	m.filteredOutCount = filteredOut
	m.lastSync = nowStr
	m.lastSuccess = nowStr
	m.lastError = ""
	m.consecutiveErrors = 0
	changed := m.lastSummary != summary
	m.lastSummary = summary
	cb := m.onSynced
	m.mu.Unlock()

	if changed {
		log.Printf("[mikrotik] Sync erfolgreich von %s: %d DHCP-Leases, %d ARP-Einträge, %d Nachbarn, %d DNS-Namen",
			cfg.URL, len(leases), len(arpEntries), len(neighbors), len(records))
	}

	if cb != nil && len(hostMappings) > 0 {
		cb(hostMappings)
	}

	return m.Status(), nil
}

func (m *Manager) recordError(ts, msg string) {
	m.mu.Lock()
	prevErr := m.lastError
	m.lastSync = ts
	m.lastError = msg
	m.consecutiveErrors++
	fails := m.consecutiveErrors
	n := m.notifier
	m.mu.Unlock()
	if prevErr != msg {
		log.Printf("[mikrotik] Fehler: %s", msg)
	}
	if n != nil && fails >= 3 {
		n.NotifyRateLimited("mikrotik_sync_err", 60*time.Minute, notify.Message{
			Event: notify.EventSyncError,
			Level: notify.LevelError,
			Title: "MikroTik RouterOS Sync fehlgeschlagen",
			Body:  fmt.Sprintf("%d fehlgeschlagene Sync-Versuche in Folge: %s", fails, msg),
		})
	}
}

func (m *Manager) newHTTPClient(cfg config.MikroTikConfig) *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: cfg.InsecureSkipVerify,
			},
		},
	}
}

func fetchRouterOSJSON[T any](ctx context.Context, client *http.Client, cfg config.MikroTikConfig, endpoint string) ([]T, error) {
	reqURL := strings.TrimRight(cfg.URL, "/") + endpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(cfg.Username, cfg.Password)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("Zugriff verweigert (HTTP %d) — Benutzer/Passwort oder RouterOS-Rechte (read,rest-api) prüfen", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("RouterOS HTTP %d: %s", resp.StatusCode, msg)
	}

	var items []T
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, fmt.Errorf("ungültige RouterOS-JSON-Antwort (läuft RouterOS v7+ mit aktivem www/www-ssl?): %w", err)
	}
	return items, nil
}

// WriteLeaseComment writes a friendly device name back as the DHCP lease comment on MikroTik RouterOS v7.
// Requires the RouterOS API user to have "write,rest-api" policy permissions.
func (m *Manager) WriteLeaseComment(ctx context.Context, rawMAC, comment string) error {
	cfg := m.store.Snapshot().MikroTik
	if !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" {
		return errors.New("MikroTik-Sync ist nicht aktiviert")
	}
	normMAC, err := config.NormalizeMAC(rawMAC)
	if err != nil {
		return err
	}
	comment = strings.TrimSpace(comment)
	if len(comment) > 128 {
		comment = comment[:128]
	}

	m.mu.RLock()
	var leaseID string
	for _, l := range m.leases {
		if strings.EqualFold(l.MAC, normMAC) && l.ID != "" {
			leaseID = l.ID
			break
		}
	}
	m.mu.RUnlock()

	if leaseID == "" {
		return fmt.Errorf("kein MikroTik DHCP-Lease mit ID für MAC %s gefunden (bitte erst synchronisieren)", normMAC)
	}

	client := m.newHTTPClient(cfg)
	payload, err := json.Marshal(map[string]string{"comment": comment})
	if err != nil {
		return err
	}
	escapedID := strings.ReplaceAll(url.PathEscape(leaseID), "%2A", "*")
	reqURL := strings.TrimRight(cfg.URL, "/") + "/rest/ip/dhcp-server/lease/" + escapedID
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, reqURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.SetBasicAuth(cfg.Username, cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("MikroTik-Verbindung fehlgeschlagen: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Zugriff verweigert (HTTP %d) — für das Zurückschreiben benötigt der RouterOS-Benutzer die Rechte 'read,write,rest-api'", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("RouterOS HTTP %d beim Setzen des Kommentars: %s", resp.StatusCode, msg)
	}

	m.mu.Lock()
	for i := range m.leases {
		if m.leases[i].ID == leaseID {
			m.leases[i].Comment = comment
		}
	}
	m.mu.Unlock()
	log.Printf("[mikrotik] DHCP-Kommentar für %s (%s) auf %q gesetzt.", normMAC, leaseID, comment)
	return nil
}

type ipFilter struct {
	ips  []net.IP
	nets []*net.IPNet
}

func newIPFilter(rules []string) *ipFilter {
	if len(rules) == 0 {
		return nil
	}
	f := &ipFilter{}
	for _, raw := range rules {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil {
				f.nets = append(f.nets, ipNet)
			}
		} else if ip := net.ParseIP(s); ip != nil {
			f.ips = append(f.ips, ip)
		}
	}
	if len(f.ips) == 0 && len(f.nets) == 0 {
		return nil
	}
	return f
}

func (f *ipFilter) allows(ip net.IP) bool {
	if f == nil || ip == nil {
		return true
	}
	for _, allowed := range f.ips {
		if allowed.Equal(ip) {
			return true
		}
	}
	for _, n := range f.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func processLeases(raw []routerLeaseJSON, cfg config.MikroTikConfig, cidrMatcher *ipFilter, records map[string]*dnsEntry, ptrMap map[string]string) ([]LeaseInfo, []HostMapping, []string, int) {
	suffix := strings.Trim(config.NormalizeDomain(cfg.DomainSuffix), ".")

	allowedSrv := make(map[string]struct{}, len(cfg.AllowedServers))
	for _, s := range cfg.AllowedServers {
		if k := strings.ToLower(strings.TrimSpace(s)); k != "" {
			allowedSrv[k] = struct{}{}
		}
	}

	// Collect all seen MikroTik DHCP server names (VLANs) before filtering so the UI can show clickable filter chips.
	srvSet := make(map[string]struct{})
	for _, item := range raw {
		if srv := strings.TrimSpace(item.Server); srv != "" {
			srvSet[srv] = struct{}{}
		}
	}
	availServers := make([]string, 0, len(srvSet))
	for srv := range srvSet {
		availServers = append(availServers, srv)
	}
	sort.Strings(availServers)

	// Sort active/bound leases before inactive ones so duplicate hostnames prefer active leases.
	sorted := make([]routerLeaseJSON, len(raw))
	copy(sorted, raw)
	sort.SliceStable(sorted, func(i, j int) bool {
		bi := strings.EqualFold(sorted[i].Status, "bound")
		bj := strings.EqualFold(sorted[j].Status, "bound")
		if bi != bj {
			return bi
		}
		return sorted[i].Address < sorted[j].Address
	})

	leases := make([]LeaseInfo, 0, len(sorted))
	mappings := make([]HostMapping, 0, len(sorted))
	filteredOut := 0

	for _, item := range sorted {
		if strings.EqualFold(item.Disabled, "true") {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(item.Status))
		if cfg.IncludeBoundOnly && status != "bound" {
			continue
		}
		ipStr := strings.TrimSpace(item.ActiveAddress)
		if ipStr == "" {
			ipStr = strings.TrimSpace(item.Address)
		}
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ipStr = ip4.String()
			ip = ip4
		}

		srvName := strings.TrimSpace(item.Server)
		if len(allowedSrv) > 0 {
			if _, ok := allowedSrv[strings.ToLower(srvName)]; !ok {
				filteredOut++
				continue
			}
		}
		if cidrMatcher != nil && !cidrMatcher.allows(ip) {
			filteredOut++
			continue
		}

		macRaw := strings.TrimSpace(item.ActiveMACAddress)
		if macRaw == "" {
			macRaw = strings.TrimSpace(item.MACAddress)
		}
		normMAC := ""
		if macRaw != "" {
			if m, err := config.NormalizeMAC(macRaw); err == nil {
				normMAC = m
			}
		}

		hostRaw := strings.TrimSpace(item.HostName)
		commentRaw := strings.TrimSpace(item.Comment)
		displayName := hostRaw
		if cfg.UseCommentAsName && commentRaw != "" {
			displayName = commentRaw
		} else if displayName == "" {
			displayName = commentRaw
		}

		label := sanitizeDNSLabel(displayName)
		fqdn := ""
		if label != "" {
			if suffix != "" {
				fqdn = label + "." + suffix
			} else {
				fqdn = label
			}
		}

		macInfo := devices.LookupMACInfo(normMAC)
		leases = append(leases, LeaseInfo{
			ID:          strings.TrimSpace(item.ID),
			IP:          ipStr,
			MAC:         normMAC,
			HostName:    hostRaw,
			Comment:     commentRaw,
			DisplayName: displayName,
			FQDN:        fqdn,
			Status:      status,
			Server:      strings.TrimSpace(item.Server),
			Dynamic:     strings.EqualFold(item.Dynamic, "true"),
			Vendor:      macInfo.Vendor,
			RandomMAC:   macInfo.RandomMAC,
		})

		if normMAC != "" || displayName != "" {
			mappings = append(mappings, HostMapping{
				IP:       ipStr,
				MAC:      normMAC,
				Hostname: displayName,
			})
		}

		if cfg.RegisterDNS && label != "" {
			// Register FQDN (e.g. "drucker.home.arpa") and short label ("drucker")
			addIPRecord(records, fqdn, ip, "MikroTik DHCP")
			if suffix != "" && label != fqdn {
				addIPRecord(records, label, ip, "MikroTik DHCP")
			}
			if arpa, err := dns.ReverseAddr(ipStr); err == nil {
				normArpa := config.NormalizeDomain(arpa)
				if _, exists := ptrMap[normArpa]; !exists {
					ptrMap[normArpa] = fqdn
				}
			}
		}
	}

	sort.Slice(leases, func(i, j int) bool {
		ni := strings.ToLower(leases[i].DisplayName)
		nj := strings.ToLower(leases[j].DisplayName)
		if ni != nj {
			if ni == "" {
				return false
			}
			if nj == "" {
				return true
			}
			return ni < nj
		}
		return compareIPStrings(leases[i].IP, leases[j].IP) < 0
	})

	return leases, mappings, availServers, filteredOut
}

func processARPEntries(raw []routerARPJSON, leases []LeaseInfo, nbByMAC, nbByIP map[string]string, cidrMatcher *ipFilter) ([]ARPInfo, []HostMapping) {
	leaseByMAC := make(map[string]LeaseInfo, len(leases))
	leaseByIP := make(map[string]LeaseInfo, len(leases))
	for _, l := range leases {
		if l.MAC != "" {
			leaseByMAC[l.MAC] = l
		}
		if l.IP != "" {
			leaseByIP[l.IP] = l
		}
	}

	seen := make(map[string]struct{}, len(raw))
	out := make([]ARPInfo, 0, len(raw))
	var mappings []HostMapping

	for _, item := range raw {
		if strings.EqualFold(item.Disabled, "true") || strings.EqualFold(item.Invalid, "true") {
			continue
		}
		if strings.EqualFold(item.Complete, "false") {
			continue
		}
		ipStr := strings.TrimSpace(item.Address)
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ipStr = ip4.String()
			ip = ip4
		}
		if cidrMatcher != nil && !cidrMatcher.allows(ip) {
			continue
		}
		normMAC, err := config.NormalizeMAC(item.MACAddress)
		if err != nil {
			continue
		}
		dedupKey := ipStr + "|" + normMAC
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		hasDHCP := false
		hostName := strings.TrimSpace(item.Comment)
		if l, ok := leaseByIP[ipStr]; ok {
			hasDHCP = true
			if hostName == "" {
				hostName = l.DisplayName
			}
		} else if l, ok := leaseByMAC[normMAC]; ok {
			hasDHCP = true
			if hostName == "" {
				hostName = l.DisplayName
			}
		}
		if hostName == "" {
			if id := nbByMAC[normMAC]; id != "" {
				hostName = id
			} else if id := nbByIP[ipStr]; id != "" {
				hostName = id
			}
		}

		macInfo := devices.LookupMACInfo(normMAC)
		out = append(out, ARPInfo{
			IP:        ipStr,
			MAC:       normMAC,
			Interface: strings.TrimSpace(item.Interface),
			Comment:   strings.TrimSpace(item.Comment),
			Status:    strings.ToLower(strings.TrimSpace(item.Status)),
			Dynamic:   strings.EqualFold(item.Dynamic, "true"),
			HasDHCP:   hasDHCP,
			HostName:  hostName,
			Vendor:    macInfo.Vendor,
			RandomMAC: macInfo.RandomMAC,
		})

		if !hasDHCP {
			mappings = append(mappings, HostMapping{
				IP:       ipStr,
				MAC:      normMAC,
				Hostname: hostName,
			})
		}
	}

	// Sort static-IP-only (non-DHCP) entries first so unknown static devices stand out immediately.
	sort.Slice(out, func(i, j int) bool {
		if out[i].HasDHCP != out[j].HasDHCP {
			return !out[i].HasDHCP
		}
		return compareIPStrings(out[i].IP, out[j].IP) < 0
	})
	return out, mappings
}

func compareIPStrings(a, b string) int {
	pa, erra := netip.ParseAddr(strings.TrimSpace(a))
	pb, errb := netip.ParseAddr(strings.TrimSpace(b))
	if erra == nil && errb == nil {
		return pa.Unmap().Compare(pb.Unmap())
	}
	if erra == nil {
		return -1
	}
	if errb == nil {
		return 1
	}
	return strings.Compare(a, b)
}

func processNeighbors(raw []routerNeighborJSON, cidrMatcher *ipFilter) []NeighborInfo {
	out := make([]NeighborInfo, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		ipStr := strings.TrimSpace(item.Address4)
		if ipStr == "" {
			ipStr = strings.TrimSpace(item.Address)
		}
		if ipStr != "" {
			if ip := net.ParseIP(ipStr); ip != nil {
				if ip4 := ip.To4(); ip4 != nil {
					ipStr = ip4.String()
					ip = ip4
				}
				if cidrMatcher != nil && !cidrMatcher.allows(ip) {
					continue
				}
			}
		}
		normMAC := ""
		if strings.TrimSpace(item.MACAddress) != "" {
			if m, err := config.NormalizeMAC(item.MACAddress); err == nil {
				normMAC = m
			}
		}
		iface := strings.TrimSpace(item.InterfaceName)
		if iface == "" {
			iface = strings.TrimSpace(item.Interface)
		}
		ident := strings.TrimSpace(item.Identity)
		key := normMAC + "|" + ipStr + "|" + ident
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		macInfo := devices.LookupMACInfo(normMAC)
		out = append(out, NeighborInfo{
			Identity:  ident,
			IP:        ipStr,
			MAC:       normMAC,
			Interface: iface,
			Platform:  strings.TrimSpace(item.Platform),
			Board:     strings.TrimSpace(item.Board),
			Version:   strings.TrimSpace(item.Version),
			Vendor:    macInfo.Vendor,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if strings.ToLower(out[i].Identity) != strings.ToLower(out[j].Identity) {
			return strings.ToLower(out[i].Identity) < strings.ToLower(out[j].Identity)
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func processStaticDNS(raw []routerStaticDNSJSON, cidrMatcher *ipFilter, records map[string]*dnsEntry, ptrMap map[string]string) []StaticRecord {
	out := make([]StaticRecord, 0, len(raw))
	for _, item := range raw {
		if strings.EqualFold(item.Disabled, "true") || strings.TrimSpace(item.Regexp) != "" {
			continue
		}
		dom := config.NormalizeDomain(item.Name)
		if dom == "" {
			continue
		}
		rrType := strings.ToUpper(strings.TrimSpace(item.Type))
		comment := strings.TrimSpace(item.Comment)

		switch rrType {
		case "", "A":
			ip := net.ParseIP(strings.TrimSpace(item.Address))
			if ip == nil || (cidrMatcher != nil && !cidrMatcher.allows(ip)) {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				addIPRecord(records, dom, ip4, "MikroTik DNS")
				out = append(out, StaticRecord{Domain: dom, Type: "A", Value: ip4.String(), Comment: comment})
				if arpa, err := dns.ReverseAddr(ip4.String()); err == nil {
					normArpa := config.NormalizeDomain(arpa)
					if _, exists := ptrMap[normArpa]; !exists {
						ptrMap[normArpa] = dom
					}
				}
			} else if rrType == "" {
				addIPRecord(records, dom, ip, "MikroTik DNS")
				out = append(out, StaticRecord{Domain: dom, Type: "AAAA", Value: ip.String(), Comment: comment})
			}
		case "AAAA":
			ip := net.ParseIP(strings.TrimSpace(item.Address))
			if ip == nil || ip.To4() != nil || (cidrMatcher != nil && !cidrMatcher.allows(ip)) {
				continue
			}
			addIPRecord(records, dom, ip, "MikroTik DNS")
			out = append(out, StaticRecord{Domain: dom, Type: "AAAA", Value: ip.String(), Comment: comment})
		case "CNAME":
			target := config.NormalizeDomain(item.CNAME)
			if target == "" {
				continue
			}
			entry := records[dom]
			if entry == nil {
				entry = &dnsEntry{src: "MikroTik DNS"}
				records[dom] = entry
			}
			if entry.cname == "" {
				entry.cname = target
			}
			out = append(out, StaticRecord{Domain: dom, Type: "CNAME", Value: target, Comment: comment})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Type < out[j].Type
	})
	return out
}

func addIPRecord(records map[string]*dnsEntry, domain string, ip net.IP, src string) {
	if domain == "" || ip == nil {
		return
	}
	entry := records[domain]
	if entry == nil {
		entry = &dnsEntry{src: src}
		records[domain] = entry
	}
	if ip4 := ip.To4(); ip4 != nil {
		for _, existing := range entry.a {
			if existing.Equal(ip4) {
				return
			}
		}
		entry.a = append(entry.a, ip4)
		return
	}
	for _, existing := range entry.aaaa {
		if existing.Equal(ip) {
			return
		}
	}
	entry.aaaa = append(entry.aaaa, ip)
}

// sanitizeDNSLabel turns a DHCP hostname or comment (e.g. "Christian's iPhone" or "NAS_01")
// into a valid RFC-1123 DNS hostname label ("christians-iphone", "nas-01").
func sanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	// If the lease already contains a full domain name, keep only the first host label unless it's clean.
	s = strings.ReplaceAll(s, "ä", "ae")
	s = strings.ReplaceAll(s, "ö", "oe")
	s = strings.ReplaceAll(s, "ü", "ue")
	s = strings.ReplaceAll(s, "ß", "ss")
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, "’", "")

	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if r == '.' {
			// Stop at domain separator if host-name already includes a suffix (e.g. "nas.local").
			break
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// ResolveDNS resolves synced MikroTik DHCP / Static DNS names (A, AAAA, CNAME, PTR) directly from RAM.
func (m *Manager) ResolveDNS(r *dns.Msg, q dns.Question, domain string) (resp *dns.Msg, answerSummary string, reason string, ok bool) {
	if m == nil {
		return nil, "", "", false
	}
	cfg := m.store.Snapshot().MikroTik
	if !cfg.Enabled || !cfg.RegisterDNS {
		return nil, "", "", false
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	// Reverse PTR lookup (e.g. 42.88.168.192.in-addr.arpa -> drucker.home.arpa.)
	if q.Qtype == dns.TypePTR {
		if target, found := m.ptrByArpa[domain]; found && target != "" {
			reply := new(dns.Msg)
			reply.SetReply(r)
			reply.Authoritative = true
			reply.RecursionAvailable = true
			reply.Answer = append(reply.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
				Ptr: dns.Fqdn(target),
			})
			return reply, target, "MikroTik DHCP (PTR)", true
		}
		return nil, "", "", false
	}

	entry, found := m.records[domain]
	if !found || entry == nil {
		return nil, "", "", false
	}

	reply := new(dns.Msg)
	reply.SetReply(r)
	reply.Authoritative = true
	reply.RecursionAvailable = true

	var answers []string
	switch q.Qtype {
	case dns.TypeA:
		for _, ip := range entry.a {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
				A:   ip,
			})
			answers = append(answers, ip.String())
		}
		if len(answers) == 0 && entry.cname != "" {
			reply.Answer = append(reply.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
				Target: dns.Fqdn(entry.cname),
			})
			answers = append(answers, entry.cname)
		}
	case dns.TypeAAAA:
		for _, ip := range entry.aaaa {
			reply.Answer = append(reply.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
				AAAA: ip,
			})
			answers = append(answers, ip.String())
		}
		if len(answers) == 0 && entry.cname != "" {
			reply.Answer = append(reply.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
				Target: dns.Fqdn(entry.cname),
			})
			answers = append(answers, entry.cname)
		}
	case dns.TypeCNAME:
		if entry.cname != "" {
			reply.Answer = append(reply.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
				Target: dns.Fqdn(entry.cname),
			})
			answers = append(answers, entry.cname)
		}
	}

	summary := strings.Join(answers, ", ")
	if summary == "" {
		summary = "NODATA"
	}
	return reply, summary, entry.src, true
}
