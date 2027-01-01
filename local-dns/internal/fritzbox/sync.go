package fritzbox

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/notify"
)

const (
	httpTimeout          = 10 * time.Second
	dynamicDNSTTL        = 60
	hardTimeoutCheckTick = 15 * time.Second
)

// HostInfo describes a single LAN host imported from a FRITZ!Box via TR-064.
type HostInfo struct {
	IP               string `json:"ip"`
	MAC              string `json:"mac,omitempty"`
	HostName         string `json:"host_name,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	FQDN             string `json:"fqdn,omitempty"`
	Active           bool   `json:"active"`
	Guest            bool   `json:"guest"`
	InterfaceType    string `json:"interface_type,omitempty"`
	WANBlocked       bool   `json:"wan_blocked"`
	ManagedBlock     bool   `json:"managed_block"`
	Speed            int    `json:"speed,omitempty"`
	Vendor           string `json:"vendor,omitempty"`
	RandomMAC        bool   `json:"random_mac,omitempty"`
	DeviceHint       string `json:"device_hint,omitempty"`
	DeviceHintDomain string `json:"device_hint_domain,omitempty"`
	LastSeen         string `json:"last_seen,omitempty"`
}

// HostMapping is pushed into devices.Manager so LAN clients have MAC & hostname immediately.
type HostMapping struct {
	IP       string
	MAC      string
	Hostname string
}

// Status summarizes the live state of FRITZ!Box TR-064 synchronization.
type Status struct {
	Enabled            bool       `json:"enabled"`
	Host               string     `json:"host,omitempty"`
	BaseURL            string     `json:"base_url,omitempty"`
	DomainSuffix       string     `json:"domain_suffix,omitempty"`
	HardTimeoutEnabled bool       `json:"hard_timeout_enabled"`
	LastSync           string     `json:"last_sync,omitempty"`
	LastSuccess        string     `json:"last_success,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	HostCount          int        `json:"host_count"`
	ActiveCount        int        `json:"active_count"`
	GuestCount         int        `json:"guest_count"`
	WANBlockedCount    int        `json:"wan_blocked_count"`
	ManagedBlockCount  int        `json:"managed_block_count"`
	DNSRecordCount     int        `json:"dns_record_count"`
	Hosts              []HostInfo `json:"hosts"`
}

type dnsEntry struct {
	a []net.IP
}

// Manager periodically synchronizes FRITZ!Box hosts via TR-064 and enforces optional Hard Timeouts.
type Manager struct {
	store    *config.Store
	notifier *notify.Manager
	onSynced func([]HostMapping)

	wakeCh    chan struct{}
	timeoutCh chan struct{}

	mu             sync.RWMutex
	status         Status
	dnsRecords     map[string]*dnsEntry
	ptrRecords     map[string]string
	macToIP        map[string]string
	managedBlocked map[string]string // IPv4 -> groupID
}

// New creates a new FRITZ!Box TR-064 sync manager.
func New(store *config.Store) *Manager {
	return &Manager{
		store:          store,
		wakeCh:         make(chan struct{}, 1),
		timeoutCh:      make(chan struct{}, 1),
		dnsRecords:     make(map[string]*dnsEntry),
		ptrRecords:     make(map[string]string),
		macToIP:        make(map[string]string),
		managedBlocked: make(map[string]string),
		status: Status{
			Hosts: []HostInfo{},
		},
	}
}

// SetNotifier attaches an optional push notifier for sync errors.
func (m *Manager) SetNotifier(n *notify.Manager) {
	m.mu.Lock()
	m.notifier = n
	m.mu.Unlock()
}

// SetOnSynced registers a callback receiving discovered IP/MAC/Hostname mappings.
func (m *Manager) SetOnSynced(fn func([]HostMapping)) {
	m.mu.Lock()
	m.onSynced = fn
	m.mu.Unlock()
}

// NotifyConfigChanged wakes up the background sync and hard-timeout loops.
func (m *Manager) NotifyConfigChanged() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
	m.SyncHardTimeoutsAsync()
}

// SyncHardTimeoutsAsync triggers an immediate non-blocking reconciliation of FRITZ!Box WAN timeouts.
func (m *Manager) SyncHardTimeoutsAsync() {
	select {
	case m.timeoutCh <- struct{}{}:
	default:
	}
}

// Start launches the periodic TR-064 sync and hard-timeout reconciliation loops.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		timeoutTicker := time.NewTicker(hardTimeoutCheckTick)
		defer timeoutTicker.Stop()

		var nextSync time.Time
		if m.store.Snapshot().FritzBox.Enabled {
			nextSync = time.Now().Add(2 * time.Second)
		}

		for {
			wait := 30 * time.Second
			if !nextSync.IsZero() {
				if d := time.Until(nextSync); d > 0 && d < wait {
					wait = d
				} else if d <= 0 {
					wait = 10 * time.Millisecond
				}
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-m.wakeCh:
				timer.Stop()
				cfg := m.store.Snapshot().FritzBox
				if cfg.Enabled {
					syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					_, _ = m.SyncNow(syncCtx)
					cancel()
					nextSync = time.Now().Add(time.Duration(clampInterval(cfg.IntervalSeconds)) * time.Second)
				} else {
					toCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					_ = m.SyncHardTimeouts(toCtx)
					cancel()
					nextSync = time.Time{}
				}
			case <-m.timeoutCh:
				timer.Stop()
				toCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_ = m.SyncHardTimeouts(toCtx)
				cancel()
			case <-timeoutTicker.C:
				timer.Stop()
				m.mu.RLock()
				hasManaged := len(m.managedBlocked) > 0
				m.mu.RUnlock()
				if hasManaged {
					toCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					_ = m.SyncHardTimeouts(toCtx)
					cancel()
				}
			case <-timer.C:
				cfg := m.store.Snapshot().FritzBox
				if !cfg.Enabled {
					nextSync = time.Time{}
					continue
				}
				if nextSync.IsZero() || !time.Now().Before(nextSync) {
					syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					_, _ = m.SyncNow(syncCtx)
					cancel()
					nextSync = time.Now().Add(time.Duration(clampInterval(cfg.IntervalSeconds)) * time.Second)
				}
			}
		}
	}()
}

func clampInterval(sec int) int {
	if sec < 10 {
		return 60
	}
	if sec > 3600 {
		return 3600
	}
	return sec
}

// Status returns a copy of the latest FRITZ!Box synchronization status.
func (m *Manager) Status() Status {
	cfg := m.store.Snapshot().FritzBox
	baseURL, _ := resolveBaseURL(cfg)

	m.mu.RLock()
	st := m.status
	st.Enabled = cfg.Enabled
	st.Host = cfg.Host
	st.BaseURL = baseURL
	st.DomainSuffix = cfg.DomainSuffix
	st.HardTimeoutEnabled = cfg.HardTimeoutEnabled
	st.ManagedBlockCount = len(m.managedBlocked)
	st.Hosts = append([]HostInfo(nil), m.status.Hosts...)
	m.mu.RUnlock()
	if st.Hosts == nil {
		st.Hosts = []HostInfo{}
	}
	return st
}

func newHTTPClient(insecureSkipVerify bool) *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // LAN self-signed FRITZ!Box certificate opt-in
				MinVersion:         tls.VersionTLS12,
			},
			Proxy: nil,
		},
	}
}

func sanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if r == '-' || r == '_' || r == ' ' || r == '.' {
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// SyncNow executes an immediate TR-064 host list pull and reconciles Hard Timeouts.
func (m *Manager) SyncNow(ctx context.Context) (Status, error) {
	cfg := m.store.Snapshot().FritzBox
	nowStr := time.Now().UTC().Format(time.RFC3339)

	if strings.TrimSpace(cfg.Host) == "" {
		err := errors.New("FRITZ!Box Adresse fehlt")
		m.recordError(nowStr, err)
		return m.Status(), err
	}
	if strings.TrimSpace(cfg.Password) == "" {
		err := errors.New("FRITZ!Box Passwort fehlt")
		m.recordError(nowStr, err)
		return m.Status(), err
	}

	baseURL, err := resolveBaseURL(cfg)
	if err != nil {
		m.recordError(nowStr, err)
		return m.Status(), err
	}

	client := newHTTPClient(cfg.InsecureSkipVerify)
	rawHosts, err := fetchHostList(ctx, client, baseURL, cfg.Username, cfg.Password)
	if err != nil {
		m.recordError(nowStr, err)
		return m.Status(), err
	}

	suffix := strings.Trim(config.NormalizeDomain(cfg.DomainSuffix), ".")
	hosts := make([]HostInfo, 0, len(rawHosts))
	mappings := make([]HostMapping, 0, len(rawHosts))
	dnsMap := make(map[string]*dnsEntry)
	ptrMap := make(map[string]string)
	macToIP := make(map[string]string)

	activeCount, guestCount, wanBlockedCount := 0, 0, 0

	m.mu.RLock()
	managedCopy := make(map[string]string, len(m.managedBlocked))
	for ip, gid := range m.managedBlocked {
		managedCopy[ip] = gid
	}
	m.mu.RUnlock()

	for _, rh := range rawHosts {
		active := parseFritzBool(rh.Active)
		if !active && !cfg.IncludeInactive {
			continue
		}
		guest := parseFritzBool(rh.Guest)
		wanBlocked := parseFritzBool(rh.Disallow)
		ipStr := strings.TrimSpace(rh.IPAddress)
		macStr := ""
		if strings.TrimSpace(rh.MACAddress) != "" {
			if norm, merr := config.NormalizeMAC(rh.MACAddress); merr == nil {
				macStr = norm
			}
		}
		hostName := strings.TrimSpace(rh.HostName)
		displayName := hostName
		if displayName == "" {
			displayName = ipStr
		}
		if displayName == "" {
			displayName = macStr
		}

		speed, _ := strconv.Atoi(strings.TrimSpace(rh.Speed))
		vendor := ""
		randomMAC := false
		if macStr != "" {
			mi := devices.LookupMACInfo(macStr)
			vendor = mi.Vendor
			randomMAC = mi.RandomMAC
		}

		fqdn := ""
		if label := sanitizeDNSLabel(hostName); label != "" {
			if suffix != "" {
				fqdn = label + "." + suffix
			} else {
				fqdn = label
			}
			if cfg.RegisterDNS && ipStr != "" {
				if parsedIP := net.ParseIP(ipStr); parsedIP != nil {
					if v4 := parsedIP.To4(); v4 != nil {
						entry, ok := dnsMap[fqdn]
						if !ok {
							entry = &dnsEntry{}
							dnsMap[fqdn] = entry
						}
						entry.a = append(entry.a, v4)
						if ptrName, perr := dns.ReverseAddr(v4.String()); perr == nil {
							ptrMap[strings.ToLower(strings.TrimSuffix(ptrName, "."))] = fqdn
						}
					}
				}
			}
		}

		if active {
			activeCount++
		}
		if guest {
			guestCount++
		}
		if wanBlocked {
			wanBlockedCount++
		}
		if ipStr != "" && macStr != "" {
			macToIP[macStr] = ipStr
			mappings = append(mappings, HostMapping{
				IP:       ipStr,
				MAC:      macStr,
				Hostname: displayName,
			})
		}

		_, isManaged := managedCopy[ipStr]
		hosts = append(hosts, HostInfo{
			IP:            ipStr,
			MAC:           macStr,
			HostName:      hostName,
			DisplayName:   displayName,
			FQDN:          fqdn,
			Active:        active,
			Guest:         guest,
			InterfaceType: strings.TrimSpace(rh.InterfaceType),
			WANBlocked:    wanBlocked,
			ManagedBlock:  isManaged,
			Speed:         speed,
			Vendor:        vendor,
			RandomMAC:     randomMAC,
		})
	}

	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Active != hosts[j].Active {
			return hosts[i].Active
		}
		ai, erri := netip.ParseAddr(hosts[i].IP)
		aj, errj := netip.ParseAddr(hosts[j].IP)
		if erri == nil && errj == nil {
			return ai.Compare(aj) < 0
		}
		return strings.ToLower(hosts[i].DisplayName) < strings.ToLower(hosts[j].DisplayName)
	})

	m.mu.Lock()
	m.dnsRecords = dnsMap
	m.ptrRecords = ptrMap
	m.macToIP = macToIP
	m.status = Status{
		Enabled:            cfg.Enabled,
		Host:               cfg.Host,
		BaseURL:            baseURL,
		DomainSuffix:       suffix,
		HardTimeoutEnabled: cfg.HardTimeoutEnabled,
		LastSync:           nowStr,
		LastSuccess:        nowStr,
		LastError:          "",
		HostCount:          len(hosts),
		ActiveCount:        activeCount,
		GuestCount:         guestCount,
		WANBlockedCount:    wanBlockedCount,
		ManagedBlockCount:  len(m.managedBlocked),
		DNSRecordCount:     len(dnsMap),
		Hosts:              hosts,
	}
	onSynced := m.onSynced
	m.mu.Unlock()

	if onSynced != nil && len(mappings) > 0 {
		onSynced(mappings)
	}

	// Reconcile optional router-level WAN timeouts right after refreshing IP/MAC mappings.
	_ = m.SyncHardTimeouts(ctx)

	return m.Status(), nil
}

func (m *Manager) recordError(nowStr string, err error) {
	msg := err.Error()
	log.Printf("[fritzbox] Sync-Fehler: %s", msg)
	m.mu.Lock()
	m.status.LastSync = nowStr
	m.status.LastError = msg
	notif := m.notifier
	m.mu.Unlock()
	if notif != nil {
		notif.NotifyRateLimited("fritzbox-sync-err", 30*time.Minute, notify.Message{
			Event: notify.EventSyncError,
			Level: notify.LevelWarning,
			Title: "FRITZ!Box Sync-Fehler",
			Body:  msg,
		})
	}
}

func localInterfaceIPs() map[string]struct{} {
	out := map[string]struct{}{
		"127.0.0.1": {},
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			if v4 := ip.To4(); v4 != nil {
				out[v4.String()] = struct{}{}
			}
		}
	}
	return out
}

func extractHostIP(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	if addr, err := netip.ParseAddr(h); err == nil && addr.Is4() {
		return addr.String()
	}
	return ""
}

// SyncHardTimeouts enforces active group TimeoutUntil windows via FRITZ!Box DisallowWANAccessByIP
// and automatically restores WAN access once timeouts expire or HardTimeoutEnabled is turned off.
func (m *Manager) SyncHardTimeouts(ctx context.Context) error {
	snap := m.store.Snapshot()
	cfg := snap.FritzBox
	now := time.Now()

	m.mu.RLock()
	prevManaged := make(map[string]string, len(m.managedBlocked))
	for ip, gid := range m.managedBlocked {
		prevManaged[ip] = gid
	}
	macToIP := make(map[string]string, len(m.macToIP))
	for mac, ip := range m.macToIP {
		macToIP[mac] = ip
	}
	m.mu.RUnlock()

	if !cfg.Enabled || strings.TrimSpace(cfg.Password) == "" {
		return nil
	}
	baseURL, err := resolveBaseURL(cfg)
	if err != nil {
		return err
	}

	desired := make(map[string]string) // IPv4 -> groupID
	if cfg.HardTimeoutEnabled {
		localIPs := localInterfaceIPs()
		routerIP := extractHostIP(baseURL)

		timedOutGroups := make(map[string]struct{})
		for _, g := range snap.Groups {
			if strings.TrimSpace(g.TimeoutUntil) == "" {
				continue
			}
			if tt, perr := time.Parse(time.RFC3339, g.TimeoutUntil); perr == nil && tt.After(now) {
				timedOutGroups[g.ID] = struct{}{}
			}
		}
		if len(timedOutGroups) > 0 {
			for _, dev := range snap.Devices {
				matchedGID := ""
				for _, gid := range dev.GroupIDs {
					if _, ok := timedOutGroups[gid]; ok {
						matchedGID = gid
						break
					}
				}
				if matchedGID == "" {
					continue
				}
				normMAC, merr := config.NormalizeMAC(dev.MAC)
				ip := ""
				if merr == nil {
					ip = strings.TrimSpace(macToIP[normMAC])
				}
				if ip == "" {
					ip = strings.TrimSpace(dev.LastIP)
				}
				addr, aerr := netip.ParseAddr(ip)
				if aerr != nil || !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() {
					continue
				}
				ip4 := addr.String()
				if _, isSelf := localIPs[ip4]; isSelf {
					continue
				}
				if routerIP != "" && ip4 == routerIP {
					continue
				}
				desired[ip4] = matchedGID
			}
		}
	}

	if len(desired) == 0 && len(prevManaged) == 0 {
		return nil
	}

	client := newHTTPClient(cfg.InsecureSkipVerify)
	var firstErr error

	// Activate new WAN blocks.
	for ip, gid := range desired {
		if _, already := prevManaged[ip]; already {
			continue
		}
		if err := setHostWANAccess(ctx, client, baseURL, cfg.Username, cfg.Password, ip, true); err != nil {
			log.Printf("[fritzbox] Fehler beim Setzen der harten Auszeit für %s: %v", ip, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		log.Printf("[fritzbox] Harte Auszeit aktiviert: %s (Gruppe %s)", ip, gid)
		m.mu.Lock()
		m.managedBlocked[ip] = gid
		for i := range m.status.Hosts {
			if m.status.Hosts[i].IP == ip {
				m.status.Hosts[i].WANBlocked = true
				m.status.Hosts[i].ManagedBlock = true
			}
		}
		m.mu.Unlock()
	}

	// Lift expired or disabled managed WAN blocks.
	for ip := range prevManaged {
		if _, stillWanted := desired[ip]; stillWanted {
			continue
		}
		if err := setHostWANAccess(ctx, client, baseURL, cfg.Username, cfg.Password, ip, false); err != nil {
			log.Printf("[fritzbox] Fehler beim Aufheben der harten Auszeit für %s: %v", ip, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		log.Printf("[fritzbox] Harte Auszeit beendet: %s", ip)
		m.mu.Lock()
		delete(m.managedBlocked, ip)
		for i := range m.status.Hosts {
			if m.status.Hosts[i].IP == ip {
				m.status.Hosts[i].WANBlocked = false
				m.status.Hosts[i].ManagedBlock = false
			}
		}
		m.mu.Unlock()
	}

	return firstErr
}

// SetWANAccess manually blocks or unblocks WAN internet access for a single IPv4 host on the FRITZ!Box.
func (m *Manager) SetWANAccess(ctx context.Context, ip string, disallow bool) error {
	cfg := m.store.Snapshot().FritzBox
	if !cfg.Enabled {
		return errors.New("FRITZ!Box-Sync ist nicht aktiviert")
	}
	baseURL, err := resolveBaseURL(cfg)
	if err != nil {
		return err
	}
	client := newHTTPClient(cfg.InsecureSkipVerify)
	if err := setHostWANAccess(ctx, client, baseURL, cfg.Username, cfg.Password, ip, disallow); err != nil {
		return err
	}
	cleanIP := strings.TrimSpace(ip)
	m.mu.Lock()
	if !disallow {
		delete(m.managedBlocked, cleanIP)
	}
	wanBlockedCount := 0
	for i := range m.status.Hosts {
		if m.status.Hosts[i].IP == cleanIP {
			m.status.Hosts[i].WANBlocked = disallow
			if !disallow {
				m.status.Hosts[i].ManagedBlock = false
			}
		}
		if m.status.Hosts[i].WANBlocked {
			wanBlockedCount++
		}
	}
	m.status.WANBlockedCount = wanBlockedCount
	m.status.ManagedBlockCount = len(m.managedBlocked)
	m.mu.Unlock()
	return nil
}

// ResolveDNS answers local A and PTR queries from the in-memory FRITZ!Box host table.
func (m *Manager) ResolveDNS(r *dns.Msg, q dns.Question, domain string) (*dns.Msg, string, string, bool) {
	if !m.store.Snapshot().FritzBox.RegisterDNS {
		return nil, "", "", false
	}
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if norm == "" {
		return nil, "", "", false
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if q.Qtype == dns.TypePTR {
		target, ok := m.ptrRecords[norm]
		if !ok || target == "" {
			return nil, "", "", false
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Authoritative = true
		resp.Answer = append(resp.Answer, &dns.PTR{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
			Ptr: dns.Fqdn(target),
		})
		return resp, fmt.Sprintf("FRITZ!Box PTR → %s", target), target, true
	}

	if q.Qtype != dns.TypeA {
		return nil, "", "", false
	}

	entry, ok := m.dnsRecords[norm]
	if !ok || len(entry.a) == 0 {
		return nil, "", "", false
	}
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true
	for _, ip := range entry.a {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: dynamicDNSTTL},
			A:   ip,
		})
	}
	return resp, "FRITZ!Box TR-064", entry.a[0].String(), true
}
