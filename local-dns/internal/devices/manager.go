package devices

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/config"
)

const (
	arpPeriodicInterval = 30 * time.Second
	arpOnDemandCooldown = 5 * time.Second
	maxTrackedClients   = 4096
)

// ClientIdentity describes the resolved identity of a DNS client.
type ClientIdentity struct {
	IP         string
	MAC        string
	Name       string
	GroupIDs   []string
	GroupNames []string
}

// PolicyDecision is the result of evaluating per-device / per-group rules for a query.
type PolicyDecision struct {
	Client           ClientIdentity
	Blocked          bool
	GroupAllowed     bool
	AllowReason      string
	Reason           string
	MatchedRule      string
	BypassBlocklists bool
	RewriteTarget    string
	RewriteReason    string
	Upstreams        []string
}

// DiscoveredClient represents a LAN client seen via ARP or DNS traffic.
type DiscoveredClient struct {
	IP               string    `json:"ip"`
	MAC              string    `json:"mac"`
	Hostname         string    `json:"hostname,omitempty"`
	Name             string    `json:"name,omitempty"`
	Vendor           string    `json:"vendor,omitempty"`
	RandomMAC        bool      `json:"random_mac,omitempty"`
	DeviceHint       string    `json:"device_hint,omitempty"`
	DeviceHintDomain string    `json:"device_hint_domain,omitempty"`
	GroupIDs         []string  `json:"group_ids"`
	Registered       bool      `json:"registered"`
	LastSeen         time.Time `json:"last_seen"`
	LastDNSActivity  string    `json:"last_dns_activity,omitempty"`
	QueryCount       uint64    `json:"query_count"`
}

type seenRecord struct {
	ip         string
	mac        string
	hostname   string
	lastSeen   time.Time
	queryCount uint64
}

var defaultFocusServiceIDs = []string{"tiktok", "youtube", "instagram", "facebook", "snapchat", "reddit", "twitch", "netflix", "roblox", "fortnite", "minecraft", "discord", "steam", "gaming"}

type compiledGroupPolicy struct {
	groupID             string
	groupName           string
	schedule            *config.GroupSchedule
	bypassBlocklists    bool
	bypassUntil         time.Time
	focusUntil          time.Time
	holidayUntil        time.Time
	timeoutUntil          time.Time
	timeoutReason         string
	scheduleOverrideUntil time.Time
	safeSearch          bool
	youtubeRestricted   string
	upstreams           []string
	allowPortalRequests bool
	blockedServiceIDs   []string
	blockedDomains      map[string]string // normalized domain -> reason
	allowedDomains      map[string]string // normalized domain -> reason
	focusDomains        map[string]string // distraction domains blocked while focusUntil > now
	timeBudgets         []compiledTimeBudget
}

type macPolicy struct {
	deviceName string
	groupIDs   []string
	groupNames []string
	groups     []compiledGroupPolicy
}

// Manager maps client IPs to MAC addresses via ARP and evaluates per-group service blocking policies.
type Manager struct {
	store *config.Store

	mu             sync.RWMutex
	ipToMAC        map[string]string
	ipHostnames    map[string]string
	ptrAttempted   map[string]time.Time
	compiledGroups map[string]compiledGroupPolicy // groupID -> compiled group policy
	policies       map[string]macPolicy           // mac -> compiled group policy
	holidayUntil   time.Time
	seenByKey      map[string]*seenRecord
	lastARPRefresh time.Time
	refreshRunning bool
	initialARPDone bool
	onNewDevice    func(mac, ip, vendor, hostname string)

	budgetMu          sync.Mutex
	budgetUsage       map[string]*budgetUsageEntry
	budgetFilePath    string
	budgetDirty       bool
	onBudgetExhausted func(groupName, budgetName string, usedMin, limitMin int)
}

// SetOnNewDevice registers a callback invoked once when a previously unseen LAN MAC appears after startup.
func (m *Manager) SetOnNewDevice(fn func(mac, ip, vendor, hostname string)) {
	m.mu.Lock()
	m.onNewDevice = fn
	m.mu.Unlock()
}

// NewManager creates a new thread-safe device & group policy manager.
func NewManager(store *config.Store) *Manager {
	SetCustomServices(store.Snapshot().CustomServices)
	return &Manager{
		store:          store,
		ipToMAC:        make(map[string]string),
		ipHostnames:    make(map[string]string),
		ptrAttempted:   make(map[string]time.Time),
		compiledGroups: make(map[string]compiledGroupPolicy),
		policies:       make(map[string]macPolicy),
		seenByKey:      make(map[string]*seenRecord),
		budgetUsage:    make(map[string]*budgetUsageEntry),
	}
}

// Start performs an initial ARP read, builds group policies, and starts background ARP syncing.
func (m *Manager) Start(ctx context.Context) {
	m.Rebuild()
	m.RefreshARP(ctx)

	go func() {
		ticker := time.NewTicker(arpPeriodicInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.RefreshARP(ctx)
			}
		}
	}()
}

// Rebuild recompiles per-group and per-MAC blocking policies from the current config store.
func (m *Manager) Rebuild() {
	cfg := m.store.Snapshot()
	SetCustomServices(cfg.CustomServices)
	var holidayUntil time.Time
	if raw := strings.TrimSpace(cfg.HolidayModeUntil); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			holidayUntil = t
		}
	}

	compiledGroups := make(map[string]compiledGroupPolicy, len(cfg.Groups))
	for _, grp := range cfg.Groups {
		var schedCopy *config.GroupSchedule
		if grp.Schedule != nil {
			schedCopy = &config.GroupSchedule{
				Enabled:   grp.Schedule.Enabled,
				Days:      append([]int(nil), grp.Schedule.Days...),
				StartTime: grp.Schedule.StartTime,
				EndTime:   grp.Schedule.EndTime,
			}
		}

		var bypassUntil time.Time
		if raw := strings.TrimSpace(grp.BypassUntil); raw != "" {
			if t, err := time.Parse(time.RFC3339, raw); err == nil {
				bypassUntil = t
			}
		}
		cg := compiledGroupPolicy{
			groupID:           grp.ID,
			groupName:         grp.Name,
			schedule:          schedCopy,
			bypassBlocklists:  grp.BypassBlocklists,
			bypassUntil:       bypassUntil,
			holidayUntil:      holidayUntil,
			safeSearch:        grp.SafeSearch,
			youtubeRestricted:   config.NormalizeYouTubeRestrict(grp.YouTubeRestricted),
			upstreams:           append([]string(nil), grp.Upstreams...),
			allowPortalRequests: grp.AllowPortalRequests,
			blockedServiceIDs:   append([]string(nil), grp.BlockedServices...),
			blockedDomains:      make(map[string]string),
			allowedDomains:      make(map[string]string),
			focusDomains:        make(map[string]string),
			timeBudgets:         compileTimeBudgets(grp.TimeBudgets),
		}
		if grp.FocusUntil != "" {
			if ft, err := time.Parse(time.RFC3339, grp.FocusUntil); err == nil {
				cg.focusUntil = ft
			}
		}
		if grp.TimeoutUntil != "" {
			if tt, err := time.Parse(time.RFC3339, grp.TimeoutUntil); err == nil {
				cg.timeoutUntil = tt
				cg.timeoutReason = strings.TrimSpace(grp.TimeoutReason)
			}
		}
		if grp.ScheduleOverrideUntil != "" {
			if ot, err := time.Parse(time.RFC3339, grp.ScheduleOverrideUntil); err == nil {
				cg.scheduleOverrideUntil = ot
			}
		}
		for _, sid := range defaultFocusServiceIDs {
			if svc, ok := ServiceByID(sid); ok {
				fReason := fmt.Sprintf("Fokus-/Lernmodus: %s (Gruppe \"%s\")", svc.Name, grp.Name)
				for _, dom := range svc.Domains {
					d := config.NormalizeDomain(dom)
					if d != "" {
						cg.focusDomains[d] = fReason
					}
				}
			}
		}

		hasYTMain, hasYTFull, hasYTKids := false, false, false
		for _, svcID := range grp.BlockedServices {
			switch strings.ToLower(strings.TrimSpace(svcID)) {
			case "youtube_main":
				hasYTMain = true
			case "youtube":
				hasYTFull = true
			case "youtube_kids":
				hasYTKids = true
			}
			svc, ok := ServiceByID(svcID)
			if !ok {
				continue
			}
			reason := fmt.Sprintf("Gruppe \"%s\" · Dienst: %s", grp.Name, svc.Name)
			for _, d := range svc.Domains {
				norm := config.NormalizeDomain(d)
				if norm != "" {
					if _, exists := cg.blockedDomains[norm]; !exists {
						cg.blockedDomains[norm] = reason
					}
				}
			}
		}
		if hasYTMain && !hasYTFull && !hasYTKids {
			allowReason := fmt.Sprintf("Gruppe \"%s\" · YouTube Kids bleibt frei", grp.Name)
			cg.allowedDomains["kids.youtube.com"] = allowReason
			cg.allowedDomains["youtubekids.com"] = allowReason
		}

		for _, d := range grp.CustomBlocked {
			norm := config.NormalizeDomain(d)
			if norm != "" {
				if _, exists := cg.blockedDomains[norm]; !exists {
					cg.blockedDomains[norm] = fmt.Sprintf("Gruppe \"%s\" · Gesperrte Domain", grp.Name)
				}
			}
		}

		for _, d := range grp.CustomAllowed {
			norm := config.NormalizeDomain(d)
			if norm != "" {
				if _, exists := cg.allowedDomains[norm]; !exists {
					cg.allowedDomains[norm] = fmt.Sprintf("Gruppe \"%s\" · Whitelist", grp.Name)
				}
			}
		}

		compiledGroups[grp.ID] = cg
	}

	compiled := make(map[string]macPolicy, len(cfg.Devices))
	for _, dev := range cfg.Devices {
		mac, err := config.NormalizeMAC(dev.MAC)
		if err != nil {
			continue
		}

		pol := macPolicy{
			deviceName: dev.Name,
			groupIDs:   append([]string(nil), dev.GroupIDs...),
			groups:     make([]compiledGroupPolicy, 0, len(dev.GroupIDs)),
		}

		for _, gid := range dev.GroupIDs {
			cg, ok := compiledGroups[gid]
			if !ok {
				continue
			}
			pol.groupNames = append(pol.groupNames, cg.groupName)
			pol.groups = append(pol.groups, cg)
		}

		compiled[mac] = pol
	}

	m.mu.Lock()
	m.compiledGroups = compiledGroups
	m.policies = compiled
	m.holidayUntil = holidayUntil
	m.mu.Unlock()
}

// EvaluateForGroupIDs evaluates active group policies for a remote DoT/DoH client identified by token.
func (m *Manager) EvaluateForGroupIDs(clientIP, clientName string, groupIDs []string, domain string) PolicyDecision {
	normDomain := config.NormalizeDomain(domain)
	decision := PolicyDecision{
		Client: ClientIdentity{
			IP:   clientIP,
			Name: clientName,
		},
	}
	if len(groupIDs) == 0 {
		return decision
	}

	m.mu.RLock()
	pol := macPolicy{
		deviceName: clientName,
		groups:     make([]compiledGroupPolicy, 0, len(groupIDs)),
	}
	for _, gid := range groupIDs {
		if cg, ok := m.compiledGroups[gid]; ok {
			pol.groupIDs = append(pol.groupIDs, cg.groupID)
			pol.groupNames = append(pol.groupNames, cg.groupName)
			pol.groups = append(pol.groups, cg)
		}
	}
	m.mu.RUnlock()

	decision.Client.GroupIDs = pol.groupIDs
	decision.Client.GroupNames = pol.groupNames
	m.applyPolicyAt(&decision, pol, normDomain, time.Now(), true)
	return decision
}

// RefreshARP updates the IP -> MAC cache from the operating system's ARP/neighbor table.
func (m *Manager) RefreshARP(ctx context.Context) {
	m.mu.Lock()
	if m.refreshRunning {
		m.mu.Unlock()
		return
	}
	m.refreshRunning = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.refreshRunning = false
		m.lastARPRefresh = time.Now()
		m.mu.Unlock()
	}()

	table := readARPTable(ctx)
	if len(table) == 0 {
		return
	}

	now := time.Now().UTC()
	macToIP := make(map[string]string, len(table))
	var toResolve []string
	type newDevEvent struct{ mac, ip, vendor, hostname string }
	var newDevices []newDevEvent

	m.mu.Lock()
	isInitial := !m.initialARPDone
	m.initialARPDone = true
	cb := m.onNewDevice
	for ip, mac := range table {
		if _, exists := m.ipToMAC[ip]; exists || len(m.ipToMAC) < maxTrackedClients {
			m.ipToMAC[ip] = mac
		}
		macToIP[mac] = ip
		if rec, ok := m.seenByKey[mac]; ok {
			rec.ip = ip
			if rec.hostname == "" {
				rec.hostname = m.ipHostnames[ip]
			}
			if rec.lastSeen.IsZero() {
				rec.lastSeen = now
			}
		} else {
			m.evictOldestSeenLocked()
			hn := m.ipHostnames[ip]
			m.seenByKey[mac] = &seenRecord{
				ip:       ip,
				mac:      mac,
				hostname: hn,
				lastSeen: now,
			}
			if !isInitial && cb != nil {
				info := LookupMACInfo(mac)
				newDevices = append(newDevices, newDevEvent{mac: mac, ip: ip, vendor: info.Vendor, hostname: hn})
			}
		}
		if _, tried := m.ptrAttempted[ip]; !tried && !isLoopbackIP(ip) && len(m.ptrAttempted) < maxTrackedClients {
			m.ptrAttempted[ip] = now
			toResolve = append(toResolve, ip)
		}
	}
	m.mu.Unlock()

	if len(toResolve) > 0 {
		go m.resolveHostnamesBatch(ctx, toResolve)
	}
	if len(newDevices) > 0 && cb != nil {
		for _, nd := range newDevices {
			cb(nd.mac, nd.ip, nd.vendor, nd.hostname)
		}
	}

	// Update LastIP for registered devices if it changed (e.g. after DHCP lease renewal).
	cfg := m.store.Snapshot()
	changed := false
	for _, dev := range cfg.Devices {
		if ip, ok := macToIP[dev.MAC]; ok && dev.LastIP != ip {
			changed = true
			break
		}
	}
	if changed {
		_ = m.store.Update(func(c *config.Config) error {
			for i := range c.Devices {
				if ip, ok := macToIP[c.Devices[i].MAC]; ok {
					c.Devices[i].LastIP = ip
				}
			}
			return nil
		})
	}
}

// Evaluate identifies the client by IP -> MAC and evaluates its active group policies at the current local time.
func (m *Manager) Evaluate(clientIP string, domain string) PolicyDecision {
	return m.EvaluateAt(clientIP, domain, time.Now())
}

// EvaluateAt identifies the client by IP -> MAC and evaluates its group policies at the given time.
func (m *Manager) EvaluateAt(clientIP string, domain string, now time.Time) PolicyDecision {
	normDomain := config.NormalizeDomain(domain)
	nowUTC := now.UTC()

	m.mu.Lock()
	mac := m.ipToMAC[clientIP]
	shouldRefresh := mac == "" && !isLoopbackIP(clientIP) && !m.refreshRunning && time.Since(m.lastARPRefresh) > arpOnDemandCooldown

	// Track seen client activity.
	key := mac
	if key == "" {
		key = "ip:" + clientIP
	}
	if rec, ok := m.seenByKey[key]; ok {
		rec.ip = clientIP
		if mac != "" {
			rec.mac = mac
		}
		rec.lastSeen = nowUTC
		rec.queryCount++
	} else {
		m.evictOldestSeenLocked()
		m.seenByKey[key] = &seenRecord{
			ip:         clientIP,
			mac:        mac,
			lastSeen:   nowUTC,
			queryCount: 1,
		}
	}

	decision := PolicyDecision{
		Client: ClientIdentity{
			IP:  clientIP,
			MAC: mac,
		},
	}

	if mac != "" {
		if pol, ok := m.policies[mac]; ok {
			decision.Client.Name = pol.deviceName
			decision.Client.GroupIDs = pol.groupIDs
			decision.Client.GroupNames = pol.groupNames
			m.applyPolicyAt(&decision, pol, normDomain, now, true)
		}
	}
	if decision.Client.Name == "" {
		if hn := m.ipHostnames[clientIP]; hn != "" {
			decision.Client.Name = hn
		}
	}
	shouldPTR := false
	if _, tried := m.ptrAttempted[clientIP]; !tried && !isLoopbackIP(clientIP) {
		if len(m.ptrAttempted) >= maxTrackedClients {
			// Prune oldest half when cap is reached to avoid unbounded growth from spoofed IPs.
			for k := range m.ptrAttempted {
				delete(m.ptrAttempted, k)
				if len(m.ptrAttempted) <= maxTrackedClients/2 {
					break
				}
			}
		}
		m.ptrAttempted[clientIP] = nowUTC
		shouldPTR = true
	}
	m.mu.Unlock()

	if shouldRefresh {
		go m.RefreshARP(context.Background())
	}
	if shouldPTR {
		go m.resolveHostnamesBatch(context.Background(), []string{clientIP})
	}

	return decision
}

// CheckForMAC evaluates how a domain would be handled for a specific MAC address right now.
func (m *Manager) CheckForMAC(mac string, domain string) PolicyDecision {
	return m.CheckForMACAt(mac, domain, time.Now())
}

// CheckForMACAt evaluates how a domain would be handled for a specific MAC address at now.
func (m *Manager) CheckForMACAt(mac string, domain string, now time.Time) PolicyDecision {
	normMAC, err := config.NormalizeMAC(mac)
	if err != nil {
		return PolicyDecision{}
	}
	normDomain := config.NormalizeDomain(domain)

	m.mu.RLock()
	defer m.mu.RUnlock()

	pol, ok := m.policies[normMAC]
	if !ok {
		return PolicyDecision{Client: ClientIdentity{MAC: normMAC}}
	}

	decision := PolicyDecision{
		Client: ClientIdentity{
			MAC:        normMAC,
			Name:       pol.deviceName,
			GroupIDs:   append([]string(nil), pol.groupIDs...),
			GroupNames: append([]string(nil), pol.groupNames...),
		},
	}
	m.applyPolicyAt(&decision, pol, normDomain, now, false)
	return decision
}

func (m *Manager) applyPolicyAt(decision *PolicyDecision, pol macPolicy, normDomain string, now time.Time, countUsage bool) {
	var (
		wantSafeSearch bool
		ytMode         string
		safeGroupName  string
		ytGroupName    string
	)

	for _, grp := range pol.groups {
		if !grp.timeoutUntil.IsZero() && grp.timeoutUntil.After(now) && normDomain != "" {
			lbl := grp.timeoutReason
			if lbl == "" {
				lbl = "Familien-Auszeit"
			}
			decision.Blocked = true
			decision.GroupAllowed = false
			decision.Reason = fmt.Sprintf("Auszeit (%s) bis %s (Gruppe \"%s\")", lbl, grp.timeoutUntil.Local().Format("15:04"), grp.groupName)
			decision.MatchedRule = "*"
			continue
		}
		scheduleOverridden := !grp.scheduleOverrideUntil.IsZero() && grp.scheduleOverrideUntil.After(now)
		if !scheduleOverridden && !grp.schedule.IsActiveAt(now) {
			continue
		}
		grpBypassed := grp.bypassBlocklists || (!grp.bypassUntil.IsZero() && grp.bypassUntil.After(now))
		if grpBypassed {
			decision.BypassBlocklists = true
		}
		if len(grp.upstreams) > 0 {
			for _, u := range grp.upstreams {
				u = strings.TrimSpace(u)
				if u == "" {
					continue
				}
				exists := false
				for _, ex := range decision.Upstreams {
					if ex == u {
						exists = true
						break
					}
				}
				if !exists {
					decision.Upstreams = append(decision.Upstreams, u)
				}
			}
		}
		if grp.safeSearch {
			wantSafeSearch = true
			if safeGroupName == "" {
				safeGroupName = grp.groupName
			}
		}
		if grp.youtubeRestricted == config.YouTubeRestrictStrict {
			ytMode = config.YouTubeRestrictStrict
			ytGroupName = grp.groupName
		} else if grp.youtubeRestricted == config.YouTubeRestrictModerate && ytMode == "" {
			ytMode = config.YouTubeRestrictModerate
			ytGroupName = grp.groupName
		}
		if !decision.GroupAllowed && normDomain != "" && len(grp.allowedDomains) > 0 {
			if matched, reason, found := matchParentMap(grp.allowedDomains, normDomain); found {
				decision.GroupAllowed = true
				decision.AllowReason = reason
				decision.MatchedRule = matched
			}
		}
		if !decision.Blocked && normDomain != "" && len(grp.blockedDomains) > 0 {
			if matched, reason, found := matchParentMap(grp.blockedDomains, normDomain); found {
				decision.Blocked = true
				decision.Reason = reason
				decision.MatchedRule = matched
			}
		}
		if !decision.Blocked && !decision.GroupAllowed && !grp.focusUntil.IsZero() && grp.focusUntil.After(now) && normDomain != "" && len(grp.focusDomains) > 0 {
			if matched, reason, found := matchParentMap(grp.focusDomains, normDomain); found {
				decision.Blocked = true
				decision.Reason = reason
				decision.MatchedRule = matched
			}
		}
		if !decision.Blocked && !decision.GroupAllowed && !grpBypassed && normDomain != "" && len(grp.timeBudgets) > 0 {
			if grp.holidayUntil.IsZero() || !grp.holidayUntil.After(now) {
				if bBlocked, bReason, bMatched := m.evaluateBudget(grp, normDomain, now, countUsage); bBlocked {
					decision.Blocked = true
					decision.Reason = bReason
					decision.MatchedRule = bMatched
				}
			}
		}
	}

	// Per-group whitelist overrides group service/domain blocks for active groups.
	if decision.GroupAllowed {
		decision.Blocked = false
		decision.Reason = ""
	}

	if !decision.Blocked && normDomain != "" && (wantSafeSearch || ytMode != "") {
		if target, label, ok := MatchSafeSearch(normDomain, wantSafeSearch, ytMode); ok {
			gName := safeGroupName
			if ytGroupName != "" && (target == "restrict.youtube.com" || target == "restrictmoderate.youtube.com") {
				gName = ytGroupName
			}
			decision.RewriteTarget = target
			decision.RewriteReason = fmt.Sprintf("%s (Gruppe \"%s\")", label, gName)
		}
	}
}

// ExternalHost carries an IP/MAC/Hostname mapping discovered from an external router (e.g. MikroTik DHCP).
type ExternalHost struct {
	IP       string
	MAC      string
	Hostname string
}

// MergeExternalHosts imports IP/MAC/Hostname mappings from an external router (such as MikroTik RouterOS DHCP)
// so client names and MAC group policies work seamlessly even across VLAN/subnet boundaries.
func (m *Manager) MergeExternalHosts(hosts []ExternalHost) {
	if m == nil || len(hosts) == 0 {
		return
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, h := range hosts {
		ip := strings.TrimSpace(h.IP)
		if ip == "" || isLoopbackIP(ip) {
			continue
		}
		mac := ""
		if strings.TrimSpace(h.MAC) != "" {
			if norm, err := config.NormalizeMAC(h.MAC); err == nil {
				mac = norm
			}
		}
		hostname := strings.TrimSpace(h.Hostname)

		if mac != "" {
			m.ipToMAC[ip] = mac
		}
		if hostname != "" {
			m.ipHostnames[ip] = hostname
			// Mark PTR as already resolved so we don't waste reverse DNS queries on this IP.
			m.ptrAttempted[ip] = now
		}

		key := mac
		if key == "" {
			key = "ip:" + ip
		}
		if rec, ok := m.seenByKey[key]; ok {
			rec.ip = ip
			if mac != "" {
				rec.mac = mac
			}
			if hostname != "" {
				rec.hostname = hostname
			}
		} else {
			m.evictOldestSeenLocked()
			m.seenByKey[key] = &seenRecord{
				ip:       ip,
				mac:      mac,
				hostname: hostname,
				lastSeen: now,
			}
		}
		// If we previously only tracked this client by IP and now know its MAC, merge the IP-only record.
		if mac != "" {
			if ipOnly, ok := m.seenByKey["ip:"+ip]; ok {
				if rec, ok2 := m.seenByKey[mac]; ok2 {
					rec.queryCount += ipOnly.queryCount
					if ipOnly.lastSeen.After(rec.lastSeen) {
						rec.lastSeen = ipOnly.lastSeen
					}
					if rec.hostname == "" && ipOnly.hostname != "" {
						rec.hostname = ipOnly.hostname
					}
				}
				delete(m.seenByKey, "ip:"+ip)
			}
		}
	}
}

// DiscoveredClients returns all LAN clients detected via ARP or DNS queries.
func (m *Manager) DiscoveredClients() []DiscoveredClient {
	cfg := m.store.Snapshot()
	devByMAC := make(map[string]config.Device, len(cfg.Devices))
	for _, d := range cfg.Devices {
		devByMAC[d.MAC] = d
	}

	m.mu.RLock()
	out := make([]DiscoveredClient, 0, len(m.seenByKey))
	for _, rec := range m.seenByKey {
		if rec.mac == "" && isLoopbackIP(rec.ip) {
			continue
		}
		item := DiscoveredClient{
			IP:         rec.ip,
			MAC:        rec.mac,
			Hostname:   rec.hostname,
			GroupIDs:   []string{},
			LastSeen:   rec.lastSeen,
			QueryCount: rec.queryCount,
		}
		if item.Hostname == "" && rec.ip != "" {
			item.Hostname = m.ipHostnames[rec.ip]
		}
		if rec.mac != "" {
			macInfo := LookupMACInfo(rec.mac)
			item.Vendor = macInfo.Vendor
			item.RandomMAC = macInfo.RandomMAC
			if dev, ok := devByMAC[rec.mac]; ok {
				item.Name = dev.Name
				item.GroupIDs = append([]string(nil), dev.GroupIDs...)
				item.Registered = true
			}
		}
		out = append(out, item)
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].QueryCount != out[j].QueryCount {
			return out[i].QueryCount > out[j].QueryCount
		}
		if out[i].Registered != out[j].Registered {
			return !out[i].Registered
		}
		pa, erra := netip.ParseAddr(strings.TrimSpace(out[i].IP))
		pb, errb := netip.ParseAddr(strings.TrimSpace(out[j].IP))
		if erra == nil && errb == nil {
			return pa.Unmap().Compare(pb.Unmap()) < 0
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// ResetHostnameCache clears cached reverse-DNS hostnames so they are re-queried (e.g. after changing router_addr).
func (m *Manager) ResetHostnameCache() {
	m.mu.Lock()
	m.ipHostnames = make(map[string]string)
	m.ptrAttempted = make(map[string]time.Time)
	for _, rec := range m.seenByKey {
		rec.hostname = ""
	}
	m.mu.Unlock()
}

func (m *Manager) resolveHostnamesBatch(ctx context.Context, ips []string) {
	cfg := m.store.Snapshot()
	router := strings.TrimSpace(cfg.RouterAddr)

	for _, ip := range ips {
		if ctx.Err() != nil {
			return
		}
		host := lookupReverseHostname(ctx, ip, router)
		if host == "" {
			continue
		}
		m.mu.Lock()
		if len(m.ipHostnames) >= maxTrackedClients {
			for k := range m.ipHostnames {
				delete(m.ipHostnames, k)
				break
			}
		}
		m.ipHostnames[ip] = host
		if mac, ok := m.ipToMAC[ip]; ok {
			if rec, exists := m.seenByKey[mac]; exists {
				rec.hostname = host
			}
		}
		if rec, exists := m.seenByKey["ip:"+ip]; exists {
			rec.hostname = host
		}
		m.mu.Unlock()
	}
}

func lookupReverseHostname(ctx context.Context, ip string, routerAddr string) string {
	// Prefer explicit router DNS (e.g. Fritz!Box 192.168.178.1:53) for accurate LAN hostnames.
	if routerAddr != "" && !strings.HasPrefix(strings.ToLower(routerAddr), "https://") && !strings.HasPrefix(strings.ToLower(routerAddr), "tls://") {
		if arpa, err := dns.ReverseAddr(ip); err == nil {
			q := new(dns.Msg)
			q.SetQuestion(arpa, dns.TypePTR)
			q.RecursionDesired = true

			cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			client := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
			resp, _, err := client.ExchangeContext(cctx, q, routerAddr)
			cancel()
			if err == nil && resp != nil {
				for _, ans := range resp.Answer {
					if ptr, ok := ans.(*dns.PTR); ok && ptr.Ptr != "" {
						return cleanHostname(ptr.Ptr)
					}
				}
			}
		}
	}

	// Fallback to OS resolver (with short timeout so it never stalls).
	cctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(cctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return cleanHostname(names[0])
}

func cleanHostname(raw string) string {
	h := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	return h
}

// SetARPEntryForTest injects a synthetic IP -> MAC mapping (useful for unit tests).
func (m *Manager) SetARPEntryForTest(ip, mac string) {
	normMAC, err := config.NormalizeMAC(mac)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.ipToMAC[ip] = normMAC
	m.mu.Unlock()
}

func (m *Manager) evictOldestSeenLocked() {
	if len(m.seenByKey) < maxTrackedClients {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, rec := range m.seenByKey {
		if oldestKey == "" || rec.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = rec.lastSeen
		}
	}
	if oldestKey != "" {
		delete(m.seenByKey, oldestKey)
	}
}

func isLoopbackIP(raw string) bool {
	ip := net.ParseIP(raw)
	return ip != nil && ip.IsLoopback()
}

func matchParentMap(m map[string]string, domain string) (string, string, bool) {
	cur := domain
	for {
		if src, ok := m[cur]; ok {
			return cur, src, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			return "", "", false
		}
		cur = cur[idx+1:]
	}
}

func domainMatchesParent(domain, rule string) bool {
	if domain == "" || rule == "" {
		return false
	}
	return domain == rule || strings.HasSuffix(domain, "."+rule)
}

func containsFold(list []string, target string) bool {
	for _, v := range list {
		if strings.EqualFold(v, target) {
			return true
		}
	}
	return false
}

// MatchTempAllows evaluates active temporary allow rules against the client identity and queried domain.
// bypassAll is true if a "*" rule applies to this client/group; allowDomain is true if a specific domain rule matches.
func MatchTempAllows(rules []config.TempAllowRule, client ClientIdentity, domain string, now time.Time) (bypassAll bool, allowDomain bool, reason string) {
	if len(rules) == 0 {
		return false, false, ""
	}
	normDomain := config.NormalizeDomain(domain)
	for _, rule := range rules {
		exp, ok := rule.ExpiryTime()
		if !ok || !now.Before(exp) {
			continue
		}
		if rule.GroupID != "" && !containsFold(client.GroupIDs, rule.GroupID) {
			continue
		}
		if rule.DeviceMAC != "" && !strings.EqualFold(client.MAC, rule.DeviceMAC) {
			continue
		}
		if rule.ClientIP != "" && client.IP != rule.ClientIP {
			continue
		}
		untilLabel := exp.Local().Format("15:04")
		if rule.Domain == "*" {
			bypassAll = true
			if reason == "" {
				reason = fmt.Sprintf("Temporäre Komplett-Freigabe bis %s", untilLabel)
			}
			continue
		}
		if normDomain != "" && domainMatchesParent(normDomain, rule.Domain) {
			allowDomain = true
			if reason == "" {
				reason = fmt.Sprintf("Temporäre Freigabe (%s) bis %s", rule.Domain, untilLabel)
			}
		}
	}
	return bypassAll, allowDomain, reason
}
