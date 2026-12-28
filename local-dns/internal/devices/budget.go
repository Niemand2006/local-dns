package devices

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"local-dns/internal/config"
)

const (
	budgetSessionWindow = 5 * time.Minute
	budgetStartSliceSec = 60
	budgetSaveInterval  = 30 * time.Second
)

type compiledTimeBudget struct {
	id                string
	name              string
	services          []string
	customDomains     []string
	dailyMinutes      int
	enabled           bool
	bonusDate         string
	bonusMinutes      int
	resetAt           string
	notifyOnExhausted bool
	domains           map[string]string // normalized domain -> label
}

type budgetUsageEntry struct {
	Date           string    `json:"date"`
	UsedSeconds    int       `json:"used_seconds"`
	LastHit        time.Time `json:"last_hit,omitempty"`
	AppliedResetAt string    `json:"applied_reset_at,omitempty"`
	NotifiedDate   string    `json:"notified_date,omitempty"`
}

type budgetDiskFile struct {
	Date    string                       `json:"date"`
	Entries map[string]*budgetUsageEntry `json:"entries"`
}

// BudgetStatus reports live daily usage for a single group time budget.
type BudgetStatus struct {
	GroupID           string   `json:"group_id"`
	GroupName         string   `json:"group_name"`
	BudgetID          string   `json:"budget_id"`
	Name              string   `json:"name"`
	Services          []string `json:"services,omitempty"`
	CustomDomains     []string `json:"custom_domains,omitempty"`
	DailyMinutes      int      `json:"daily_minutes"`
	BonusMinutes      int      `json:"bonus_minutes"`
	LimitMinutes      int      `json:"limit_minutes"`
	UsedSeconds       int      `json:"used_seconds"`
	UsedMinutes       int      `json:"used_minutes"`
	RemainingSeconds  int      `json:"remaining_seconds"`
	RemainingMinutes  int      `json:"remaining_minutes"`
	PercentUsed       float64  `json:"percent_used"`
	Exhausted         bool     `json:"exhausted"`
	Enabled           bool     `json:"enabled"`
	NotifyOnExhausted bool     `json:"notify_on_exhausted"`
	ActiveSession     bool     `json:"active_session"`
	LastHit           string   `json:"last_hit,omitempty"`
}

func budgetKey(groupID, budgetID string) string {
	return groupID + "::" + budgetID
}

func compileTimeBudgets(raw []config.GroupTimeBudget) []compiledTimeBudget {
	if len(raw) == 0 {
		return nil
	}
	out := make([]compiledTimeBudget, 0, len(raw))
	for _, b := range raw {
		domains := make(map[string]string)
		for _, sid := range b.Services {
			svc, ok := ServiceByID(sid)
			if !ok {
				continue
			}
			for _, dom := range svc.Domains {
				if nd := config.NormalizeDomain(dom); nd != "" {
					if _, exists := domains[nd]; !exists {
						domains[nd] = svc.Name
					}
				}
			}
		}
		for _, dom := range b.CustomDomains {
			if nd := config.NormalizeDomain(dom); nd != "" {
				if _, exists := domains[nd]; !exists {
					domains[nd] = nd
				}
			}
		}
		out = append(out, compiledTimeBudget{
			id:                b.ID,
			name:              b.Name,
			services:          append([]string(nil), b.Services...),
			customDomains:     append([]string(nil), b.CustomDomains...),
			dailyMinutes:      b.DailyMinutes,
			enabled:           b.Enabled,
			bonusDate:         b.BonusDate,
			bonusMinutes:      b.BonusMinutes,
			resetAt:           b.ResetAt,
			notifyOnExhausted: b.NotifyOnExhausted,
			domains:           domains,
		})
	}
	return out
}

// SetOnBudgetExhausted registers a callback fired asynchronously when a budget reaches its daily limit.
func (m *Manager) SetOnBudgetExhausted(fn func(groupName, budgetName string, usedMin, limitMin int)) {
	m.budgetMu.Lock()
	m.onBudgetExhausted = fn
	m.budgetMu.Unlock()
}

// EnableBudgetPersistence loads today's saved usage from path and flushes dirty updates periodically.
func (m *Manager) EnableBudgetPersistence(ctx context.Context, path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	m.budgetMu.Lock()
	m.budgetFilePath = path
	m.loadBudgetFileLocked(path, time.Now())
	m.budgetMu.Unlock()

	go func() {
		ticker := time.NewTicker(budgetSaveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.budgetMu.Lock()
				dirty := m.budgetDirty
				m.budgetMu.Unlock()
				if dirty {
					_ = m.FlushBudgetUsage()
				}
			}
		}
	}()
}

func (m *Manager) loadBudgetFileLocked(path string, now time.Time) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var file budgetDiskFile
	if err := json.Unmarshal(data, &file); err != nil {
		return
	}
	today := now.Format("2006-01-02")
	if file.Date != today || len(file.Entries) == 0 {
		// Discard stale previous-day counters automatically.
		return
	}
	if m.budgetUsage == nil {
		m.budgetUsage = make(map[string]*budgetUsageEntry)
	}
	for k, e := range file.Entries {
		if e == nil || e.Date != today {
			continue
		}
		cp := *e
		m.budgetUsage[k] = &cp
	}
}

// FlushBudgetUsage atomically writes today's budget usage counters to disk if persistence is enabled.
func (m *Manager) FlushBudgetUsage() error {
	m.budgetMu.Lock()
	path := m.budgetFilePath
	if path == "" {
		m.budgetMu.Unlock()
		return nil
	}
	today := time.Now().Format("2006-01-02")
	snapshot := budgetDiskFile{
		Date:    today,
		Entries: make(map[string]*budgetUsageEntry, len(m.budgetUsage)),
	}
	for k, e := range m.budgetUsage {
		if e != nil && e.Date == today {
			cp := *e
			snapshot.Entries[k] = &cp
		}
	}
	m.budgetDirty = false
	m.budgetMu.Unlock()

	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (m *Manager) syncBudgetEntryLocked(key string, b compiledTimeBudget, now time.Time, today string) (*budgetUsageEntry, int, int) {
	if m.budgetUsage == nil {
		m.budgetUsage = make(map[string]*budgetUsageEntry)
	}
	entry, ok := m.budgetUsage[key]
	if !ok || entry.Date != today {
		entry = &budgetUsageEntry{Date: today}
		m.budgetUsage[key] = entry
	}
	// Apply cluster-synced ResetAt if it falls on today and has not yet been applied locally.
	if b.resetAt != "" && b.resetAt != entry.AppliedResetAt {
		if rt, err := time.Parse(time.RFC3339, b.resetAt); err == nil && rt.In(now.Location()).Format("2006-01-02") == today {
			entry.UsedSeconds = 0
			entry.LastHit = time.Time{}
			entry.AppliedResetAt = b.resetAt
			entry.NotifiedDate = ""
			m.budgetDirty = true
		}
	}
	todayBonus := 0
	if b.bonusDate == today && b.bonusMinutes > 0 {
		todayBonus = b.bonusMinutes
	}
	limitSec := (b.dailyMinutes + todayBonus) * 60
	return entry, todayBonus, limitSec
}

func (m *Manager) evaluateBudget(grp compiledGroupPolicy, normDomain string, now time.Time, countUsage bool) (blocked bool, reason string, matched string) {
	if len(grp.timeBudgets) == 0 || normDomain == "" {
		return false, "", ""
	}
	today := now.Format("2006-01-02")

	var notifyFn func(groupName, budgetName string, usedMin, limitMin int)
	var notifyBudgetName string
	var notifyUsedMin, notifyLimitMin int

	m.budgetMu.Lock()
	for _, b := range grp.timeBudgets {
		if !b.enabled || len(b.domains) == 0 {
			continue
		}
		matchedDom, _, found := matchParentMap(b.domains, normDomain)
		if !found {
			continue
		}
		key := budgetKey(grp.groupID, b.id)
		entry, _, limitSec := m.syncBudgetEntryLocked(key, b, now, today)
		if limitSec <= 0 {
			continue
		}
		if entry.UsedSeconds >= limitSec {
			usedMin := (entry.UsedSeconds + 59) / 60
			limitMin := limitSec / 60
			m.budgetMu.Unlock()
			return true, fmt.Sprintf("Tageskontingent aufgebraucht: %s (%d/%d Min., Gruppe %q)", b.name, usedMin, limitMin, grp.groupName), matchedDom
		}

		if countUsage {
			if entry.LastHit.IsZero() {
				entry.UsedSeconds += budgetStartSliceSec
			} else if now.After(entry.LastHit) {
				gap := now.Sub(entry.LastHit)
				if gap <= budgetSessionWindow {
					add := int(gap.Seconds())
					if add < 1 {
						add = 1
					}
					entry.UsedSeconds += add
				} else {
					// Idle gap > 5 min: do not charge idle time; charge new session start slice.
					entry.UsedSeconds += budgetStartSliceSec
				}
			}
			entry.LastHit = now
			m.budgetDirty = true

			if entry.UsedSeconds >= limitSec {
				entry.UsedSeconds = limitSec
				limitMin := limitSec / 60
				usedMin := (entry.UsedSeconds + 59) / 60
				if b.notifyOnExhausted && entry.NotifiedDate != today && m.onBudgetExhausted != nil {
					entry.NotifiedDate = today
					notifyFn = m.onBudgetExhausted
					notifyBudgetName = b.name
					notifyUsedMin = usedMin
					notifyLimitMin = limitMin
				}
				m.budgetMu.Unlock()
				if notifyFn != nil {
					go notifyFn(grp.groupName, notifyBudgetName, notifyUsedMin, notifyLimitMin)
				}
				return true, fmt.Sprintf("Tageskontingent aufgebraucht: %s (%d/%d Min., Gruppe %q)", b.name, usedMin, limitMin, grp.groupName), matchedDom
			}
		}
	}
	m.budgetMu.Unlock()
	return false, "", ""
}

// BudgetStatuses returns the live status of all configured time budgets across all groups.
func (m *Manager) BudgetStatuses(now time.Time) []BudgetStatus {
	today := now.Format("2006-01-02")

	m.mu.RLock()
	groups := make([]compiledGroupPolicy, 0, len(m.compiledGroups))
	for _, g := range m.compiledGroups {
		if len(g.timeBudgets) > 0 {
			groups = append(groups, g)
		}
	}
	m.mu.RUnlock()

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].groupName != groups[j].groupName {
			return strings.ToLower(groups[i].groupName) < strings.ToLower(groups[j].groupName)
		}
		return groups[i].groupID < groups[j].groupID
	})

	out := make([]BudgetStatus, 0)
	m.budgetMu.Lock()
	for _, g := range groups {
		for _, b := range g.timeBudgets {
			key := budgetKey(g.groupID, b.id)
			entry, todayBonus, limitSec := m.syncBudgetEntryLocked(key, b, now, today)
			limitMin := b.dailyMinutes + todayBonus
			usedSec := entry.UsedSeconds
			if usedSec < 0 {
				usedSec = 0
			}
			remSec := limitSec - usedSec
			if remSec < 0 {
				remSec = 0
			}
			usedMin := (usedSec + 59) / 60
			if usedSec == 0 {
				usedMin = 0
			}
			remMin := remSec / 60
			if remSec > 0 && remMin == 0 {
				remMin = 1
			}
			pct := 0.0
			if limitSec > 0 {
				pct = float64(usedSec) * 100.0 / float64(limitSec)
				if pct > 100 {
					pct = 100
				}
				pct = float64(int(pct*10+0.5)) / 10
			}
			exhausted := b.enabled && limitSec > 0 && usedSec >= limitSec
			activeSession := b.enabled && !exhausted && !entry.LastHit.IsZero() && now.Sub(entry.LastHit) <= budgetSessionWindow && now.After(entry.LastHit)
			lastHitStr := ""
			if !entry.LastHit.IsZero() {
				lastHitStr = entry.LastHit.UTC().Format(time.RFC3339)
			}
			out = append(out, BudgetStatus{
				GroupID:           g.groupID,
				GroupName:         g.groupName,
				BudgetID:          b.id,
				Name:              b.name,
				Services:          append([]string(nil), b.services...),
				CustomDomains:     append([]string(nil), b.customDomains...),
				DailyMinutes:      b.dailyMinutes,
				BonusMinutes:      todayBonus,
				LimitMinutes:      limitMin,
				UsedSeconds:       usedSec,
				UsedMinutes:       usedMin,
				RemainingSeconds:  remSec,
				RemainingMinutes:  remMin,
				PercentUsed:       pct,
				Exhausted:         exhausted,
				Enabled:           b.enabled,
				NotifyOnExhausted: b.notifyOnExhausted,
				ActiveSession:     activeSession,
				LastHit:           lastHitStr,
			})
		}
	}
	m.budgetMu.Unlock()
	return out
}

// ResetBudgetUsage clears the local usage counter for a specific budget and records resetAt so it is not re-zeroed.
func (m *Manager) ResetBudgetUsage(groupID, budgetID, resetAt string) {
	today := time.Now().Format("2006-01-02")
	key := budgetKey(groupID, budgetID)
	m.budgetMu.Lock()
	if m.budgetUsage == nil {
		m.budgetUsage = make(map[string]*budgetUsageEntry)
	}
	m.budgetUsage[key] = &budgetUsageEntry{
		Date:           today,
		UsedSeconds:    0,
		AppliedResetAt: strings.TrimSpace(resetAt),
	}
	m.budgetDirty = true
	m.budgetMu.Unlock()
	_ = m.FlushBudgetUsage()
}

// CheckForIPAt performs a read-only policy and time-budget evaluation for clientIP and domain at now.
// It never consumes budget time. If an active, non-bypassed group time budget matching domain is exhausted,
// the corresponding BudgetStatus is returned.
func (m *Manager) CheckForIPAt(clientIP, domain string, now time.Time) (PolicyDecision, *BudgetStatus) {
	normDomain := config.NormalizeDomain(domain)
	decision := PolicyDecision{
		Client: ClientIdentity{IP: clientIP},
	}

	m.mu.RLock()
	mac := m.ipToMAC[clientIP]
	var pol macPolicy
	var hasPol bool
	if mac != "" {
		pol, hasPol = m.policies[mac]
	}
	m.mu.RUnlock()

	if !hasPol {
		decision.Client.MAC = mac
		return decision, nil
	}

	decision.Client.MAC = mac
	decision.Client.Name = pol.deviceName
	decision.Client.GroupIDs = append([]string(nil), pol.groupIDs...)
	decision.Client.GroupNames = append([]string(nil), pol.groupNames...)
	m.applyPolicyAt(&decision, pol, normDomain, now, false)

	if decision.GroupAllowed || normDomain == "" {
		return decision, nil
	}

	today := now.Format("2006-01-02")
	m.budgetMu.Lock()
	defer m.budgetMu.Unlock()
	for _, grp := range pol.groups {
		if !grp.schedule.IsActiveAt(now) {
			continue
		}
		grpBypassed := grp.bypassBlocklists || (!grp.bypassUntil.IsZero() && grp.bypassUntil.After(now))
		if grpBypassed {
			continue
		}
		for _, b := range grp.timeBudgets {
			if !b.enabled || len(b.domains) == 0 {
				continue
			}
			if _, _, found := matchParentMap(b.domains, normDomain); !found {
				continue
			}
			key := budgetKey(grp.groupID, b.id)
			entry, todayBonus, limitSec := m.syncBudgetEntryLocked(key, b, now, today)
			if limitSec <= 0 || entry.UsedSeconds < limitSec {
				continue
			}
			usedSec := entry.UsedSeconds
			usedMin := (usedSec + 59) / 60
			limitMin := b.dailyMinutes + todayBonus
			st := &BudgetStatus{
				GroupID:           grp.groupID,
				GroupName:         grp.groupName,
				BudgetID:          b.id,
				Name:              b.name,
				Services:          append([]string(nil), b.services...),
				CustomDomains:     append([]string(nil), b.customDomains...),
				DailyMinutes:      b.dailyMinutes,
				BonusMinutes:      todayBonus,
				LimitMinutes:      limitMin,
				UsedSeconds:       usedSec,
				UsedMinutes:       usedMin,
				RemainingSeconds:  0,
				RemainingMinutes:  0,
				PercentUsed:       100,
				Exhausted:         true,
				Enabled:           b.enabled,
				NotifyOnExhausted: b.notifyOnExhausted,
			}
			return decision, st
		}
	}
	return decision, nil
}

// BudgetStatusesForIP returns the resolved client identity and all enabled time budgets
// for the group(s) assigned to clientIP. Strictly read-only (never consumes budget time).
func (m *Manager) BudgetStatusesForIP(clientIP string, now time.Time) (ClientIdentity, []BudgetStatus) {
	ident := ClientIdentity{IP: clientIP}

	m.mu.RLock()
	mac := m.ipToMAC[clientIP]
	hostname := m.ipHostnames[clientIP]
	var pol macPolicy
	var hasPol bool
	if mac != "" {
		pol, hasPol = m.policies[mac]
	}
	m.mu.RUnlock()

	ident.MAC = mac
	if hasPol {
		ident.Name = pol.deviceName
		ident.GroupIDs = append([]string(nil), pol.groupIDs...)
		ident.GroupNames = append([]string(nil), pol.groupNames...)
	}
	if ident.Name == "" && hostname != "" {
		ident.Name = hostname
	}
	if !hasPol || len(pol.groupIDs) == 0 {
		return ident, nil
	}

	groupSet := make(map[string]struct{}, len(pol.groupIDs))
	for _, gid := range pol.groupIDs {
		groupSet[gid] = struct{}{}
	}
	all := m.BudgetStatuses(now)
	var out []BudgetStatus
	for _, b := range all {
		if !b.Enabled {
			continue
		}
		if _, ok := groupSet[b.GroupID]; ok {
			out = append(out, b)
		}
	}
	return ident, out
}

// PortalTarget describes a LAN device selectable in the /blocked self-service portal.
type PortalTarget struct {
	MAC        string
	IP         string
	Name       string
	GroupIDs   []string
	GroupNames []string
	IsSelf     bool
}

// PortalTargetsForIP resolves the requesting LAN client (self) and all registered devices
// it is allowed to request unlocks for: itself, devices sharing at least one group with self,
// and devices in any group with AllowPortalRequests enabled.
func (m *Manager) PortalTargetsForIP(clientIP string) (PortalTarget, []PortalTarget) {
	return m.portalTargetsForIP(clientIP, false)
}

// AllPortalTargetsForAdmin resolves the requesting client (self) and ALL registered devices
// regardless of group membership or AllowPortalRequests (for authenticated admin direct-unlock mode).
func (m *Manager) AllPortalTargetsForAdmin(clientIP string) (PortalTarget, []PortalTarget) {
	return m.portalTargetsForIP(clientIP, true)
}

func (m *Manager) portalTargetsForIP(clientIP string, includeAll bool) (PortalTarget, []PortalTarget) {
	cfg := m.store.Snapshot()

	m.mu.RLock()
	selfMAC := m.ipToMAC[clientIP]
	selfHostname := m.ipHostnames[clientIP]
	var selfPol macPolicy
	var hasSelfPol bool
	if selfMAC != "" {
		selfPol, hasSelfPol = m.policies[selfMAC]
	}
	macToLiveIP := make(map[string]string, len(m.ipToMAC))
	for ip, mac := range m.ipToMAC {
		if mac != "" {
			macToLiveIP[mac] = ip
		}
	}
	groupInfo := make(map[string]compiledGroupPolicy, len(m.compiledGroups))
	for id, cg := range m.compiledGroups {
		groupInfo[id] = cg
	}
	m.mu.RUnlock()

	self := PortalTarget{
		MAC:    selfMAC,
		IP:     clientIP,
		Name:   selfHostname,
		IsSelf: true,
	}
	if hasSelfPol {
		if selfPol.deviceName != "" {
			self.Name = selfPol.deviceName
		}
		self.GroupIDs = append([]string(nil), selfPol.groupIDs...)
		self.GroupNames = append([]string(nil), selfPol.groupNames...)
	}
	if self.Name == "" {
		self.Name = clientIP
	}

	selfGroupSet := make(map[string]struct{}, len(self.GroupIDs))
	for _, gid := range self.GroupIDs {
		selfGroupSet[gid] = struct{}{}
	}

	seen := make(map[string]struct{})
	targets := make([]PortalTarget, 0, len(cfg.Devices)+1)
	targets = append(targets, self)
	if self.MAC != "" {
		seen[strings.ToLower(self.MAC)] = struct{}{}
	}

	var others []PortalTarget
	for _, dev := range cfg.Devices {
		normMAC, err := config.NormalizeMAC(dev.MAC)
		if err != nil {
			continue
		}
		if _, dup := seen[normMAC]; dup {
			continue
		}
		allowed := includeAll
		gIDs := make([]string, 0, len(dev.GroupIDs))
		gNames := make([]string, 0, len(dev.GroupIDs))
		for _, gid := range dev.GroupIDs {
			cg, ok := groupInfo[gid]
			if !ok {
				continue
			}
			gIDs = append(gIDs, cg.groupID)
			gNames = append(gNames, cg.groupName)
			if cg.allowPortalRequests {
				allowed = true
			}
			if _, same := selfGroupSet[gid]; same {
				allowed = true
			}
		}
		if !allowed {
			continue
		}
		seen[normMAC] = struct{}{}
		ip := macToLiveIP[normMAC]
		if ip == "" {
			ip = strings.TrimSpace(dev.LastIP)
		}
		name := strings.TrimSpace(dev.Name)
		if name == "" {
			if ip != "" {
				name = ip
			} else {
				name = normMAC
			}
		}
		others = append(others, PortalTarget{
			MAC:        normMAC,
			IP:         ip,
			Name:       name,
			GroupIDs:   gIDs,
			GroupNames: gNames,
		})
	}

	sort.Slice(others, func(i, j int) bool {
		return strings.ToLower(others[i].Name) < strings.ToLower(others[j].Name)
	})
	targets = append(targets, others...)
	return self, targets
}

// PortalDetailsForTarget returns enabled time budgets and currently blocked services
// (from active groups' BlockedServices plus FocusUntil distraction services) for target.
// Strictly read-only.
func (m *Manager) PortalDetailsForTarget(target PortalTarget, now time.Time) ([]BudgetStatus, []Service) {
	if len(target.GroupIDs) == 0 {
		return nil, nil
	}
	groupSet := make(map[string]struct{}, len(target.GroupIDs))
	for _, gid := range target.GroupIDs {
		groupSet[gid] = struct{}{}
	}

	allBudgets := m.BudgetStatuses(now)
	var budgets []BudgetStatus
	for _, b := range allBudgets {
		if !b.Enabled {
			continue
		}
		if _, ok := groupSet[b.GroupID]; ok {
			budgets = append(budgets, b)
		}
	}

	svcSeen := make(map[string]struct{})
	var blockedServices []Service

	m.mu.RLock()
	for _, gid := range target.GroupIDs {
		cg, ok := m.compiledGroups[gid]
		if !ok || !cg.schedule.IsActiveAt(now) {
			continue
		}
		for _, sid := range cg.blockedServiceIDs {
			if _, dup := svcSeen[sid]; dup {
				continue
			}
			if svc, ok := ServiceByID(sid); ok {
				svcSeen[sid] = struct{}{}
				blockedServices = append(blockedServices, Service{
					ID:       svc.ID,
					Name:     svc.Name,
					Category: svc.Category,
					Domains:  append([]string(nil), svc.Domains...),
				})
			}
		}
		if !cg.focusUntil.IsZero() && cg.focusUntil.After(now) {
			for _, sid := range defaultFocusServiceIDs {
				if _, dup := svcSeen[sid]; dup {
					continue
				}
				if svc, ok := ServiceByID(sid); ok {
					svcSeen[sid] = struct{}{}
					blockedServices = append(blockedServices, Service{
						ID:       svc.ID,
						Name:     svc.Name,
						Category: svc.Category,
						Domains:  append([]string(nil), svc.Domains...),
					})
				}
			}
		}
	}
	m.mu.RUnlock()

	sort.Slice(blockedServices, func(i, j int) bool {
		if blockedServices[i].Category != blockedServices[j].Category {
			return blockedServices[i].Category < blockedServices[j].Category
		}
		return blockedServices[i].Name < blockedServices[j].Name
	})

	return budgets, blockedServices
}
