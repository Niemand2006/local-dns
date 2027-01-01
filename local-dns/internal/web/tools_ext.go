package web

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/dnsserver"
	"local-dns/internal/querylog"
)

// isRoleAllowed enforces lightweight RBAC across API endpoints:
//   - admin: full access
//   - viewer: read-only (GET/HEAD/OPTIONS)
//   - parent: read-only + family/groups/devices/vouchers/unlocks/holiday/recorder/whitelist
func isRoleAllowed(role, method, path string) bool {
	if role == "" || role == "admin" {
		return true
	}
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return true
	}
	if role == "viewer" {
		return false
	}
	if role == "parent" {
		for _, prefix := range []string{
			"/api/unlock/",
			"/api/vouchers",
			"/api/chores",
			"/api/services/custom",
			"/api/holiday-mode",
			"/api/reports/family",
			"/api/temp-allows",
			"/api/groups",
			"/api/devices",
			"/api/recorder/",
			"/api/whitelist",
		} {
			if strings.HasPrefix(path, prefix) {
				return true
			}
		}
		return false
	}
	return false
}

// --- Point 5: Role-Scoped User Management (Admin only) ---

type safeUserAccount struct {
	Username  string `json:"username"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at,omitempty"`
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	out := make([]safeUserAccount, 0, len(cfg.Auth.Users))
	for _, u := range cfg.Auth.Users {
		out = append(out, safeUserAccount{
			Username:  u.Username,
			Role:      u.Role,
			CreatedAt: u.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"primary_username": cfg.Auth.Username,
		"users":            out,
	})
}

func (s *Server) handleUpsertUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Role     string `json:"role"` // "admin" | "parent" | "viewer"
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" || strings.ContainsAny(username, " \t\r\n/\\") {
		writeError(w, http.StatusBadRequest, "Ungültiger Benutzername")
		return
	}
	role := strings.ToLower(strings.TrimSpace(body.Role))
	if role != "admin" && role != "parent" && role != "viewer" {
		writeError(w, http.StatusBadRequest, "Rolle muss 'admin', 'parent' oder 'viewer' sein")
		return
	}
	if len(body.Password) < minPasswordLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Passwort muss mindestens %d Zeichen lang sein", minPasswordLen))
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Passwort konnte nicht verschlüsselt werden")
		return
	}
	primary := s.store.Snapshot().Auth.Username
	if strings.EqualFold(username, primary) {
		writeError(w, http.StatusBadRequest, "Der primäre Admin-Benutzer wird über 'Sicherheit & Login' verwaltet")
		return
	}
	acct := config.UserAccount{
		Username:     username,
		Role:         role,
		PasswordHash: string(hash),
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.store.Update(func(c *config.Config) error {
		for i := range c.Auth.Users {
			if strings.EqualFold(c.Auth.Users[i].Username, username) {
				c.Auth.Users[i] = acct
				return nil
			}
		}
		c.Auth.Users = append(c.Auth.Users, acct)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleListUsers(w, r)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" {
		writeError(w, http.StatusBadRequest, "Benutzername fehlt")
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.UserAccount, 0, len(c.Auth.Users))
		for _, u := range c.Auth.Users {
			if !strings.EqualFold(u.Username, username) {
				out = append(out, u)
			}
		}
		c.Auth.Users = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleListUsers(w, r)
}

// --- Point 1: App Recorder (60s blocked domains wizard) ---

type recordedBlockedDomain struct {
	Domain   string `json:"domain"`
	Count    int    `json:"count"`
	Reason   string `json:"reason"`
	LastSeen string `json:"last_seen"`
}

func (s *Server) handleGetRecorderBlocked(w http.ResponseWriter, r *http.Request) {
	client := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("client")))
	secs := 60
	if raw := strings.TrimSpace(r.URL.Query().Get("seconds")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 10 && n <= 600 {
			secs = n
		}
	}
	cutoff := time.Now().Add(-time.Duration(secs) * time.Second)
	type agg struct {
		count    int
		reason   string
		lastSeen time.Time
	}
	byDom := make(map[string]*agg)
	for _, e := range s.querylog.Recent(2000, "", querylog.StatusBlocked) {
		if e.Timestamp.Before(cutoff) {
			continue
		}
		if client != "" {
			match := strings.EqualFold(e.ClientIP, client) ||
				strings.EqualFold(e.ClientMAC, client) ||
				strings.Contains(strings.ToLower(e.ClientName), client)
			if !match {
				continue
			}
		}
		dom := config.NormalizeDomain(e.Domain)
		if dom == "" {
			continue
		}
		a := byDom[dom]
		if a == nil {
			a = &agg{reason: e.Reason}
			byDom[dom] = a
		}
		a.count++
		if e.Timestamp.After(a.lastSeen) {
			a.lastSeen = e.Timestamp
		}
	}
	out := make([]recordedBlockedDomain, 0, len(byDom))
	for dom, a := range byDom {
		out = append(out, recordedBlockedDomain{
			Domain:   dom,
			Count:    a.count,
			Reason:   a.reason,
			LastSeen: a.lastSeen.Local().Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Domain < out[j].Domain
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"seconds": secs,
		"client":  client,
		"domains": out,
	})
}

func (s *Server) handleRecorderWhitelist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domains []string `json:"domains"`
		Scope   string   `json:"scope"` // "global" | "group"
		GroupID string   `json:"group_id,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var cleaned []string
	seen := make(map[string]struct{})
	for _, raw := range body.Domains {
		d := config.NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if _, dup := seen[d]; !dup {
			seen[d] = struct{}{}
			cleaned = append(cleaned, d)
		}
	}
	if len(cleaned) == 0 {
		writeError(w, http.StatusBadRequest, "Keine gültigen Domains ausgewählt")
		return
	}
	if body.Scope == "group" && strings.TrimSpace(body.GroupID) != "" {
		gid := strings.TrimSpace(body.GroupID)
		found := false
		if err := s.store.Update(func(c *config.Config) error {
			for i := range c.Groups {
				if c.Groups[i].ID == gid {
					existing := make(map[string]struct{}, len(c.Groups[i].CustomAllowed))
					for _, x := range c.Groups[i].CustomAllowed {
						existing[config.NormalizeDomain(x)] = struct{}{}
					}
					for _, d := range cleaned {
						if _, ok := existing[d]; !ok {
							c.Groups[i].CustomAllowed = append(c.Groups[i].CustomAllowed, d)
						}
					}
					found = true
					return nil
				}
			}
			return nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "Gruppe nicht gefunden")
			return
		}
		if s.devices != nil {
			s.devices.Rebuild()
		}
	} else {
		if err := s.store.Update(func(c *config.Config) error {
			existing := make(map[string]struct{}, len(c.Whitelist))
			for _, x := range c.Whitelist {
				existing[config.NormalizeDomain(x)] = struct{}{}
			}
			for _, d := range cleaned {
				if _, ok := existing[d]; !ok {
					c.Whitelist = append(c.Whitelist, d)
				}
			}
			return nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.blocklist != nil {
			s.blocklist.Rebuild()
		}
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"added": len(cleaned),
		"scope": body.Scope,
	})
}

// --- Point 2: Rule Priority Debugger ("Why was X blocked or allowed?") ---

type ruleDebugStep struct {
	Layer  string `json:"layer"`
	Status string `json:"status"` // "pass" | "hit" | "skip"
	Detail string `json:"detail"`
}

func (s *Server) handleDebugRule(w http.ResponseWriter, r *http.Request) {
	domain := config.NormalizeDomain(r.URL.Query().Get("domain"))
	client := strings.TrimSpace(r.URL.Query().Get("client"))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'domain' fehlt")
		return
	}
	cfg := s.store.Snapshot()
	now := time.Now()
	steps := make([]ruleDebugStep, 0, 10)
	finalStatus := "allowed"
	winningRule := "Standard-Upstream"
	decided := false

	// 1. Local Records
	localHit := ""
	for _, rec := range cfg.LocalRecords {
		if config.NormalizeDomain(rec.Domain) == domain {
			localHit = fmt.Sprintf("%s → %s", rec.Domain, rec.Value)
			break
		}
	}
	if localHit != "" {
		steps = append(steps, ruleDebugStep{Layer: "Lokale DNS-Einträge", Status: "hit", Detail: localHit})
		finalStatus, winningRule, decided = "local", "Lokaler DNS-Eintrag: "+localHit, true
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Lokale DNS-Einträge", Status: "pass", Detail: "Kein Eintrag"})
	}

	// 2. Anti-Bypass Canaries
	canaryReason := ""
	if cfg.BlockFirefoxCanary && domain == "use-application-dns.net" {
		canaryReason = "Firefox DoH-Canary (NXDOMAIN)"
	} else if cfg.BlockApplePrivateRelay && (domain == "mask.icloud.com" || domain == "mask-h2.icloud.com" || domain == "mask-api.icloud.com") {
		canaryReason = "Apple Private Relay (NXDOMAIN)"
	} else if cfg.BlockDDR && domain == "_dns.resolver.arpa" {
		canaryReason = "RFC 9462 DDR (NXDOMAIN)"
	}
	if canaryReason != "" {
		steps = append(steps, ruleDebugStep{Layer: "Anti-Bypass Canaries", Status: "hit", Detail: canaryReason})
		if !decided {
			finalStatus, winningRule, decided = "blocked", canaryReason, true
		}
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Anti-Bypass Canaries", Status: "pass", Detail: "Keine Canary-Domain"})
	}

	// 3. Device / Group Policy (includes Timeout, Schedule, Group Whitelist, Focus, Budget, Blocked Services)
	var devDec devices.PolicyDecision
	if s.devices != nil && client != "" {
		devDec, _ = s.devices.CheckForIPAt(client, domain, now)
	}
	tempBypass, tempAllow, tempReason := devices.MatchTempAllows(cfg.TempAllows, devDec.Client, domain, now)
	if tempBypass || tempAllow {
		steps = append(steps, ruleDebugStep{Layer: "Temporäre Freigabe", Status: "hit", Detail: tempReason})
		if !decided {
			finalStatus, winningRule, decided = "allowed", tempReason, true
		}
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Temporäre Freigabe", Status: "pass", Detail: "Keine aktive Freigabe"})
	}

	if client == "" {
		steps = append(steps, ruleDebugStep{Layer: "Gruppen / Auszeit / Budget", Status: "skip", Detail: "Kein Gerät angegeben"})
	} else if devDec.Blocked {
		steps = append(steps, ruleDebugStep{Layer: "Gruppen / Auszeit / Budget", Status: "hit", Detail: devDec.Reason})
		if !decided {
			finalStatus, winningRule, decided = "blocked", devDec.Reason, true
		}
	} else if devDec.GroupAllowed {
		steps = append(steps, ruleDebugStep{Layer: "Gruppen-Whitelist", Status: "hit", Detail: devDec.AllowReason})
		if !decided {
			finalStatus, winningRule, decided = "allowed", devDec.AllowReason, true
		}
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Gruppen / Auszeit / Budget", Status: "pass", Detail: "Keine Gruppen-Sperre"})
	}

	// 4. Global Whitelist & Blocklists
	if s.blocklist != nil && s.blocklist.IsWhitelisted(domain) {
		steps = append(steps, ruleDebugStep{Layer: "Globale Whitelist", Status: "hit", Detail: "Domain auf globaler Whitelist"})
		if !decided {
			finalStatus, winningRule, decided = "allowed", "Globale Whitelist", true
		}
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Globale Whitelist", Status: "pass", Detail: "Nicht auf Whitelist"})
	}

	if !cfg.IsBlockingActive(now) {
		steps = append(steps, ruleDebugStep{Layer: "Globale Blocklisten", Status: "skip", Detail: "Blockierung ist pausiert/deaktiviert"})
	} else if s.blocklist != nil {
		if blocked, src := s.blocklist.IsBlocked(domain); blocked {
			steps = append(steps, ruleDebugStep{Layer: "Globale Blocklisten", Status: "hit", Detail: src})
			if !decided {
				finalStatus, winningRule, decided = "blocked", src, true
			}
		} else {
			steps = append(steps, ruleDebugStep{Layer: "Globale Blocklisten", Status: "pass", Detail: "Nicht gelistet"})
		}
	}

	// 5. Threat / DGA Heuristic
	if cfg.ThreatDetectionEnabled {
		if _, reason, _, suspicious := dnsserver.AnalyzeDomainThreat(domain, 1); suspicious {
			steps = append(steps, ruleDebugStep{Layer: "Threat / DGA-Erkennung", Status: "hit", Detail: reason})
			if !decided && cfg.ThreatAutoBlock {
				finalStatus, winningRule, decided = "blocked", reason, true
			}
		} else {
			steps = append(steps, ruleDebugStep{Layer: "Threat / DGA-Erkennung", Status: "pass", Detail: "Unauffällig"})
		}
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Threat / DGA-Erkennung", Status: "skip", Detail: "Deaktiviert"})
	}

	// 6. SafeSearch / Group Upstream
	if devDec.RewriteTarget != "" {
		steps = append(steps, ruleDebugStep{Layer: "SafeSearch / YT Restricted", Status: "hit", Detail: devDec.RewriteReason + " → " + devDec.RewriteTarget})
	} else {
		steps = append(steps, ruleDebugStep{Layer: "SafeSearch / YT Restricted", Status: "pass", Detail: "Kein Rewrite"})
	}
	if len(devDec.Upstreams) > 0 {
		steps = append(steps, ruleDebugStep{Layer: "Upstream-Resolver", Status: "hit", Detail: "Gruppen-Upstream: " + strings.Join(devDec.Upstreams, ", ")})
	} else {
		steps = append(steps, ruleDebugStep{Layer: "Upstream-Resolver", Status: "pass", Detail: strings.Join(cfg.Upstreams, ", ")})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domain":       domain,
		"client":       client,
		"final_status": finalStatus,
		"winning_rule": winningRule,
		"steps":        steps,
	})
}

// --- Point 3: 24h x 7d Activity Heatmap ---

func (s *Server) handleGetHeatmap(w http.ResponseWriter, r *http.Request) {
	client := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("client")))
	groupFilter := strings.TrimSpace(r.URL.Query().Get("group_id"))
	var total [7][24]int
	var blocked [7][24]int
	maxTotal := 0
	sumTotal := 0
	sumBlocked := 0

	for _, e := range s.querylog.Recent(2000, "", "") {
		if client != "" {
			match := strings.EqualFold(e.ClientIP, client) ||
				strings.EqualFold(e.ClientMAC, client) ||
				strings.Contains(strings.ToLower(e.ClientName), client)
			if !match {
				continue
			}
		}
		if groupFilter != "" {
			matched := false
			for _, g := range e.Groups {
				if strings.EqualFold(g, groupFilter) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		ts := e.Timestamp.Local()
		// Monday=0 .. Sunday=6
		day := (int(ts.Weekday()) + 6) % 7
		hour := ts.Hour()
		total[day][hour]++
		sumTotal++
		if e.Status == querylog.StatusBlocked {
			blocked[day][hour]++
			sumBlocked++
		}
		if total[day][hour] > maxTotal {
			maxTotal = total[day][hour]
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"days":           []string{"Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"},
		"total":          total,
		"blocked":        blocked,
		"max_total":      maxTotal,
		"total_queries":  sumTotal,
		"blocked_queries": sumBlocked,
	})
}
