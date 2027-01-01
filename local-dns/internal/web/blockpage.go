package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"local-dns/internal/cluster"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/notify"
	"local-dns/internal/querylog"
)

const blockPageCSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"

type unlockTokenPayload struct {
	Nonce       string `json:"n"`
	Kind        string `json:"k,omitempty"` // "" / "domain_allow", "service_allow", "budget_bonus"
	Domain      string `json:"d,omitempty"`
	ClientIP    string `json:"ip"`
	TargetMAC   string `json:"tm,omitempty"`
	TargetName  string `json:"tn,omitempty"`
	ServiceID   string `json:"s,omitempty"`
	ServiceName string `json:"sn,omitempty"`
	GroupID     string `json:"g,omitempty"`
	BudgetID    string `json:"b,omitempty"`
	BudgetName  string `json:"bn,omitempty"`
	Reason      string `json:"r,omitempty"`
	Minutes     int    `json:"m"`
	Exp         int64  `json:"e"`
}

type unlockPendingState struct {
	ID           string    `json:"id,omitempty"`
	Status       string    `json:"status"` // "pending" | "approved" | "denied" | "expired"
	Kind         string    `json:"kind,omitempty"`
	Domain       string    `json:"domain,omitempty"`
	Requester    string    `json:"requester,omitempty"`
	ClientIP     string    `json:"client_ip,omitempty"`
	TargetMAC    string    `json:"target_mac,omitempty"`
	TargetName   string    `json:"target_name,omitempty"`
	ServiceID    string    `json:"service_id,omitempty"`
	ServiceName  string    `json:"service_name,omitempty"`
	GroupID      string    `json:"group_id,omitempty"`
	BudgetID     string    `json:"budget_id,omitempty"`
	BudgetName   string    `json:"budget_name,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Minutes      int       `json:"minutes,omitempty"`
	Reply        string    `json:"reply,omitempty"`
	DecidedBy    string    `json:"decided_by,omitempty"`
	DecidedAt    int64     `json:"decided_at,omitempty"`
	CreatedAt    int64     `json:"created_at,omitempty"`
	AllowedUntil int64     `json:"allowed_until,omitempty"`
	ExpiresAt    time.Time `json:"-"`
}

type recentBlockedItem struct {
	Domain string
	Reason string
	Ago    string
	AgeSec int
}

var (
	unlockMu      sync.Mutex
	unlockSecret  []byte
	unlockUsed    = make(map[string]time.Time)
	unlockPending = make(map[string]unlockPendingState)
	unlockReqLog  = make(map[string][]time.Time)
)

func getUnlockSecret() []byte {
	unlockMu.Lock()
	defer unlockMu.Unlock()
	if len(unlockSecret) == 0 {
		unlockSecret = make([]byte, 32)
		_, _ = rand.Read(unlockSecret)
	}
	return unlockSecret
}

func signUnlockToken(p unlockTokenPayload) string {
	raw, _ := json.Marshal(p)
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, getUnlockSecret())
	mac.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func peekUnlockToken(tok string, now time.Time) (unlockTokenPayload, error) {
	return verifyUnlockToken(tok, now, false)
}

func verifyAndConsumeUnlockToken(tok string, now time.Time) (unlockTokenPayload, error) {
	return verifyUnlockToken(tok, now, true)
}

func verifyUnlockToken(tok string, now time.Time, consume bool) (unlockTokenPayload, error) {
	var p unlockTokenPayload
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return p, fmt.Errorf("ungültiger Freigabe-Token")
	}
	mac := hmac.New(sha256.New, getUnlockSecret())
	mac.Write([]byte(parts[0]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(parts[1])) {
		return p, fmt.Errorf("Freigabe-Signatur ungültig")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return p, fmt.Errorf("Freigabe-Token beschädigt")
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("Freigabe-Payload ungültig")
	}
	if now.Unix() > p.Exp {
		return p, fmt.Errorf("Freigabe-Link ist abgelaufen")
	}

	unlockMu.Lock()
	defer unlockMu.Unlock()
	for k, exp := range unlockUsed {
		if now.After(exp) {
			delete(unlockUsed, k)
		}
	}
	if _, already := unlockUsed[p.Nonce]; already {
		return p, fmt.Errorf("dieser Freigabe-Link wurde bereits verwendet")
	}
	if consume {
		unlockUsed[p.Nonce] = time.Unix(p.Exp, 0)
	}
	return p, nil
}

func allowUnlockRequestRate(ip string, now time.Time) bool {
	unlockMu.Lock()
	defer unlockMu.Unlock()
	cutoff := now.Add(-10 * time.Minute)
	var recent []time.Time
	for _, t := range unlockReqLog[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 5 {
		unlockReqLog[ip] = recent
		return false
	}
	recent = append(recent, now)
	unlockReqLog[ip] = recent
	return true
}

func (s *Server) isAuthenticatedAdmin(r *http.Request) bool {
	cfg := s.store.Snapshot()
	if !cfg.Auth.Enabled || cfg.Auth.PasswordHash == "" {
		return false
	}
	_, ok := s.auth.ValidateSession(readSessionCookie(r))
	return ok
}

func stripHostPort(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

func hostMatchesPattern(host, pattern string) bool {
	p := stripHostPort(pattern)
	if p == "" || host == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	return host == p
}

// isSelfAdminHost reports whether host belongs to this LocalDNS instance (or an IP literal)
// and therefore must NEVER be redirected to the block page.
func isSelfAdminHost(host string, cfg config.Config) bool {
	h := stripHostPort(host)
	if h == "" || h == "localhost" {
		return true
	}
	if net.ParseIP(h) != nil {
		return true
	}
	if hn, err := os.Hostname(); err == nil {
		hn = strings.ToLower(strings.TrimSpace(hn))
		if hn != "" {
			if h == hn || h == hn+".local" || h == hn+".lan" {
				return true
			}
		}
	}
	if ph := cfg.TLS.PrimaryHost(); ph != "" && hostMatchesPattern(h, ph) {
		return true
	}
	for _, cert := range cfg.TLS.Certificates {
		for _, dom := range cert.Domains {
			if hostMatchesPattern(h, dom) {
				return true
			}
		}
	}
	if base := stripHostPort(cfg.RemoteDNS.BaseDomain); base != "" {
		if h == base || strings.HasSuffix(h, "."+base) {
			return true
		}
	}
	if dd := stripHostPort(cfg.DynDNS.Domain); dd != "" && h == dd {
		return true
	}
	if bpURL := strings.TrimSpace(cfg.BlockPageURL); bpURL != "" {
		if u, err := url.Parse(bpURL); err == nil && u.Hostname() != "" {
			if h == stripHostPort(u.Hostname()) {
				return true
			}
		}
	}
	return false
}

// maybeRedirectBlockedHost intercepts HTTP GET/HEAD requests arriving with a foreign Host header
// when block_mode == "page" and redirects (or directly serves) the block page.
func (s *Server) maybeRedirectBlockedHost(w http.ResponseWriter, r *http.Request) bool {
	cfg := s.store.Snapshot()
	if cfg.BlockMode != config.BlockModePage {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/") ||
		p == "/blocked" ||
		p == "/blocked.webmanifest" ||
		p == "/icon-192.png" ||
		p == "/icon-512.png" ||
		p == "/blockpage-ca.crt" ||
		p == "/unlock/approve" ||
		strings.HasPrefix(p, "/setup/") ||
		p == "/setup.js" ||
		strings.HasPrefix(p, "/dns-query/") {
		return false
	}

	host := stripHostPort(r.Host)
	if isSelfAdminHost(host, cfg) {
		return false
	}

	w.Header().Set("Cache-Control", "no-store")
	if bpURL := strings.TrimRight(strings.TrimSpace(cfg.BlockPageURL), "/"); bpURL != "" {
		target := bpURL + "/blocked?domain=" + url.QueryEscape(host)
		http.Redirect(w, r, target, http.StatusFound)
		return true
	}

	s.renderBlockPage(w, r, host, "")
	return true
}

func formatRelativeAgo(now, ts time.Time) string {
	d := now.Sub(ts)
	if d < 5*time.Second {
		return "gerade eben"
	}
	if d < time.Minute {
		return fmt.Sprintf("vor %ds", int(d.Seconds()))
	}
	mins := int(d.Minutes())
	if mins < 1 {
		mins = 1
	}
	return fmt.Sprintf("vor %d Min.", mins)
}

func (s *Server) recentBlockedForClient(clientIP, clientMAC string, now time.Time, window time.Duration, maxItems int) []recentBlockedItem {
	if s.querylog == nil || (clientIP == "" && clientMAC == "") {
		return nil
	}
	cutoff := now.Add(-window)
	entries := s.querylog.Recent(500, "", querylog.StatusBlocked)
	seen := make(map[string]struct{}, maxItems)
	out := make([]recentBlockedItem, 0, maxItems)
	for _, e := range entries {
		if e.Timestamp.Before(cutoff) {
			continue
		}
		matchIP := clientIP != "" && e.ClientIP == clientIP
		matchMAC := clientMAC != "" && e.ClientMAC != "" && strings.EqualFold(e.ClientMAC, clientMAC)
		if !matchIP && !matchMAC {
			continue
		}
		dom := config.NormalizeDomain(e.Domain)
		if dom == "" {
			continue
		}
		if _, dup := seen[dom]; dup {
			continue
		}
		seen[dom] = struct{}{}
		reason := strings.TrimSpace(e.Reason)
		if reason == "" {
			reason = "Blockiert"
		}
		ageSec := int(now.Sub(e.Timestamp).Seconds())
		if ageSec < 0 {
			ageSec = 0
		}
		out = append(out, recentBlockedItem{
			Domain: dom,
			Reason: reason,
			Ago:    formatRelativeAgo(now, e.Timestamp),
			AgeSec: ageSec,
		})
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func serviceAllowedUntilForTarget(rules []config.TempAllowRule, svc devices.Service, target devices.PortalTarget, now time.Time) (time.Time, bool) {
	if len(rules) == 0 || len(svc.Domains) == 0 {
		return time.Time{}, false
	}
	ident := devices.ClientIdentity{
		IP:       target.IP,
		MAC:      target.MAC,
		Name:     target.Name,
		GroupIDs: target.GroupIDs,
	}
	var earliest time.Time
	for _, dom := range svc.Domains {
		norm := config.NormalizeDomain(dom)
		if norm == "" {
			continue
		}
		var bestForDom time.Time
		for _, rule := range rules {
			exp, ok := rule.ExpiryTime()
			if !ok || !now.Before(exp) {
				continue
			}
			if rule.GroupID != "" && !containsStringFold(ident.GroupIDs, rule.GroupID) {
				continue
			}
			if rule.DeviceMAC != "" && !strings.EqualFold(ident.MAC, rule.DeviceMAC) {
				continue
			}
			if rule.ClientIP != "" && ident.IP != rule.ClientIP {
				continue
			}
			if rule.Domain == "*" || norm == rule.Domain || strings.HasSuffix(norm, "."+rule.Domain) {
				if bestForDom.IsZero() || exp.After(bestForDom) {
					bestForDom = exp
				}
			}
		}
		if bestForDom.IsZero() {
			return time.Time{}, false
		}
		if earliest.IsZero() || bestForDom.Before(earliest) {
			earliest = bestForDom
		}
	}
	return earliest, !earliest.IsZero()
}

func containsStringFold(list []string, target string) bool {
	for _, v := range list {
		if strings.EqualFold(v, target) {
			return true
		}
	}
	return false
}

func formatDurationDE(minutes int) string {
	if minutes == 120 {
		return "2 Std."
	}
	return fmt.Sprintf("%d Min.", minutes)
}

func (s *Server) applyBudgetBonus(ctx context.Context, groupID, budgetID string, minutes int) (string, *cluster.InstantPushSummary, error) {
	today := time.Now().Format("2006-01-02")
	var budgetLabel string
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID != groupID {
				continue
			}
			for j := range c.Groups[i].TimeBudgets {
				b := &c.Groups[i].TimeBudgets[j]
				if b.ID != budgetID {
					continue
				}
				if b.BonusDate != today {
					b.BonusDate = today
					b.BonusMinutes = 0
				}
				b.BonusMinutes += minutes
				if b.BonusMinutes > 1440 {
					b.BonusMinutes = 1440
				}
				budgetLabel = b.Name
				return nil
			}
		}
		return fmt.Errorf("Zeitbudget nicht gefunden")
	})
	if err != nil {
		return "", nil, err
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(ctx)
	return budgetLabel, cs, nil
}

func (s *Server) applyServiceAllow(ctx context.Context, serviceID, targetMAC, clientIP, note string, minutes int) (devices.Service, *cluster.InstantPushSummary, error) {
	svc, ok := devices.ServiceByID(serviceID)
	if !ok {
		return devices.Service{}, nil, fmt.Errorf("Dienst nicht gefunden")
	}
	now := time.Now().UTC()
	expStr := now.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339)
	targetIP := ""
	if targetMAC == "" {
		targetIP = clientIP
	}
	_ = s.store.Update(func(c *config.Config) error {
		newDoms := make(map[string]struct{}, len(svc.Domains))
		for _, d := range svc.Domains {
			if nd := config.NormalizeDomain(d); nd != "" {
				newDoms[nd] = struct{}{}
			}
		}
		out := make([]config.TempAllowRule, 0, len(c.TempAllows)+len(newDoms))
		for _, existing := range c.TempAllows {
			if !existing.IsActiveAt(now) {
				continue
			}
			if _, dup := newDoms[existing.Domain]; dup &&
				strings.EqualFold(existing.DeviceMAC, targetMAC) &&
				existing.ClientIP == targetIP &&
				existing.GroupID == "" {
				continue
			}
			out = append(out, existing)
		}
		idx := 0
		for dom := range newDoms {
			idx++
			rule := config.TempAllowRule{
				ID:        fmt.Sprintf("unlock-%s-%d-%d", svc.ID, now.UnixNano(), idx),
				Domain:    dom,
				DeviceMAC: targetMAC,
				ClientIP:  targetIP,
				Note:      note + ": " + svc.Name,
				ExpiresAt: expStr,
			}
			if config.ValidateTempAllowRule(&rule) == nil {
				out = append(out, rule)
			}
		}
		c.TempAllows = out
		return nil
	})
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(ctx)
	return svc, cs, nil
}

func (s *Server) applyDomainAllow(ctx context.Context, domain, targetMAC, clientIP, note string, minutes int) *cluster.InstantPushSummary {
	now := time.Now().UTC()
	expStr := now.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339)
	targetIP := ""
	if targetMAC == "" {
		targetIP = clientIP
	}
	rule := config.TempAllowRule{
		ID:        fmt.Sprintf("unlock-%d", now.UnixNano()),
		Domain:    domain,
		DeviceMAC: targetMAC,
		ClientIP:  targetIP,
		Note:      note,
		ExpiresAt: expStr,
	}
	_ = s.store.Update(func(c *config.Config) error {
		out := make([]config.TempAllowRule, 0, len(c.TempAllows)+1)
		for _, existing := range c.TempAllows {
			if !existing.IsActiveAt(now) {
				continue
			}
			if existing.Domain == rule.Domain &&
				strings.EqualFold(existing.DeviceMAC, rule.DeviceMAC) &&
				existing.ClientIP == rule.ClientIP &&
				existing.GroupID == "" {
				continue
			}
			out = append(out, existing)
		}
		if config.ValidateTempAllowRule(&rule) == nil {
			out = append(out, rule)
		}
		c.TempAllows = out
		return nil
	})
	if s.dns != nil {
		s.dns.ClearCache()
	}
	return s.syncPauseToCluster(ctx)
}

func serviceTileIcon(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "youtube", "youtube_main", "youtube_music":
		return "📺"
	case "youtube_kids":
		return "🧸"
	case "tiktok":
		return "🎵"
	case "instagram", "facebook", "snapchat", "threads", "twitter", "x", "pinterest":
		return "💬"
	case "whatsapp", "telegram", "discord", "signal":
		return "💭"
	case "netflix", "disneyplus", "primevideo", "twitch", "spotify", "crunchyroll":
		return "🎬"
	case "roblox", "minecraft", "steam", "epicgames", "playstation", "xbox", "nintendo", "fortnite":
		return "🎮"
	case "reddit":
		return "🧡"
	default:
		return "🛡️"
	}
}

func activeTempAllowsForTarget(rules []config.TempAllowRule, target devices.PortalTarget, now time.Time) []config.TempAllowRule {
	if len(rules) == 0 {
		return nil
	}
	var out []config.TempAllowRule
	for _, r := range rules {
		exp, ok := r.ExpiryTime()
		if !ok || !now.Before(exp) {
			continue
		}
		if r.GroupID != "" && !containsStringFold(target.GroupIDs, r.GroupID) {
			continue
		}
		if r.DeviceMAC != "" && !strings.EqualFold(target.MAC, r.DeviceMAC) {
			continue
		}
		if r.ClientIP != "" && target.IP != r.ClientIP {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) handleBlockedManifest(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	name := strings.TrimSpace(cfg.BlockPageTitle)
	if name == "" {
		name = "Freigabe-Portal"
	}
	bgColor := "#0b101b"
	themeColor := "#0f172a"
	if cfg.BlockPageTheme == "light" {
		bgColor = "#f1f5f9"
		themeColor = "#0ea5e9"
	}
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"name":             name,
		"short_name":       "Freigabe",
		"start_url":        "/blocked",
		"scope":            "/blocked",
		"display":          "standalone",
		"background_color": bgColor,
		"theme_color":      themeColor,
		"icons": []map[string]string{
			{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
			{"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
		},
	})
}

func (s *Server) handleUnlockStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "expired", "error": "Anfrage-ID fehlt"})
		return
	}
	now := time.Now()
	unlockMu.Lock()
	for k, st := range unlockPending {
		if now.After(st.ExpiresAt) {
			delete(unlockPending, k)
		}
	}
	st, ok := unlockPending[id]
	unlockMu.Unlock()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"status": "expired"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	s.renderBlockPage(w, r, domain, reason)
}

func (s *Server) renderBlockPage(w http.ResponseWriter, r *http.Request, rawDomain, explicitReason string) {
	clientIP := effectiveClientIP(r)
	isPrivate := isEffectiveClientPrivate(r)
	isAdmin := s.isAuthenticatedAdmin(r)
	canShowPortal := isPrivate || isAdmin

	domainNorm := config.NormalizeDomain(rawDomain)
	isPortalMode := domainNorm == "" && strings.TrimSpace(rawDomain) == ""
	displayDomain := domainNorm
	if displayDomain == "" {
		displayDomain = strings.TrimSpace(rawDomain)
	}

	cfg := s.store.Snapshot()
	authActive := cfg.Auth.Enabled && cfg.Auth.PasswordHash != ""
	now := time.Now()

	// Privacy rule: only resolve LAN device identity, selectable targets, time budgets,
	// blocked services, and recent blocked queries for private LAN/loopback clients or an authenticated admin.
	var (
		selfTarget            devices.PortalTarget
		activeTarget          devices.PortalTarget
		portalTargets         []devices.PortalTarget
		targetBudgets         []devices.BudgetStatus
		targetBlockedServices []devices.Service
		recentBlocked         []recentBlockedItem
	)
	if canShowPortal {
		if s.devices != nil {
			if isAdmin {
				selfTarget, portalTargets = s.devices.AllPortalTargetsForAdmin(clientIP)
			} else {
				selfTarget, portalTargets = s.devices.PortalTargetsForIP(clientIP)
			}
			activeTarget = selfTarget
			if reqDev := strings.TrimSpace(r.URL.Query().Get("device")); reqDev != "" {
				if normMAC, err := config.NormalizeMAC(reqDev); err == nil {
					for _, t := range portalTargets {
						if strings.EqualFold(t.MAC, normMAC) {
							activeTarget = t
							break
						}
					}
				}
			}
			targetBudgets, targetBlockedServices = s.devices.PortalDetailsForTarget(activeTarget, now)
		} else {
			selfTarget = devices.PortalTarget{IP: clientIP, Name: clientIP, IsSelf: true}
			activeTarget = selfTarget
		}
		recentBlocked = s.recentBlockedForClient(activeTarget.IP, activeTarget.MAC, now, 5*time.Minute, 12)
	}

	targetMACPayload := ""
	if !activeTarget.IsSelf {
		targetMACPayload = activeTarget.MAC
	}

	btnAllowLabel := "15 Min. anfragen"
	btnAllowLongLabel := "15 Min. Freigabe anfragen"
	btnBudgetLabel := "+15 Min. anfragen"
	btnBudgetLongLabel := "+15 Min. Zeitbudget-Bonus anfragen"
	if isAdmin {
		btnAllowLabel = "✓ 15 Min. freischalten"
		btnAllowLongLabel = "✓ 15 Min. direkt freischalten"
		btnBudgetLabel = "✓ +15 Min. gutschreiben"
		btnBudgetLongLabel = "✓ +15 Min. direkt gutschreiben"
	}

	var topCardHTML strings.Builder
	pageTitle := "Geräte-Portal"

	if !isPortalMode {
		if displayDomain == "" {
			displayDomain = "unbekannt"
		}
		reason := strings.TrimSpace(explicitReason)
		var exhaustedBudget *devices.BudgetStatus
		alreadyAllowed := false

		if domainNorm != "" && s.devices != nil {
			dec, bStat := s.devices.CheckForIPAt(clientIP, domainNorm, now)
			if bStat != nil && bStat.Exhausted {
				exhaustedBudget = bStat
				if reason == "" {
					reason = fmt.Sprintf("Tageskontingent aufgebraucht: %s (%d/%d Min., Gruppe \"%s\")", bStat.Name, bStat.UsedMinutes, bStat.LimitMinutes, bStat.GroupName)
				}
			} else if dec.Blocked {
				if reason == "" {
					reason = dec.Reason
				}
			} else if s.blocklist != nil && cfg.IsBlockingActive(now) {
				tempAll, tempDom, _ := devices.MatchTempAllows(cfg.TempAllows, dec.Client, domainNorm, now)
				if tempAll || tempDom || dec.GroupAllowed || dec.BypassBlocklists {
					alreadyAllowed = true
				} else if blocked, source := s.blocklist.IsBlocked(domainNorm); blocked {
					if reason == "" {
						reason = source
					}
				} else if reason == "" {
					alreadyAllowed = true
				}
			}
		}
		if reason == "" {
			if alreadyAllowed {
				reason = "Diese Domain ist inzwischen freigegeben (ggf. Browser-DNS-Cache kurz aktualisieren)."
			} else {
				reason = "Durch LocalDNS-Richtlinie oder Blockliste gesperrt"
			}
		}

		payloadMap := map[string]any{
			"domain": domainNorm,
		}
		title := "Zugriff gesperrt"
		accentClass := "accent-red"
		badgeHTML := ""
		actionHTML := ""

		if exhaustedBudget != nil {
			title = "Tageskontingent aufgebraucht"
			accentClass = "accent-amber"
			badgeHTML = fmt.Sprintf(
				`<div class="budget-badge">⏱ <strong>%s</strong>: %d / %d Min. genutzt (Gruppe „%s“)</div>`,
				html.EscapeString(exhaustedBudget.Name),
				exhaustedBudget.UsedMinutes,
				exhaustedBudget.LimitMinutes,
				html.EscapeString(exhaustedBudget.GroupName),
			)
			payloadMap["kind"] = "budget_bonus"
			payloadMap["group_id"] = exhaustedBudget.GroupID
			payloadMap["budget_id"] = exhaustedBudget.BudgetID
			payloadJSON, _ := json.Marshal(payloadMap)
			btnCls := "btn-primary unlock-btn"
			if isAdmin {
				btnCls = "btn-ok unlock-btn"
			}
			actionHTML = fmt.Sprintf(`<button type="button" class="%s" data-label-kind="budget-long" data-payload="%s">%s</button>`, btnCls, html.EscapeString(string(payloadJSON)), btnBudgetLongLabel)
		} else if alreadyAllowed && explicitReason == "" {
			title = "Domain ist freigegeben"
			accentClass = "accent-green"
			actionHTML = fmt.Sprintf(`<button type="button" class="btn-ok" id="reloadDomainBtn" data-domain="%s">Seite neu laden</button>`, html.EscapeString(domainNorm))
		} else {
			payloadMap["kind"] = "domain_allow"
			payloadJSON, _ := json.Marshal(payloadMap)
			btnCls := "btn-primary unlock-btn"
			if isAdmin {
				btnCls = "btn-ok unlock-btn"
			}
			actionHTML = fmt.Sprintf(`<button type="button" class="%s" data-label-kind="allow-long" data-payload="%s">%s</button>`, btnCls, html.EscapeString(string(payloadJSON)), btnAllowLongLabel)
		}
		pageTitle = title

		fmt.Fprintf(&topCardHTML, `<section class="card">
<h1 class="%s">%s</h1>
<p class="sub">Diese Domain wird durch <strong>LocalDNS</strong> verwaltet:</p>
<div class="dom">%s</div>
%s
<p class="meta"><strong>Grund:</strong> %s<br><strong>Gerät:</strong> %s</p>
%s
<div class="row-msg"></div>
</section>`,
			accentClass,
			html.EscapeString(title),
			html.EscapeString(displayDomain),
			badgeHTML,
			html.EscapeString(reason),
			html.EscapeString(clientIP),
			actionHTML,
		)
	} else {
		targetLabel := activeTarget.Name
		if activeTarget.IP != "" && activeTarget.IP != activeTarget.Name {
			targetLabel = fmt.Sprintf("%s (%s)", activeTarget.Name, activeTarget.IP)
		}
		var groupBadges strings.Builder
		if isAdmin {
			groupBadges.WriteString(`<span class="badge badge-ok">Admin-Modus (Direkt-Freigabe)</span>`)
		}
		for _, gn := range activeTarget.GroupNames {
			fmt.Fprintf(&groupBadges, `<span class="badge badge-group">%s</span>`, html.EscapeString(gn))
		}
		headActions := `<button type="button" class="btn-ghost" id="portalRefreshBtn">Aktualisieren</button>`
		if isAdmin {
			headActions = `<a class="btn-ghost-link" href="/">Admin-UI</a>` + headActions
		} else if authActive {
			headActions = `<a class="btn-ghost-link" href="/">Admin-Login</a>` + headActions
		}
		hintText := "Hier kannst du direkt gesperrte Dienste (z. B. YouTube auf dem Fernseher), Zeitbudget-Bonusminuten oder temporäre Freigaben (auch für HTTPS-Seiten &amp; Apps) anfragen."
		if isAdmin {
			hintText = "Admin-Modus aktiv: Alle Geräte sind sichtbar und Freigaben oder Bonusminuten werden sofort ohne Discord-Umweg aktiviert."
		}
		portalHeading := strings.TrimSpace(cfg.BlockPageTitle)
		if portalHeading == "" {
			portalHeading = "LocalDNS — Geräte-Portal"
		}
		headActions = `<button type="button" class="btn-ghost" id="themeToggleBtn" title="Design wechseln">🌓</button>` + headActions
		if !isAdmin && cfg.BlockPageParentPINHash != "" && canShowPortal {
			headActions = `<button type="button" class="btn-ghost" id="pinToggleBtn" title="Mit Eltern-PIN direkt freischalten">🔑 PIN</button>` + headActions
		}
		if isAdmin {
			headActions = `<a class="btn-ghost-link" href="/parent">📱 Eltern</a>` + headActions
		}
		fmt.Fprintf(&topCardHTML, `<section class="card portal-head">
<div class="head-row">
  <div>
    <h1 class="accent-cyan">%s</h1>
    <p class="sub">Ausgewähltes Gerät: <strong>%s</strong>%s</p>
  </div>
  <div class="head-actions">%s</div>
</div>
%s
<p class="hint">%s</p>
<div id="parentPinBar" class="pin-bar hidden">
  <label for="parentPinInput" class="muted">Eltern-PIN eingeben (danach schaltet jeder Klick sofort frei):</label>
  <div style="display:flex;gap:8px;align-items:center;margin-top:6px">
    <input type="password" inputmode="numeric" maxlength="8" id="parentPinInput" placeholder="••••" autocomplete="off">
    <button type="button" class="btn-sm btn-sm-ok" id="parentPinClearBtn">PIN leeren</button>
  </div>
</div>
</section>`,
			html.EscapeString(portalHeading),
			html.EscapeString(targetLabel),
			func() string {
				if activeTarget.IsSelf {
					return ` <span class="badge badge-ok">Dieses Gerät</span>`
				}
				return ` <span class="badge badge-warn">Anderes Gerät</span>`
			}(),
			headActions,
			func() string {
				if groupBadges.Len() == 0 {
					return ""
				}
				return `<div class="badges">` + groupBadges.String() + `</div>`
			}(),
			hintText,
		)
	}

	var portalSections strings.Builder
	if canShowPortal {
		// Global weekend / holiday mode badge.
		if cfg.HolidayModeUntil != "" {
			if ht, herr := time.Parse(time.RFC3339, cfg.HolidayModeUntil); herr == nil && ht.After(now) {
				hlbl := strings.TrimSpace(cfg.HolidayModeLabel)
				if hlbl == "" {
					hlbl = "Wochenend- / Ferien-Modus"
				}
				fmt.Fprintf(&portalSections, `<section class="card active-allows">
<div class="sched-row"><span>🎉 <strong>%s</strong> (Tageskontingente pausiert)</span><span class="badge badge-ok live-cd" data-exp-unix="%d">bis %s</span></div>
</section>`, html.EscapeString(hlbl), ht.Unix(), html.EscapeString(ht.Local().Format("02.01. 15:04")))
			}
		}

		// Active group timeout ("Essenszeit / Familien-Auszeit") banner.
		if len(activeTarget.GroupIDs) > 0 {
			for _, g := range cfg.Groups {
				if !containsStringFold(activeTarget.GroupIDs, g.ID) || g.TimeoutUntil == "" {
					continue
				}
				if tt, terr := time.Parse(time.RFC3339, g.TimeoutUntil); terr == nil && tt.After(now) {
					lbl := strings.TrimSpace(g.TimeoutReason)
					if lbl == "" {
						lbl = "Familien-Auszeit"
					}
					fmt.Fprintf(&portalSections, `<section class="card timeout-banner">
<div class="jb-badge" style="color:#fbbf24">⏸ Auszeit aktiv · Gruppe „%s“</div>
<h2 style="margin:6px 0 4px;font-size:18px">%s</h2>
<p class="sub" style="margin:0"><span class="badge badge-warn live-cd" data-exp-unix="%d">bis %s</span></p>
</section>`, html.EscapeString(g.Name), html.EscapeString(lbl), tt.Unix(), html.EscapeString(tt.Local().Format("15:04")))
				}
			}

			// Schedule / bedtime transparency card.
			var schedLines []string
			for _, g := range cfg.Groups {
				if !containsStringFold(activeTarget.GroupIDs, g.ID) {
					continue
				}
				if g.ScheduleOverrideUntil != "" {
					if ot, oerr := time.Parse(time.RFC3339, g.ScheduleOverrideUntil); oerr == nil && ot.After(now) {
						schedLines = append(schedLines, fmt.Sprintf(`<div class="sched-row"><span>🌙 <strong>%s</strong></span><span class="badge badge-ok live-cd" data-exp-unix="%d">Ausnahme bis %s</span></div>`,
							html.EscapeString(g.Name), ot.Unix(), html.EscapeString(ot.Local().Format("15:04"))))
						continue
					}
				}
				if g.Schedule == nil || !g.Schedule.Enabled {
					continue
				}
				if g.Schedule.IsActiveAt(now) {
					schedLines = append(schedLines, fmt.Sprintf(`<div class="sched-row"><span>🌙 <strong>%s</strong></span><span class="badge badge-warn">Regeln aktiv (%s – %s Uhr)</span></div>`,
						html.EscapeString(g.Name), html.EscapeString(g.Schedule.StartTime), html.EscapeString(g.Schedule.EndTime)))
				} else {
					schedLines = append(schedLines, fmt.Sprintf(`<div class="sched-row"><span>☀️ <strong>%s</strong></span><span class="badge badge-ok">Gerade frei (Sperre %s – %s Uhr)</span></div>`,
						html.EscapeString(g.Name), html.EscapeString(g.Schedule.StartTime), html.EscapeString(g.Schedule.EndTime)))
				}
			}
			if len(schedLines) > 0 {
				portalSections.WriteString(`<section class="card sched-card"><h2>Zeitplan</h2><div class="list">` + strings.Join(schedLines, "") + `</div></section>`)
			}
		}

		// Highlight banner: "Gerade eben blockiert" when something was blocked within the last 120 seconds.
		if isPortalMode && len(recentBlocked) > 0 && recentBlocked[0].AgeSec <= 120 {
			jb := recentBlocked[0]
			plMap := map[string]any{
				"kind":   "domain_allow",
				"domain": jb.Domain,
			}
			if targetMACPayload != "" {
				plMap["target_mac"] = targetMACPayload
			}
			pl, _ := json.Marshal(plMap)
			jbBtnCls := "btn-primary unlock-btn"
			if isAdmin {
				jbBtnCls = "btn-ok unlock-btn"
			}
			fmt.Fprintf(&portalSections, `<section class="card just-blocked">
<div class="jb-badge">Gerade blockiert · %s</div>
<div class="dom" style="margin:8px 0 6px">%s</div>
<p class="muted" style="margin:0 0 8px">%s</p>
<button type="button" class="%s" data-label-kind="allow-long" data-payload="%s">%s</button>
<div class="row-msg"></div>
</section>`,
				html.EscapeString(jb.Ago),
				html.EscapeString(jb.Domain),
				html.EscapeString(jb.Reason),
				jbBtnCls,
				html.EscapeString(string(pl)),
				btnAllowLongLabel,
			)
		}

		// Active temporary allows pinned at top with live countdown.
		if isPortalMode {
			activeAllows := activeTempAllowsForTarget(cfg.TempAllows, activeTarget, now)
			if len(activeAllows) > 0 {
				portalSections.WriteString(`<section class="card active-allows"><h2>Aktive Freigaben</h2><div class="list">`)
				for _, al := range activeAllows {
					exp, ok := al.ExpiryTime()
					if !ok {
						continue
					}
					domLabel := al.Domain
					if domLabel == "*" {
						domLabel = "Komplett-Freigabe (*)"
					}
					fmt.Fprintf(&portalSections, `<div class="item item-active">
  <div class="item-top">
    <span class="item-dom">%s</span>
    <span class="badge badge-ok live-cd" data-exp-unix="%d">bis %s</span>
  </div>
</div>`, html.EscapeString(domLabel), exp.Unix(), html.EscapeString(exp.Local().Format("15:04")))
				}
				portalSections.WriteString(`</div></section>`)
			}
		}

		// Controls card: Device selector (when > 1 allowed target) + Duration selector
		if len(portalTargets) > 1 {
			portalSections.WriteString(`<section class="card"><h2>Für welches Gerät?</h2><div class="pill-row">`)
			for _, t := range portalTargets {
				isActive := (t.IsSelf && activeTarget.IsSelf) || (!t.IsSelf && !activeTarget.IsSelf && strings.EqualFold(t.MAC, activeTarget.MAC))
				href := "/blocked"
				params := url.Values{}
				if !isPortalMode && domainNorm != "" {
					params.Set("domain", domainNorm)
				}
				if !t.IsSelf && t.MAC != "" {
					params.Set("device", t.MAC)
				}
				if enc := params.Encode(); enc != "" {
					href += "?" + enc
				}
				label := t.Name
				if t.IsSelf {
					label = "Dieses Gerät (" + t.Name + ")"
				}
				cls := "pill-link"
				if isActive {
					cls += " active"
				}
				fmt.Fprintf(&portalSections, `<a class="%s" href="%s">%s</a>`, cls, html.EscapeString(href), html.EscapeString(label))
			}
			portalSections.WriteString(`</div></section>`)
		}

		durTitle := "Gewünschte Dauer für Anfragen"
		if isAdmin {
			durTitle = "Dauer für Direkt-Freigaben"
		}
		fmt.Fprintf(&portalSections, `<section class="card"><h2>%s</h2><div class="pill-row" id="durationPills">`, durTitle)
		for _, mins := range []int{15, 30, 60, 120} {
			activeCls := ""
			if mins == 15 {
				activeCls = " active"
			}
			fmt.Fprintf(&portalSections, `<button type="button" class="pill-btn%s" data-duration-mins="%d">%s</button>`, activeCls, mins, formatDurationDE(mins))
		}
		portalSections.WriteString(`</div></section>`)

		// 1-Click Reason chips + optional free text (non-admin mode)
		if !isAdmin {
			portalSections.WriteString(`<section class="card"><h2>Kurze Begründung (optional)</h2><div class="pill-row" id="reasonChips"><button type="button" class="pill-btn reason-chip" data-reason="Hausaufgaben">📚 Hausaufgaben</button><button type="button" class="pill-btn reason-chip" data-reason="Schule">🏫 Schule</button><button type="button" class="pill-btn reason-chip" data-reason="Kurz ein Video">🎬 Kurz ein Video</button><button type="button" class="pill-btn reason-chip" data-reason="Spielen">🎮 Spielen</button></div><input type="text" id="reasonInput" class="reason-input" maxlength="100" placeholder="Oder eigener Grund (steht dann in der Anfrage)…"></section>`)
		}

		smBtnCls := "btn-sm unlock-btn"
		primaryBtnCls := "btn-primary"
		if isAdmin {
			smBtnCls = "btn-sm btn-sm-ok unlock-btn"
			primaryBtnCls = "btn-ok"
		}

		// Section 1: Blocked Services as responsive visual tiles
		if len(targetBlockedServices) > 0 {
			portalSections.WriteString(`<section class="card"><h2>Gesperrte Dienste</h2><div class="svc-grid">`)
			for _, svc := range targetBlockedServices {
				expTime, isAllowed := serviceAllowedUntilForTarget(cfg.TempAllows, svc, activeTarget, now)
				statusHTML := `<span class="badge badge-danger">Gesperrt</span>`
				if isAllowed {
					statusHTML = fmt.Sprintf(`<span class="badge badge-ok live-cd" data-exp-unix="%d">Frei bis %s</span>`, expTime.Unix(), html.EscapeString(expTime.Local().Format("15:04")))
				}
				plMap := map[string]any{
					"kind":       "service_allow",
					"service_id": svc.ID,
				}
				if targetMACPayload != "" {
					plMap["target_mac"] = targetMACPayload
				}
				pl, _ := json.Marshal(plMap)
				fmt.Fprintf(&portalSections, `<div class="item svc-tile">
  <div class="svc-head">
    <span class="svc-icon">%s</span>
    <div class="svc-meta"><strong>%s</strong><span class="muted">%s</span></div>
  </div>
  <div class="svc-status">%s</div>
  <button type="button" class="%s svc-btn" data-label-kind="allow" data-payload="%s">%s</button>
  <div class="row-msg"></div>
</div>`,
					serviceTileIcon(svc.ID),
					html.EscapeString(svc.Name),
					html.EscapeString(svc.Category),
					statusHTML,
					smBtnCls,
					html.EscapeString(string(pl)),
					btnAllowLabel,
				)
			}
			portalSections.WriteString(`</div></section>`)
		}

		// Section 2: Active time budgets for the selected target's group(s)
		if isPortalMode || len(targetBudgets) > 0 {
			portalSections.WriteString(`<section class="card"><h2>Zeitkontingente</h2>`)
			if len(targetBudgets) == 0 {
				portalSections.WriteString(`<p class="empty">Für dieses Gerät sind keine aktiven Zeitbudgets eingerichtet.</p>`)
			} else {
				portalSections.WriteString(`<div class="list">`)
				for _, b := range targetBudgets {
					pct := b.PercentUsed
					if pct < 0 {
						pct = 0
					}
					if pct > 100 {
						pct = 100
					}
					fillClass := "ok"
					statusBadge := fmt.Sprintf(`<span class="badge badge-ok">%d Min. übrig</span>`, b.RemainingMinutes)
					if b.Exhausted || pct >= 100 {
						fillClass = "danger"
						statusBadge = `<span class="badge badge-danger">Aufgebraucht</span>`
					} else if pct >= 75 {
						fillClass = "warn"
						statusBadge = fmt.Sprintf(`<span class="badge badge-warn">%d Min. übrig</span>`, b.RemainingMinutes)
					} else if b.ActiveSession {
						statusBadge = `<span class="badge badge-ok">Läuft</span>`
					}
					bonusBadge := ""
					if b.BonusMinutes > 0 {
						bonusBadge = fmt.Sprintf(` <span class="badge badge-ok">+%dm Bonus</span>`, b.BonusMinutes)
					}
					var periodParts []string
					if b.DailyMinutes > 0 {
						dLimit := b.DailyMinutes + b.BonusMinutes
						dUsed := b.UsedMinutes
						if b.ActivePeriod == "week" || b.ActivePeriod == "month" {
							periodParts = append(periodParts, fmt.Sprintf("Tag: Limit %dm", dLimit))
						} else {
							periodParts = append(periodParts, fmt.Sprintf("Tag: %d/%dm", dUsed, dLimit))
						}
					}
					if b.WeeklyMinutes > 0 {
						periodParts = append(periodParts, fmt.Sprintf("Woche: %d/%dm (noch %dm)", b.WeekUsedMinutes, b.WeekLimitMinutes, b.WeekRemainingMinutes))
					}
					if b.MonthlyMinutes > 0 {
						periodParts = append(periodParts, fmt.Sprintf("Monat: %d/%dm (noch %dm)", b.MonthUsedMinutes, b.MonthLimitMinutes, b.MonthRemainingMinutes))
					}
					periodInfoHTML := ""
					if b.WeeklyMinutes > 0 || b.MonthlyMinutes > 0 {
						periodInfoHTML = fmt.Sprintf(`<div class="muted" style="font-size:12px;margin-top:4px">%s</div>`, html.EscapeString(strings.Join(periodParts, " · ")))
					}
					plMap := map[string]any{
						"kind":      "budget_bonus",
						"group_id":  b.GroupID,
						"budget_id": b.BudgetID,
					}
					if targetMACPayload != "" {
						plMap["target_mac"] = targetMACPayload
					}
					pl, _ := json.Marshal(plMap)
					fmt.Fprintf(&portalSections, `<div class="item">
  <div class="item-top">
    <strong>%s</strong> %s%s
    <span class="item-num">%d / %d Min.</span>
  </div>
  <div class="bar"><div class="bar-fill %s" style="width:%.1f%%"></div></div>%s
  <div class="item-bottom">
    <span class="muted">Gruppe „%s“</span>
    <button type="button" class="%s" data-label-kind="budget" data-payload="%s">%s</button>
  </div>
  <div class="row-msg"></div>
</div>`,
						html.EscapeString(b.Name),
						statusBadge,
						bonusBadge,
						b.UsedMinutes,
						b.LimitMinutes,
						fillClass,
						pct,
						periodInfoHTML,
						html.EscapeString(b.GroupName),
						smBtnCls,
						html.EscapeString(string(pl)),
						btnBudgetLabel,
					)
				}
				portalSections.WriteString(`</div>`)
			}
			portalSections.WriteString(`</section>`)
		}

		// Section 3: Recently blocked domains for the selected target (last 5 minutes)
		if isPortalMode || len(recentBlocked) > 0 {
			portalSections.WriteString(`<section class="card"><h2>Zuletzt blockiert (letzte 5 Min.)</h2>`)
			if len(recentBlocked) == 0 {
				portalSections.WriteString(`<p class="empty">In den letzten 5 Minuten wurde für dieses Gerät nichts blockiert.</p>`)
			} else {
				portalSections.WriteString(`<div class="list">`)
				for _, item := range recentBlocked {
					plMap := map[string]any{
						"kind":   "domain_allow",
						"domain": item.Domain,
					}
					if targetMACPayload != "" {
						plMap["target_mac"] = targetMACPayload
					}
					pl, _ := json.Marshal(plMap)
					fmt.Fprintf(&portalSections, `<div class="item">
  <div class="item-top">
    <span class="item-dom">%s</span>
    <span class="muted item-ago">%s</span>
  </div>
  <div class="item-bottom">
    <span class="muted">%s</span>
    <button type="button" class="%s" data-label-kind="allow" data-payload="%s">%s</button>
  </div>
  <div class="row-msg"></div>
</div>`,
						html.EscapeString(item.Domain),
						html.EscapeString(item.Ago),
						html.EscapeString(item.Reason),
						smBtnCls,
						html.EscapeString(string(pl)),
						btnAllowLabel,
					)
				}
				portalSections.WriteString(`</div>`)
			}
			portalSections.WriteString(`</section>`)
		}

		// Section 4: Medienzeit-Sparkonto + Time voucher redeem + Manual domain unlock request (shown on portal mode)
		if isPortalMode {
			if len(activeTarget.GroupIDs) > 0 {
				for _, g := range cfg.Groups {
					if !containsStringFold(activeTarget.GroupIDs, g.ID) || (g.BankMinutes <= 0 && len(g.BankHistory) == 0) {
						continue
					}
					var targetOpts strings.Builder
					for _, b := range g.TimeBudgets {
						fmt.Fprintf(&targetOpts, `<option value="b:%s">Budget: %s</option>`, html.EscapeString(b.ID), html.EscapeString(b.Name))
					}
					for _, sid := range g.BlockedServices {
						if svc, ok := devices.ServiceByID(sid); ok {
							fmt.Fprintf(&targetOpts, `<option value="s:%s">Dienst: %s</option>`, html.EscapeString(svc.ID), html.EscapeString(svc.Name))
						}
					}
					selHTML := ""
					if targetOpts.Len() > 0 && g.BankMinutes >= 5 {
						selHTML = fmt.Sprintf(`<select class="bank-target" style="padding:8px 10px;border-radius:10px;border:1px solid var(--border);background:var(--sub);color:var(--text);font-size:13px;width:100%%;margin-bottom:8px">%s</select>`, targetOpts.String())
					}
					var btns strings.Builder
					for _, bm := range []int{15, 30, 60} {
						if g.BankMinutes >= bm {
							fmt.Fprintf(&btns, `<button type="button" class="btn-sm btn-sm-ok bank-redeem-btn" data-group-id="%s" data-minutes="%d" data-target-mac="%s">%d Min. einlösen</button>`,
								html.EscapeString(g.ID), bm, html.EscapeString(targetMACPayload), bm)
						}
					}
					if btns.Len() == 0 && g.BankMinutes >= 5 {
						fmt.Fprintf(&btns, `<button type="button" class="btn-sm btn-sm-ok bank-redeem-btn" data-group-id="%s" data-minutes="%d" data-target-mac="%s">%d Min. einlösen</button>`,
							html.EscapeString(g.ID), g.BankMinutes, html.EscapeString(targetMACPayload), g.BankMinutes)
					}
					histHTML := ""
					if len(g.BankHistory) > 0 {
						var hb strings.Builder
						shown := 0
						for i := len(g.BankHistory) - 1; i >= 0 && shown < 8; i-- {
							tx := g.BankHistory[i]
							tsFmt := ""
							if t, terr := time.Parse(time.RFC3339, tx.Timestamp); terr == nil {
								tsFmt = t.Local().Format("02.01. 15:04")
							}
							sign := fmt.Sprintf("+%dm", tx.DeltaMinutes)
							color := "#10b981"
							if tx.DeltaMinutes < 0 {
								sign = fmt.Sprintf("%dm", tx.DeltaMinutes)
								color = "#f43f5e"
							}
							actor := ""
							if tx.Actor != "" {
								actor = " · " + html.EscapeString(tx.Actor)
							}
							fmt.Fprintf(&hb, `<div style="display:flex;justify-content:space-between;gap:8px;padding:4px 0;border-bottom:1px solid rgba(148,163,184,.18);font-size:12px"><span><strong style="color:%s">%s</strong> %s%s</span><span class="muted" style="white-space:nowrap">%s</span></div>`,
								color, sign, html.EscapeString(tx.Reason), actor, html.EscapeString(tsFmt))
							shown++
						}
						histHTML = fmt.Sprintf(`<details style="margin-top:10px"><summary class="muted" style="cursor:pointer;font-size:12.5px">📜 Kontoauszug (letzte Buchungen)</summary><div style="margin-top:6px">%s</div></details>`, hb.String())
					}
					fmt.Fprintf(&portalSections, `<section class="card bank-card" style="border-color:rgba(16,185,129,.45)">
<h2>🏦 Medienzeit-Sparkonto · %s</h2>
<p class="sub" style="margin:0 0 10px">Guthaben: <span class="badge badge-ok">%d Min.</span></p>
%s
<div class="pill-row">%s</div>
<div class="row-msg"></div>%s
</section>`, html.EscapeString(g.Name), g.BankMinutes, selHTML, btns.String(), histHTML)
				}

				// Section 4b: Aufgaben fürs Sparkonto (Chores for Media Time)
				if len(cfg.ChoreTasks) > 0 {
					todayStr := now.Format("2006-01-02")
					var choreItems strings.Builder
					primaryGID := activeTarget.GroupIDs[0]
					for _, task := range cfg.ChoreTasks {
						if !task.Enabled {
							continue
						}
						taskGID := primaryGID
						if task.GroupID != "" {
							if !containsStringFold(activeTarget.GroupIDs, task.GroupID) {
								continue
							}
							taskGID = task.GroupID
						}
						pendingToday, approvedToday := 0, 0
						for _, cl := range cfg.ChoreClaims {
							if cl.TaskID != task.ID || cl.GroupID != taskGID {
								continue
							}
							if ts, perr := time.Parse(time.RFC3339, cl.CreatedAt); perr != nil || ts.In(now.Location()).Format("2006-01-02") != todayStr {
								continue
							}
							if cl.Status == "pending" {
								pendingToday++
							} else if cl.Status == "approved" {
								approvedToday++
							}
						}
						maxPerDay := task.MaxPerDay
						if maxPerDay < 1 {
							maxPerDay = 1
						}
						var actionHTML string
						if approvedToday+pendingToday >= maxPerDay {
							if pendingToday > 0 {
								actionHTML = `<span class="badge badge-warn">⏳ Wartet auf Eltern…</span>`
							} else {
								actionHTML = `<span class="badge badge-ok">✓ Heute bestätigt</span>`
							}
						} else {
							actionHTML = fmt.Sprintf(`<button type="button" class="btn-sm btn-sm-ok chore-claim-btn" data-task-id="%s" data-group-id="%s" data-target-mac="%s">✓ Erledigt! (+%dm)</button>`,
								html.EscapeString(task.ID), html.EscapeString(taskGID), html.EscapeString(targetMACPayload), task.Minutes)
						}
						icon := task.Icon
						if icon == "" {
							icon = "⭐"
						}
						fmt.Fprintf(&choreItems, `<div class="item">
  <div class="item-top">
    <strong>%s %s</strong>
    <span class="badge badge-ok">+%d Min.</span>
  </div>
  <div class="item-bottom">
    <span class="muted">Fürs Medienzeit-Sparkonto</span>
    %s
  </div>
  <div class="row-msg"></div>
</div>`, html.EscapeString(icon), html.EscapeString(task.Title), task.Minutes, actionHTML)
					}
					if choreItems.Len() > 0 {
						fmt.Fprintf(&portalSections, `<section class="card chore-card" style="border-color:rgba(245,158,11,.45)">
<h2>⭐ Aufgaben fürs Sparkonto</h2>
<div class="list">%s</div>
</section>`, choreItems.String())
					}
				}
			}

			prefillVoucher := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("voucher")))
			voucherInfoHTML := ""
			voucherBtnLabel := "Einlösen"
			voucherMinsAttr := ""
			if prefillVoucher != "" {
				for _, v := range cfg.Vouchers {
					if !strings.EqualFold(v.Code, prefillVoucher) || v.UsedAt != "" {
						continue
					}
					if strings.TrimSpace(v.ExpiresAt) != "" {
						if exp, err := time.Parse(time.RFC3339, v.ExpiresAt); err == nil && now.After(exp) {
							continue
						}
					}
					durLbl := formatDurationDE(v.Minutes)
					vLabel := strings.TrimSpace(v.Label)
					if vLabel == "" {
						vLabel = fmt.Sprintf("+%s Freigabe", durLbl)
					}
					voucherInfoHTML = fmt.Sprintf(`<div class="badge badge-ok" style="margin-bottom:8px">Gutschein erkannt: %s (+%s)</div>`, html.EscapeString(vLabel), html.EscapeString(durLbl))
					voucherBtnLabel = fmt.Sprintf("✓ +%s einlösen", durLbl)
					voucherMinsAttr = fmt.Sprintf(` data-voucher-minutes="%d"`, v.Minutes)
					break
				}
			}
			portalSections.WriteString(fmt.Sprintf(`<section class="card voucher-card" id="voucherCard"%s>
<h2>🎟️ Zeit-Gutschein einlösen</h2>
%s
<form id="voucherForm" class="voucher-form" data-target-mac="%s">
  <input type="text" id="voucherCodeInput" value="%s" placeholder="z. B. BONUS-4821" autocomplete="off" autocapitalize="characters" required>
  <button type="submit" class="btn-sm btn-sm-ok">%s</button>
</form>
<div class="row-msg" id="voucherMsg"></div>
</section>`, voucherMinsAttr, voucherInfoHTML, html.EscapeString(targetMACPayload), html.EscapeString(prefillVoucher), html.EscapeString(voucherBtnLabel)))

			manualTitle := "Andere Domain anfragen"
			if isAdmin {
				manualTitle = "Andere Domain direkt freischalten"
			}
			portalSections.WriteString(fmt.Sprintf(`<section class="card">
<h2>%s</h2>
<form id="manualReqForm" class="manual-form" data-target-mac="%s">
  <input type="text" id="manualDomainInput" placeholder="z. B. youtube.com oder beispiel.de" autocomplete="off" autocapitalize="none" required>
  <button type="submit" class="%s" data-label-kind="allow">%s</button>
</form>
<div class="row-msg" id="manualReqMsg"></div>
</section>`, manualTitle, html.EscapeString(targetMACPayload), primaryBtnCls, btnAllowLabel))
		}
	} else if isPortalMode {
		portalSections.WriteString(`<section class="card">
<p class="empty">Aus Datenschutzgründen werden Gerätedetails, Zeitbudgets und zuletzt blockierte Domains nur im lokalen Heimnetzwerk oder nach Admin-Login angezeigt.</p>
</section>`)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", blockPageCSP)

	defaultTheme := "dark"
	if cfg.BlockPageTheme == "light" {
		defaultTheme = "light"
	}

	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de" data-theme="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="theme-color" content="#0f172a">
<link rel="manifest" href="/blocked.webmanifest">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>%s — LocalDNS</title>
<style>
:root{--bg:#0b101b;--card:#151e30;--sub:#0d1422;--border:#24324c;--text:#e6edf7;--muted:#8fa3bf;--heading:#cbd5e1;--pill-border:#334155;--shadow:0 16px 40px rgba(0,0,0,.35)}
html[data-theme="light"]{--bg:#f1f5f9;--card:#ffffff;--sub:#f8fafc;--border:#cbd5e1;--text:#0f172a;--muted:#475569;--heading:#1e293b;--pill-border:#94a3b8;--shadow:0 12px 28px rgba(15,23,42,.08)}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,sans-serif;padding:18px 14px;display:flex;justify-content:center;align-items:flex-start;transition:background .2s,color .2s}
.wrap{width:100%%;max-width:580px;display:flex;flex-direction:column;gap:14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:18px 20px;box-shadow:var(--shadow)}
.just-blocked{border-color:rgba(244,63,94,.55);background:linear-gradient(135deg,rgba(244,63,94,.12),var(--card))}
.timeout-banner{border-color:rgba(245,158,11,.6);background:linear-gradient(135deg,rgba(245,158,11,.15),var(--card))}
.active-allows{border-color:rgba(16,185,129,.45)}
.hidden{display:none!important}
.pin-bar{margin-top:12px;padding-top:12px;border-top:1px solid var(--border)}
.pin-bar input{width:140px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--sub);color:var(--text);font-size:16px;letter-spacing:4px;text-align:center}
.sched-row{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:13px}
.voucher-form{display:flex;gap:8px;align-items:center}
.voucher-form input{flex:1;min-width:0;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--sub);color:var(--text);font-family:ui-monospace,monospace;font-size:14px;text-transform:uppercase}
.jb-badge{display:inline-block;font-size:11.5px;font-weight:700;color:#fb7185;text-transform:uppercase;letter-spacing:.04em}
h1{margin:0 0 6px;font-size:21px}
h2{margin:0 0 11px;font-size:14.5px;color:var(--heading);letter-spacing:.01em}
.accent-red{color:#f43f5e}.accent-amber{color:#f59e0b}.accent-green{color:#10b981}.accent-cyan{color:#0284c7}
html[data-theme="dark"] .accent-cyan{color:#38bdf8}
.head-row{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap}
.head-actions{display:flex;gap:8px;flex-wrap:wrap}
.sub,.meta,.hint,.empty{color:var(--muted);line-height:1.45;margin:6px 0;font-size:14px}
.hint{font-size:12.5px;margin-top:10px}
.empty{font-size:13px;font-style:italic}
.muted{color:var(--muted);font-size:12px}
.dom{font-family:ui-monospace,monospace;background:var(--sub);padding:10px 12px;border-radius:8px;word-break:break-all;margin:12px 0;border:1px solid var(--border)}
.budget-badge{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.4);color:#d97706;padding:10px 12px;border-radius:8px;margin:10px 0;font-size:13px}
html[data-theme="dark"] .budget-badge{color:#fbbf24}
.badges{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.badge{display:inline-block;font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px;font-variant-numeric:tabular-nums}
.badge-group{background:rgba(56,189,248,.14);color:#0284c7;border:1px solid rgba(56,189,248,.3)}
html[data-theme="dark"] .badge-group{color:#7dd3fc}
.badge-ok{background:rgba(16,185,129,.16);color:#059669}
html[data-theme="dark"] .badge-ok{color:#34d399}
.badge-warn{background:rgba(245,158,11,.18);color:#d97706}
html[data-theme="dark"] .badge-warn{color:#fbbf24}
.badge-danger{background:rgba(244,63,94,.16);color:#e11d48}
html[data-theme="dark"] .badge-danger{color:#fb7185}
.pill-row{display:flex;gap:8px;flex-wrap:wrap}
.pill-link,.pill-btn{display:inline-flex;align-items:center;padding:8px 13px;border-radius:999px;border:1px solid var(--pill-border);background:var(--sub);color:var(--heading);text-decoration:none;font-size:13px;font-weight:600;cursor:pointer;font-family:inherit}
.pill-link.active,.pill-btn.active{background:#38bdf8;border-color:#38bdf8;color:#06121e}
.reason-input{width:100%%;margin-top:10px;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--sub);color:var(--text);font-size:13.5px}
.svc-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px}
.svc-tile{gap:8px}
.svc-head{display:flex;align-items:center;gap:10px}
.svc-icon{font-size:24px;line-height:1}
.svc-meta{display:flex;flex-direction:column;min-width:0}
.svc-meta strong{font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.svc-btn{width:100%%;margin-top:auto}
.list{display:flex;flex-direction:column;gap:10px}
.item{background:var(--sub);border:1px solid var(--border);border-radius:12px;padding:11px 12px;display:flex;flex-direction:column;gap:7px}
.item-active{border-color:rgba(16,185,129,.45)}
.item-top{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.item-num{margin-left:auto;font-size:12.5px;font-variant-numeric:tabular-nums;color:var(--heading)}
.item-dom{font-family:ui-monospace,monospace;font-size:13px;font-weight:600;word-break:break-all;color:var(--text)}
.item-ago{margin-left:auto;white-space:nowrap}
.item-bottom{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.bar{height:7px;width:100%%;border-radius:999px;background:rgba(148,163,184,.25);overflow:hidden}
.bar-fill{height:100%%;border-radius:999px}
.bar-fill.ok{background:#10b981}.bar-fill.warn{background:#f59e0b}.bar-fill.danger{background:#ef4444}
button,.open-link{border:0;border-radius:10px;font-weight:700;cursor:pointer;font-family:inherit}
.btn-primary{width:100%%;margin-top:12px;padding:12px 16px;background:#38bdf8;color:#06121e;font-size:15px}
.btn-ok{width:100%%;margin-top:12px;padding:12px 16px;background:#10b981;color:#052e1e;font-size:15px}
.btn-sm{padding:8px 12px;background:#38bdf8;color:#06121e;font-size:12.5px;white-space:nowrap}
.btn-sm-ok{background:#10b981;color:#052e1e}
.btn-ghost,.btn-ghost-link{padding:8px 12px;background:transparent;color:var(--heading);border:1px solid var(--pill-border);font-size:12.5px;font-weight:600;border-radius:10px;text-decoration:none;display:inline-flex;align-items:center}
.open-link{display:inline-block;margin-left:8px;padding:4px 10px;background:#10b981;color:#052e1e;font-size:12px;text-decoration:none}
button:disabled{opacity:.65;cursor:default}
.manual-form{display:flex;flex-direction:column;gap:8px}
.manual-form input{width:100%%;padding:11px 12px;border-radius:10px;border:1px solid var(--border);background:var(--sub);color:var(--text);font-size:14px}
.manual-form .btn-primary,.manual-form .btn-ok{margin-top:2px}
.row-msg{font-size:12.5px;color:#059669;min-height:0;line-height:1.45}
html[data-theme="dark"] .row-msg{color:#34d399}
.row-msg:empty{display:none}
.row-msg.wait{color:#d97706}
html[data-theme="dark"] .row-msg.wait{color:#fbbf24}
.row-msg.err{color:#e11d48}
html[data-theme="dark"] .row-msg.err{color:#fb7185}
</style></head><body><main class="wrap">
%s
%s
</main>
<script>
const isAdminMode=%v;
let selectedMinutes=15;
let selectedReason="";
try{const saved=localStorage.getItem("bp_theme");if(saved==="light"||saved==="dark")document.documentElement.dataset.theme=saved;}catch(_){}
const themeBtn=document.getElementById("themeToggleBtn");
if(themeBtn){themeBtn.addEventListener("click",()=>{const next=document.documentElement.dataset.theme==="light"?"dark":"light";document.documentElement.dataset.theme=next;try{localStorage.setItem("bp_theme",next);}catch(_){}});}
const pinToggleBtn=document.getElementById("pinToggleBtn");
const pinBar=document.getElementById("parentPinBar");
const pinInp=document.getElementById("parentPinInput");
const pinClearBtn=document.getElementById("parentPinClearBtn");
if(pinToggleBtn&&pinBar){pinToggleBtn.addEventListener("click",()=>{pinBar.classList.toggle("hidden");if(!pinBar.classList.contains("hidden")&&pinInp)pinInp.focus();});}
if(pinClearBtn&&pinInp){pinClearBtn.addEventListener("click",()=>{pinInp.value="";});}
function fmtDur(m){return m===120?"2 Std.":(m+" Min.");}
function fmtRemaining(sec){if(sec<=0)return"Abgelaufen";const m=Math.floor(sec/60),s=sec%%60;return m+":"+String(s).padStart(2,"0")+" Min.";}
function tickCountdowns(){
  const now=Math.floor(Date.now()/1000);
  document.querySelectorAll("[data-exp-unix]").forEach((el)=>{
    const exp=parseInt(el.dataset.expUnix,10)||0;
    if(!exp)return;
    el.textContent="Noch "+fmtRemaining(exp-now);
  });
}
setInterval(tickCountdowns,1000);
tickCountdowns();
function refreshButtonLabels(){
  const d=fmtDur(selectedMinutes);
  document.querySelectorAll("[data-label-kind]").forEach((btn)=>{
    if(btn.disabled)return;
    const k=btn.dataset.labelKind;
    if(isAdminMode){
      if(k==="budget")btn.textContent="✓ +"+d+" gutschreiben";
      else if(k==="budget-long")btn.textContent="✓ +"+d+" direkt gutschreiben";
      else if(k==="allow-long")btn.textContent="✓ "+d+" direkt freischalten";
      else btn.textContent="✓ "+d+" freischalten";
    }else{
      if(k==="budget")btn.textContent="+"+d+" anfragen";
      else if(k==="budget-long")btn.textContent="+"+d+" Zeitbudget-Bonus anfragen";
      else if(k==="allow-long")btn.textContent=d+" Freigabe anfragen";
      else btn.textContent=d+" anfragen";
    }
  });
}
document.querySelectorAll("[data-duration-mins]").forEach((btn)=>{
  btn.addEventListener("click",()=>{
    selectedMinutes=parseInt(btn.dataset.durationMins,10)||15;
    document.querySelectorAll("[data-duration-mins]").forEach((b)=>b.classList.toggle("active",b===btn));
    refreshButtonLabels();
  });
});
const reasonInp=document.getElementById("reasonInput");
document.querySelectorAll(".reason-chip").forEach((chip)=>{
  chip.addEventListener("click",()=>{
    const r=chip.dataset.reason||"";
    const already=chip.classList.contains("active");
    document.querySelectorAll(".reason-chip").forEach((c)=>c.classList.remove("active"));
    if(already){selectedReason="";if(reasonInp)reasonInp.value="";}
    else{chip.classList.add("active");selectedReason=r;if(reasonInp)reasonInp.value=r;}
  });
});
if(reasonInp){reasonInp.addEventListener("input",()=>{selectedReason=reasonInp.value.trim();document.querySelectorAll(".reason-chip").forEach((c)=>c.classList.toggle("active",c.dataset.reason===selectedReason));});}
const refreshBtn=document.getElementById("portalRefreshBtn");
if(refreshBtn){refreshBtn.addEventListener("click",()=>location.reload());}
const reloadBtn=document.getElementById("reloadDomainBtn");
if(reloadBtn){reloadBtn.addEventListener("click",()=>{const d=reloadBtn.dataset.domain;if(d){location.href="https://"+d+"/";}else{location.reload();}});}
function pollApproval(reqId,domain,btn,msgEl){
  let tries=0;
  const iv=setInterval(async()=>{
    tries++;
    if(tries>200){clearInterval(iv);if(msgEl){msgEl.className="row-msg err";msgEl.textContent="Zeitüberschreitung beim Warten auf Freigabe.";}return;}
    try{
      const r=await fetch("/api/unlock/status?id="+encodeURIComponent(reqId));
      const st=await r.json();
      if(st.status==="approved"){
        clearInterval(iv);
        btn.textContent="✓ Freigegeben!";
        btn.style.background="#10b981";
        btn.style.color="#052e1e";
        if(msgEl){
          msgEl.className="row-msg";
          msgEl.textContent="Freigegeben! ";
          if(st.allowed_until){
            const cd=document.createElement("span");
            cd.dataset.expUnix=String(st.allowed_until);
            cd.className="badge badge-ok live-cd";
            msgEl.appendChild(cd);
            tickCountdowns();
          }
          const targetDom=st.domain||domain;
          if(targetDom){
            const a=document.createElement("a");
            a.className="open-link";
            a.href="https://"+targetDom+"/";
            a.textContent="Jetzt öffnen";
            msgEl.appendChild(a);
          }
        }
      }else if(st.status==="denied"){
        clearInterval(iv);
        btn.textContent="✕ Abgelehnt";
        btn.style.background="#f43f5e";
        btn.style.color="#ffffff";
        if(msgEl){
          msgEl.className="row-msg err";
          msgEl.textContent=st.reply?("Abgelehnt: "+st.reply):"Die Anfrage wurde abgelehnt.";
        }
      }else if(st.status==="expired"){
        clearInterval(iv);
      }
    }catch(_){}
  },3000);
}
async function sendUnlock(payload,btn,msgEl){
  btn.disabled=true;
  const origText=btn.textContent;
  const pinVal=pinInp?pinInp.value.trim():"";
  const usePin=!isAdminMode&&pinVal.length>=4;
  btn.textContent=(isAdminMode||usePin)?"Schalte frei…":"Sende…";
  if(msgEl){msgEl.className="row-msg";msgEl.textContent="";}
  const reqBody=Object.assign({},payload,{minutes:selectedMinutes});
  if(usePin)reqBody.pin=pinVal;
  const reasonVal=reasonInp?reasonInp.value.trim():selectedReason;
  if(!isAdminMode&&!usePin&&reasonVal)reqBody.reason=reasonVal;
  const url=isAdminMode?"/api/unlock/direct":(usePin?"/api/unlock/pin":"/api/unlock/request");
  const headers={"Content-Type":"application/json"};
  if(isAdminMode)headers["X-Requested-With"]="LocalDNS";
  try{
    const r=await fetch(url,{method:"POST",headers:headers,body:JSON.stringify(reqBody)});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||"Fehler");
    if(isAdminMode||usePin){
      btn.textContent="Freigeschaltet ✓";
      if(msgEl){msgEl.textContent=d.message||"Sofort freigeschaltet.";}
    }else{
      btn.textContent="⏳ Warte auf Freigabe…";
      if(msgEl){msgEl.className="row-msg wait";msgEl.textContent=d.message||"Anfrage gesendet — warte auf Freigabe…";}
      if(d.request_id)pollApproval(d.request_id,payload.domain||"",btn,msgEl);
    }
  }catch(e){
    btn.disabled=false;
    btn.textContent=origText;
    if(msgEl){msgEl.className="row-msg err";msgEl.textContent=e.message;}
  }
}
document.querySelectorAll(".bank-redeem-btn").forEach((btn)=>{
  btn.addEventListener("click",async()=>{
    const card=btn.closest(".bank-card");
    const msgEl=card?card.querySelector(".row-msg"):null;
    const sel=card?card.querySelector(".bank-target"):null;
    const payload={
      group_id:btn.dataset.groupId||"",
      minutes:parseInt(btn.dataset.minutes,10)||15,
    };
    const tmac=(btn.dataset.targetMac||"").trim();
    if(tmac)payload.target_mac=tmac;
    if(sel&&sel.value){
      if(sel.value.startsWith("b:"))payload.budget_id=sel.value.slice(2);
      else if(sel.value.startsWith("s:"))payload.service_id=sel.value.slice(2);
    }
    btn.disabled=true;
    if(msgEl){msgEl.className="row-msg";msgEl.textContent="Löse Guthaben ein…";}
    try{
      const r=await fetch("/api/bank/redeem",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
      const d=await r.json();
      if(!r.ok)throw new Error(d.error||"Fehler");
      if(msgEl){msgEl.textContent=d.message||"Eingelöst!";}
      setTimeout(()=>location.reload(),1500);
    }catch(e){
      btn.disabled=false;
      if(msgEl){msgEl.className="row-msg err";msgEl.textContent=e.message;}
    }
  });
});
document.querySelectorAll(".chore-claim-btn").forEach((btn)=>{
  btn.addEventListener("click",async()=>{
    const item=btn.closest(".item");
    const msgEl=item?item.querySelector(".row-msg"):null;
    const payload={
      task_id:btn.dataset.taskId||"",
      group_id:btn.dataset.groupId||"",
    };
    const tmac=(btn.dataset.targetMac||"").trim();
    if(tmac)payload.target_mac=tmac;
    btn.disabled=true;
    if(msgEl){msgEl.className="row-msg wait";msgEl.textContent="Sende Meldung an Eltern…";}
    try{
      const r=await fetch("/api/chores/claim",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
      const d=await r.json();
      if(!r.ok)throw new Error(d.error||"Fehler");
      btn.outerHTML='<span class="badge badge-warn">⏳ Wartet auf Eltern…</span>';
      if(msgEl){msgEl.className="row-msg wait";msgEl.textContent=d.message||"Gemeldet!";}
    }catch(e){
      btn.disabled=false;
      if(msgEl){msgEl.className="row-msg err";msgEl.textContent=e.message;}
    }
  });
});
const voucherForm=document.getElementById("voucherForm");
if(voucherForm){
  const vInpInit=document.getElementById("voucherCodeInput");
  if(vInpInit&&vInpInit.value.trim()){
    const vc=document.getElementById("voucherCard");
    if(vc){
      const vm=parseInt(vc.dataset.voucherMinutes||"0",10);
      if(vm>0){
        const matchPill=document.querySelector('[data-duration-mins="'+vm+'"]');
        if(matchPill){
          selectedMinutes=vm;
          document.querySelectorAll("[data-duration-mins]").forEach((b)=>b.classList.toggle("active",b===matchPill));
          refreshButtonLabels();
        }
      }
      vc.style.borderColor="#10b981";
      vc.scrollIntoView({behavior:"smooth",block:"center"});
    }
  }
  voucherForm.addEventListener("submit",async(ev)=>{
    ev.preventDefault();
    const inp=document.getElementById("voucherCodeInput");
    const msgEl=document.getElementById("voucherMsg");
    const btn=voucherForm.querySelector("button[type=submit]");
    const code=(inp?inp.value:"").trim();
    if(!code)return;
    if(btn)btn.disabled=true;
    if(msgEl){msgEl.className="row-msg";msgEl.textContent="Prüfe Gutschein…";}
    try{
      const pl={code:code};
      const tmac=(voucherForm.dataset.targetMac||"").trim();
      if(tmac)pl.target_mac=tmac;
      const r=await fetch("/api/vouchers/redeem",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(pl)});
      const d=await r.json();
      if(!r.ok)throw new Error(d.error||"Fehler");
      if(inp)inp.value="";
      if(msgEl){msgEl.textContent=d.message||"Gutschein eingelöst!";}
      setTimeout(()=>location.reload(),1500);
    }catch(e){
      if(msgEl){msgEl.className="row-msg err";msgEl.textContent=e.message;}
    }finally{
      if(btn)btn.disabled=false;
    }
  });
}
document.querySelectorAll(".unlock-btn").forEach((btn)=>{
  btn.addEventListener("click",()=>{
    const payload=JSON.parse(btn.dataset.payload||"{}");
    const container=btn.closest(".item,.card");
    const msgEl=container?container.querySelector(".row-msg"):null;
    sendUnlock(payload,btn,msgEl);
  });
});
const manualForm=document.getElementById("manualReqForm");
if(manualForm){
  manualForm.addEventListener("submit",(ev)=>{
    ev.preventDefault();
    const inp=document.getElementById("manualDomainInput");
    const btn=manualForm.querySelector("button[type=submit]");
    const msgEl=document.getElementById("manualReqMsg");
    const dom=(inp?inp.value:"").trim();
    if(!dom)return;
    const pl={kind:"domain_allow",domain:dom};
    const tmac=(manualForm.dataset.targetMac||"").trim();
    if(tmac)pl.target_mac=tmac;
    sendUnlock(pl,btn,msgEl);
  });
}
</script></body></html>`,
		defaultTheme,
		html.EscapeString(pageTitle),
		topCardHTML.String(),
		portalSections.String(),
		isAdmin,
	)
}

func (s *Server) handleDirectUnlock(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Direkt-Freigabe erfordert einen aktiven Admin-Login")
		return
	}

	var body struct {
		Kind      string `json:"kind"`
		Domain    string `json:"domain"`
		ServiceID string `json:"service_id"`
		GroupID   string `json:"group_id"`
		BudgetID  string `json:"budget_id"`
		TargetMAC string `json:"target_mac"`
		Reason    string `json:"reason"`
		Minutes   int    `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	userReason := strings.TrimSpace(body.Reason)
	if len([]rune(userReason)) > 120 {
		userReason = string([]rune(userReason)[:120])
	}
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "domain_allow"
	}
	minutes := body.Minutes
	if minutes <= 0 {
		minutes = 15
	}
	if minutes > 240 {
		minutes = 240
	}
	durLbl := formatDurationDE(minutes)
	clientIP := effectiveClientIP(r)
	targetMAC := strings.TrimSpace(body.TargetMAC)
	if targetMAC != "" {
		norm, err := config.NormalizeMAC(targetMAC)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige Ziel-MAC-Adresse")
			return
		}
		targetMAC = norm
	}

	formatCS := func(cs *cluster.InstantPushSummary) string {
		if cs == nil || cs.Role != config.ClusterRolePrimary {
			return ""
		}
		if cs.PushedFailed > 0 {
			return fmt.Sprintf(" · Cluster: %d OK, %d fehlgeschlagen", cs.PushedOK, cs.PushedFailed)
		}
		if cs.PushedOK > 0 {
			return fmt.Sprintf(" · Cluster: %d Secondary sofort synchronisiert", cs.PushedOK)
		}
		if cs.PullOnlyOnline > 0 {
			return fmt.Sprintf(" · %d Pull-Secondary folgt beim nächsten Sync", cs.PullOnlyOnline)
		}
		return ""
	}

	switch kind {
	case "budget_bonus":
		groupID := strings.TrimSpace(body.GroupID)
		budgetID := strings.TrimSpace(body.BudgetID)
		if groupID == "" || budgetID == "" {
			writeError(w, http.StatusBadRequest, "Gruppe oder Zeitbudget fehlt")
			return
		}
		lbl, cs, err := s.applyBudgetBonus(r.Context(), groupID, budgetID, minutes)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"kind":         kind,
			"minutes":      minutes,
			"cluster_sync": cs,
			"message":      fmt.Sprintf("+%s Bonus für %q gutgeschrieben%s", durLbl, lbl, formatCS(cs)),
		})
	case "service_allow":
		serviceID := strings.ToLower(strings.TrimSpace(body.ServiceID))
		if serviceID == "" {
			writeError(w, http.StatusBadRequest, "Dienst fehlt")
			return
		}
		svc, cs, err := s.applyServiceAllow(r.Context(), serviceID, targetMAC, clientIP, "Admin-Direktfreigabe", minutes)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"kind":         kind,
			"minutes":      minutes,
			"cluster_sync": cs,
			"message":      fmt.Sprintf("%s (%d Domains) für %s freigeschaltet%s", svc.Name, len(svc.Domains), durLbl, formatCS(cs)),
		})
	case "domain_allow":
		domain := config.NormalizeDomain(body.Domain)
		if domain == "" {
			writeError(w, http.StatusBadRequest, "Domain fehlt")
			return
		}
		cs := s.applyDomainAllow(r.Context(), domain, targetMAC, clientIP, "Admin-Direktfreigabe", minutes)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"kind":         kind,
			"minutes":      minutes,
			"cluster_sync": cs,
			"message":      fmt.Sprintf("%s für %s freigeschaltet%s", domain, durLbl, formatCS(cs)),
		})
	default:
		writeError(w, http.StatusBadRequest, "Ungültiger Anfrage-Typ")
	}
}

func (s *Server) handleRequestUnlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind      string `json:"kind"`
		Domain    string `json:"domain"`
		ServiceID string `json:"service_id"`
		GroupID   string `json:"group_id"`
		BudgetID  string `json:"budget_id"`
		TargetMAC string `json:"target_mac"`
		Reason    string `json:"reason"`
		Minutes   int    `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	userReason := strings.TrimSpace(body.Reason)
	if len([]rune(userReason)) > 120 {
		userReason = string([]rune(userReason)[:120])
	}
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "domain_allow"
	}
	if kind != "domain_allow" && kind != "service_allow" && kind != "budget_bonus" {
		writeError(w, http.StatusBadRequest, "Ungültiger Anfrage-Typ")
		return
	}

	minutes := body.Minutes
	if minutes <= 0 {
		minutes = 15
	}
	if minutes > 240 {
		minutes = 240
	}

	clientIP := effectiveClientIP(r)
	isPrivate := isEffectiveClientPrivate(r)
	rawTargetMAC := strings.TrimSpace(body.TargetMAC)

	var (
		activeTarget devices.PortalTarget
		targetMAC    string
		targetName   string
		requesterLbl = clientIP
	)
	if isPrivate && s.devices != nil {
		selfTarget, allowedTargets := s.devices.PortalTargetsForIP(clientIP)
		activeTarget = selfTarget
		if selfTarget.Name != "" && selfTarget.Name != clientIP {
			requesterLbl = fmt.Sprintf("%s (%s)", selfTarget.Name, clientIP)
		}
		if rawTargetMAC != "" {
			normMAC, err := config.NormalizeMAC(rawTargetMAC)
			if err != nil {
				writeError(w, http.StatusBadRequest, "Ungültige Ziel-MAC-Adresse")
				return
			}
			matched := false
			for _, t := range allowedTargets {
				if strings.EqualFold(t.MAC, normMAC) {
					activeTarget = t
					matched = true
					break
				}
			}
			if !matched {
				writeError(w, http.StatusForbidden, "Dieses Gerät darf über das Portal nicht angefragt werden")
				return
			}
			targetMAC = activeTarget.MAC
			targetName = activeTarget.Name
		} else if selfTarget.MAC != "" && kind == "service_allow" {
			targetMAC = selfTarget.MAC
			targetName = selfTarget.Name
		}
	} else if rawTargetMAC != "" {
		writeError(w, http.StatusForbidden, "Geräte-Auswahl ist nur im lokalen Heimnetzwerk erlaubt")
		return
	}

	domain := config.NormalizeDomain(body.Domain)
	if kind == "domain_allow" && domain == "" {
		writeError(w, http.StatusBadRequest, "Domain fehlt")
		return
	}

	serviceID := strings.ToLower(strings.TrimSpace(body.ServiceID))
	serviceName := ""
	if kind == "service_allow" {
		if serviceID == "" {
			writeError(w, http.StatusBadRequest, "Dienst fehlt")
			return
		}
		svc, ok := devices.ServiceByID(serviceID)
		if !ok {
			writeError(w, http.StatusNotFound, "Dienst nicht gefunden")
			return
		}
		serviceName = svc.Name
	}

	if !allowUnlockRequestRate(clientIP, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen — bitte kurz warten")
		return
	}

	groupID := strings.TrimSpace(body.GroupID)
	budgetID := strings.TrimSpace(body.BudgetID)
	budgetName := ""
	groupName := ""
	if kind == "budget_bonus" {
		if groupID == "" || budgetID == "" {
			writeError(w, http.StatusBadRequest, "Gruppe oder Zeitbudget fehlt")
			return
		}
		if (rawTargetMAC != "" || len(activeTarget.GroupIDs) > 0) && !containsStringFold(activeTarget.GroupIDs, groupID) {
			writeError(w, http.StatusForbidden, "Dieses Zeitbudget gehört nicht zum ausgewählten Gerät")
			return
		}
		found := false
		for _, g := range s.store.Snapshot().Groups {
			if g.ID != groupID {
				continue
			}
			for _, b := range g.TimeBudgets {
				if b.ID == budgetID {
					found = true
					budgetName = b.Name
					groupName = g.Name
					break
				}
			}
		}
		if !found {
			writeError(w, http.StatusNotFound, "Zeitbudget nicht gefunden")
			return
		}
	}

	nonceBytes := make([]byte, 12)
	_, _ = rand.Read(nonceBytes)
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	reqExp := time.Now().Add(10 * time.Minute)
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:       nonce,
		Kind:        kind,
		Domain:      domain,
		ClientIP:    clientIP,
		TargetMAC:   targetMAC,
		TargetName:  targetName,
		ServiceID:   serviceID,
		ServiceName: serviceName,
		GroupID:     groupID,
		BudgetID:    budgetID,
		BudgetName:  budgetName,
		Reason:      userReason,
		Minutes:     minutes,
		Exp:         reqExp.Unix(),
	})
	unlockMu.Lock()
	for k, st := range unlockPending {
		if time.Now().After(st.ExpiresAt) {
			delete(unlockPending, k)
		}
	}
	unlockPending[nonce] = unlockPendingState{
		ID:          nonce,
		Status:      "pending",
		Kind:        kind,
		Domain:      domain,
		Requester:   requesterLbl,
		ClientIP:    clientIP,
		TargetMAC:   targetMAC,
		TargetName:  targetName,
		ServiceID:   serviceID,
		ServiceName: serviceName,
		GroupID:     groupID,
		BudgetID:    budgetID,
		BudgetName:  budgetName,
		Reason:      userReason,
		Minutes:     minutes,
		CreatedAt:   time.Now().Unix(),
		ExpiresAt:   reqExp,
	}
	unlockMu.Unlock()

	base := strings.TrimRight(strings.TrimSpace(s.store.Snapshot().BlockPageURL), "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	approveURL := base + "/unlock/approve?token=" + url.QueryEscape(tok)
	durLbl := formatDurationDE(minutes)
	forDeviceLbl := requesterLbl
	if targetName != "" && !activeTarget.IsSelf {
		forDeviceLbl = fmt.Sprintf("%s (angefragt von %s)", targetName, requesterLbl)
	}
	reasonLine := ""
	if userReason != "" {
		reasonLine = fmt.Sprintf("\nBegründung: „%s“", userReason)
	}

	if s.notifier != nil {
		switch kind {
		case "budget_bonus":
			s.notifier.NotifyAsync(notify.Message{
				Event: notify.EventTest, // always deliver regardless of secondary event toggles
				Level: notify.LevelWarning,
				Title: fmt.Sprintf("Zeitbudget-Anfrage: %s (%s)", budgetName, groupName),
				Body:  fmt.Sprintf("%s bittet um +%s Bonus für %q (Gruppe %q).%s\n\n+%s gewähren: %s", requesterLbl, durLbl, budgetName, groupName, reasonLine, durLbl, approveURL),
			})
		case "service_allow":
			s.notifier.NotifyAsync(notify.Message{
				Event: notify.EventTest,
				Level: notify.LevelWarning,
				Title: fmt.Sprintf("Dienst-Anfrage: %s (%s)", serviceName, durLbl),
				Body:  fmt.Sprintf("%s — bitte um %s Freigabe für %s.%s\n\n%s freigeben: %s", forDeviceLbl, durLbl, serviceName, reasonLine, durLbl, approveURL),
			})
		default:
			s.notifier.NotifyAsync(notify.Message{
				Event: notify.EventTest,
				Level: notify.LevelWarning,
				Title: fmt.Sprintf("Freigabe-Anfrage: %s (%s)", domain, durLbl),
				Body:  fmt.Sprintf("%s — bitte um %s Freigabe für %s.%s\n\n%s freigeben: %s", forDeviceLbl, durLbl, domain, reasonLine, durLbl, approveURL),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"kind":       kind,
		"minutes":    minutes,
		"request_id": nonce,
		"message":    fmt.Sprintf("Anfrage (%s) wurde gesendet (Discord / ntfy / Telegram).", durLbl),
	})
}

// handleApproveUnlockPage serves GET /unlock/approve?token=... without consuming the token,
// preventing Discord/Telegram/iOS link-preview bots from accidentally approving or burning the link.
func formatAlreadyDecidedMessage(st unlockPendingState) string {
	verb := "Genehmigt"
	if st.Status == "denied" {
		verb = "Abgelehnt"
	}
	who := st.DecidedBy
	if who == "" {
		who = "einem Elternteil"
	}
	when := ""
	if st.DecidedAt > 0 {
		when = " um " + time.Unix(st.DecidedAt, 0).Local().Format("15:04") + " Uhr"
	}
	msg := fmt.Sprintf("Bereits erledigt: %s von %s%s.", verb, who, when)
	if st.Reply != "" {
		msg += fmt.Sprintf(" Antwort: „%s“", st.Reply)
	}
	return msg
}

func (s *Server) currentActorLabel(r *http.Request) string {
	if u, _, ok := s.auth.ValidateSessionWithRole(readSessionCookie(r)); ok && u != "" {
		return u
	}
	return "Eltern-Link"
}

func (s *Server) handleApproveUnlockPage(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	p, err := peekUnlockToken(tok, time.Now())
	if err != nil {
		// Friendly status if another parent already decided this request.
		if strings.Contains(err.Error(), "bereits verwendet") {
			parts := strings.Split(tok, ".")
			if len(parts) == 2 {
				if raw, derr := base64.RawURLEncoding.DecodeString(parts[0]); derr == nil {
					var peek unlockTokenPayload
					if json.Unmarshal(raw, &peek) == nil && peek.Nonce != "" {
						unlockMu.Lock()
						st, ok := unlockPending[peek.Nonce]
						unlockMu.Unlock()
						if ok && (st.Status == "approved" || st.Status == "denied") {
							w.Header().Set("Content-Type", "text/html; charset=utf-8")
							w.Header().Set("Cache-Control", "no-store")
							_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bereits erledigt</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px;width:100%%}h1{color:#38bdf8;margin-top:0}</style></head><body><div class="card"><h1>Bereits erledigt</h1><p>%s</p></div></body></html>`, html.EscapeString(formatAlreadyDecidedMessage(st)))
							return
						}
					}
				}
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Fehler</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px;width:100%%}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Link ungültig</h1><p>%s</p></div></body></html>`, html.EscapeString(err.Error()))
		return
	}

	minutes := p.Minutes
	if minutes <= 0 {
		minutes = 15
	}
	if minutes > 240 {
		minutes = 240
	}
	durLbl := formatDurationDE(minutes)
	targetLbl := p.ClientIP
	if p.TargetName != "" && p.TargetMAC != "" {
		targetLbl = fmt.Sprintf("%s (%s)", p.TargetName, p.TargetMAC)
	} else if p.TargetMAC != "" {
		targetLbl = p.TargetMAC
	}

	title := "Freigabe bestätigen"
	detail := fmt.Sprintf("Domain: <strong>%s</strong>", html.EscapeString(p.Domain))
	switch p.Kind {
	case "budget_bonus":
		lbl := p.BudgetName
		if lbl == "" {
			lbl = p.BudgetID
		}
		title = "Zeitbudget-Bonus bestätigen"
		detail = fmt.Sprintf("Zeitbudget: <strong>%s</strong> (+%s)", html.EscapeString(lbl), html.EscapeString(durLbl))
	case "service_allow":
		lbl := p.ServiceName
		if lbl == "" {
			lbl = p.ServiceID
		}
		title = "Dienst-Freigabe bestätigen"
		detail = fmt.Sprintf("Dienst: <strong>%s</strong>", html.EscapeString(lbl))
	}

	reasonHTML := ""
	if strings.TrimSpace(p.Reason) != "" {
		reasonHTML = fmt.Sprintf("<br>Begründung: <strong>„%s“</strong>", html.EscapeString(strings.TrimSpace(p.Reason)))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s — LocalDNS</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}
.card{background:#151e30;padding:28px;border-radius:16px;border:1px solid #24324c;max-width:460px;width:100%%;box-shadow:0 16px 40px rgba(0,0,0,.35)}
h1{margin:0 0 12px;font-size:21px;color:#38bdf8}
.box{background:#0d1422;border:1px solid #24324c;border-radius:10px;padding:12px 14px;line-height:1.6;margin:12px 0 18px;font-size:14.5px}
.muted{color:#8fa3bf;font-size:12.5px;margin:0 0 14px}
button{width:100%%;padding:13px 16px;border:0;border-radius:10px;background:#10b981;color:#052e1e;font-weight:700;font-size:16px;cursor:pointer}
</style></head><body><div class="card">
<h1>%s</h1>
<div class="box">%s<br>Dauer: <strong>%s</strong><br>Zielgerät: <code>%s</code>%s</div>
<p class="muted">Schutz vor Link-Vorschauen: Die Freigabe wird erst nach Klick auf den Button ausgelöst.</p>
<form method="POST" action="/unlock/approve">
  <input type="hidden" name="token" value="%s">
  <input type="hidden" name="action" value="approve">
  <button type="submit">&#10003; Jetzt genehmigen</button>
</form>
<hr style="border:0;border-top:1px solid #24324c;margin:18px 0">
<form method="POST" action="/unlock/approve">
  <input type="hidden" name="token" value="%s">
  <input type="hidden" name="action" value="deny">
  <p class="muted" style="margin-bottom:8px">Oder ablehnen (Antwort erscheint sofort auf dem Gerät):</p>
  <input type="text" name="reply" placeholder="z. B. Erst Hausaufgaben fertig" style="width:100%%;padding:10px 12px;border-radius:10px;border:1px solid #2b3b5a;background:#0d1422;color:#f1f5f9;font-size:14px;margin-bottom:8px">
  <button type="submit" style="background:#f43f5e;color:#fff">&#10005; Ablehnen</button>
</form>
</div></body></html>`,
		html.EscapeString(title),
		html.EscapeString(title),
		detail,
		html.EscapeString(durLbl),
		html.EscapeString(targetLbl),
		reasonHTML,
		html.EscapeString(tok),
		html.EscapeString(tok),
	)
}

func (s *Server) denyUnlockNonce(nonce, reply, decidedBy string) {
	now := time.Now()
	unlockMu.Lock()
	st := unlockPending[nonce]
	st.ID = nonce
	st.Status = "denied"
	st.Reply = strings.TrimSpace(reply)
	st.DecidedBy = decidedBy
	st.DecidedAt = now.Unix()
	st.ExpiresAt = now.Add(30 * time.Minute)
	unlockPending[nonce] = st
	unlockMu.Unlock()
}

func (s *Server) approveUnlockPayload(ctx context.Context, p unlockTokenPayload, decidedBy string) (string, error) {
	minutes := p.Minutes
	if minutes <= 0 {
		minutes = 15
	}
	if minutes > 240 {
		minutes = 240
	}
	markApproved := func(dom, svcName, budName string) {
		now := time.Now()
		unlockMu.Lock()
		st := unlockPending[p.Nonce]
		st.ID = p.Nonce
		st.Status = "approved"
		st.Kind = p.Kind
		st.Domain = dom
		st.ServiceName = svcName
		st.BudgetName = budName
		st.DecidedBy = decidedBy
		st.DecidedAt = now.Unix()
		st.AllowedUntil = now.Add(time.Duration(minutes) * time.Minute).Unix()
		st.ExpiresAt = now.Add(30 * time.Minute)
		unlockPending[p.Nonce] = st
		unlockMu.Unlock()
	}
	targetMAC := strings.TrimSpace(p.TargetMAC)
	targetLabel := p.ClientIP
	if targetMAC != "" {
		if p.TargetName != "" {
			targetLabel = fmt.Sprintf("%s (%s)", p.TargetName, targetMAC)
		} else {
			targetLabel = targetMAC
		}
	}
	switch p.Kind {
	case "budget_bonus":
		lbl, _, err := s.applyBudgetBonus(ctx, p.GroupID, p.BudgetID, minutes)
		if err != nil {
			return "", err
		}
		if lbl == "" {
			lbl = p.BudgetName
		}
		if lbl == "" {
			lbl = p.BudgetID
		}
		markApproved("", "", lbl)
		return fmt.Sprintf("Für %s wurden +%s für heute freigeschaltet.", lbl, formatDurationDE(minutes)), nil
	case "service_allow":
		svc, _, err := s.applyServiceAllow(ctx, p.ServiceID, targetMAC, p.ClientIP, "Portal Dienst-Freigabe", minutes)
		if err != nil {
			return "", err
		}
		markApproved("", svc.Name, "")
		return fmt.Sprintf("%s (%d Domains) wurde für %s auf %s freigegeben.", svc.Name, len(svc.Domains), formatDurationDE(minutes), targetLabel), nil
	default:
		s.applyDomainAllow(ctx, p.Domain, targetMAC, p.ClientIP, "Sperrseite Freigabe-Link", minutes)
		markApproved(p.Domain, "", "")
		return fmt.Sprintf("%s wurde für %s für %s freigegeben.", p.Domain, formatDurationDE(minutes), targetLabel), nil
	}
}

func (s *Server) handleApproveUnlock(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.FormValue("token"))
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	reply := strings.TrimSpace(r.FormValue("reply"))
	if len([]rune(reply)) > 160 {
		reply = string([]rune(reply)[:160])
	}
	p, err := verifyAndConsumeUnlockToken(tok, time.Now())
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Fehler</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Link ungültig</h1><p>%s</p></div></body></html>`, html.EscapeString(err.Error()))
		return
	}

	actor := s.currentActorLabel(r)
	if action == "deny" {
		s.denyUnlockNonce(p.Nonce, reply, actor)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		msg := "Die Anfrage wurde abgelehnt."
		if reply != "" {
			msg = fmt.Sprintf("Abgelehnt mit Nachricht: <strong>„%s“</strong>", html.EscapeString(reply))
		}
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Abgelehnt</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:460px}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Anfrage abgelehnt</h1><p>%s</p></div></body></html>`, msg)
		return
	}

	msg, err := s.approveUnlockPayload(r.Context(), p, actor)
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Fehler</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Fehler</h1><p>%s</p></div></body></html>`, html.EscapeString(err.Error()))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Freigegeben</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:460px}h1{color:#10b981;margin-top:0}</style></head><body><div class="card"><h1>Freigabe erteilt</h1><p>%s</p></div></body></html>`, html.EscapeString(msg))
}

func (s *Server) handleGetTLSRateLimit(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": s.tlsMgr.RateLimitStatus(),
	})
}
