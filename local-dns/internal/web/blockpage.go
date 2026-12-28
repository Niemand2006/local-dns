package web

import (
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

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/notify"
	"local-dns/internal/querylog"
)

const blockPageCSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"

type unlockTokenPayload struct {
	Nonce      string `json:"n"`
	Kind       string `json:"k,omitempty"` // "" / "domain_allow" or "budget_bonus"
	Domain     string `json:"d"`
	ClientIP   string `json:"ip"`
	GroupID    string `json:"g,omitempty"`
	BudgetID   string `json:"b,omitempty"`
	BudgetName string `json:"bn,omitempty"`
	Minutes    int    `json:"m"`
	Exp        int64  `json:"e"`
}

type recentBlockedItem struct {
	Domain string
	Reason string
	Ago    string
}

var (
	unlockMu     sync.Mutex
	unlockSecret []byte
	unlockUsed   = make(map[string]time.Time)
	unlockReqLog = make(map[string][]time.Time)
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

func verifyAndConsumeUnlockToken(tok string, now time.Time) (unlockTokenPayload, error) {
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
	unlockUsed[p.Nonce] = time.Unix(p.Exp, 0)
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
		out = append(out, recentBlockedItem{
			Domain: dom,
			Reason: reason,
			Ago:    formatRelativeAgo(now, e.Timestamp),
		})
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	s.renderBlockPage(w, r, domain, reason)
}

func (s *Server) renderBlockPage(w http.ResponseWriter, r *http.Request, rawDomain, explicitReason string) {
	clientIP := effectiveClientIP(r)
	isPrivate := isEffectiveClientPrivate(r)
	domainNorm := config.NormalizeDomain(rawDomain)
	isPortalMode := domainNorm == "" && strings.TrimSpace(rawDomain) == ""
	displayDomain := domainNorm
	if displayDomain == "" {
		displayDomain = strings.TrimSpace(rawDomain)
	}

	cfg := s.store.Snapshot()
	now := time.Now()

	// Privacy rule: only resolve LAN device identity, time budgets, and recent blocked queries for private LAN/loopback clients.
	var (
		clientIdent   devices.ClientIdentity
		clientBudgets []devices.BudgetStatus
		recentBlocked []recentBlockedItem
	)
	if isPrivate {
		if s.devices != nil {
			clientIdent, clientBudgets = s.devices.BudgetStatusesForIP(clientIP, now)
		}
		recentBlocked = s.recentBlockedForClient(clientIP, clientIdent.MAC, now, 5*time.Minute, 12)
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
			"domain":  domainNorm,
			"minutes": 15,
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
			actionHTML = fmt.Sprintf(`<button type="button" class="btn-primary unlock-btn" data-payload="%s">+15 Min. Zeitbudget-Bonus anfragen</button>`, html.EscapeString(string(payloadJSON)))
		} else if alreadyAllowed && explicitReason == "" {
			title = "Domain ist freigegeben"
			accentClass = "accent-green"
			actionHTML = fmt.Sprintf(`<button type="button" class="btn-ok" id="reloadDomainBtn" data-domain="%s">Seite neu laden</button>`, html.EscapeString(domainNorm))
		} else {
			payloadMap["kind"] = "domain_allow"
			payloadJSON, _ := json.Marshal(payloadMap)
			actionHTML = fmt.Sprintf(`<button type="button" class="btn-primary unlock-btn" data-payload="%s">15 Min. Freigabe anfragen</button>`, html.EscapeString(string(payloadJSON)))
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
		deviceLabel := clientIP
		if clientIdent.Name != "" {
			deviceLabel = fmt.Sprintf("%s (%s)", clientIdent.Name, clientIP)
		}
		var groupBadges strings.Builder
		for _, gn := range clientIdent.GroupNames {
			fmt.Fprintf(&groupBadges, `<span class="badge badge-group">%s</span>`, html.EscapeString(gn))
		}
		fmt.Fprintf(&topCardHTML, `<section class="card portal-head">
<div class="head-row">
  <div>
    <h1 class="accent-cyan">LocalDNS — Geräte-Portal</h1>
    <p class="sub">Gerät: <strong>%s</strong></p>
  </div>
  <button type="button" class="btn-ghost" id="portalRefreshBtn">Aktualisieren</button>
</div>
%s
<p class="hint">Hier kannst du für dieses Gerät direkt Zeitbudget-Bonusminuten oder temporäre Freigaben (auch für HTTPS-Seiten &amp; Apps) anfragen.</p>
</section>`,
			html.EscapeString(deviceLabel),
			func() string {
				if groupBadges.Len() == 0 {
					return ""
				}
				return `<div class="badges">` + groupBadges.String() + `</div>`
			}(),
		)
	}

	var portalSections strings.Builder
	if isPrivate {
		// Section 1: Active time budgets for this device's group(s)
		if isPortalMode || len(clientBudgets) > 0 {
			portalSections.WriteString(`<section class="card"><h2>Tageskontingente heute</h2>`)
			if len(clientBudgets) == 0 {
				portalSections.WriteString(`<p class="empty">Für dieses Gerät sind keine aktiven Zeitbudgets eingerichtet.</p>`)
			} else {
				portalSections.WriteString(`<div class="list">`)
				for _, b := range clientBudgets {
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
					pl, _ := json.Marshal(map[string]any{
						"kind":      "budget_bonus",
						"group_id":  b.GroupID,
						"budget_id": b.BudgetID,
						"minutes":   15,
					})
					fmt.Fprintf(&portalSections, `<div class="item">
  <div class="item-top">
    <strong>%s</strong> %s%s
    <span class="item-num">%d / %d Min.</span>
  </div>
  <div class="bar"><div class="bar-fill %s" style="width:%.1f%%"></div></div>
  <div class="item-bottom">
    <span class="muted">Gruppe „%s“</span>
    <button type="button" class="btn-sm unlock-btn" data-payload="%s">+15 Min. anfragen</button>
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
						html.EscapeString(b.GroupName),
						html.EscapeString(string(pl)),
					)
				}
				portalSections.WriteString(`</div>`)
			}
			portalSections.WriteString(`</section>`)
		}

		// Section 2: Recently blocked domains for this device (last 5 minutes)
		if isPortalMode || len(recentBlocked) > 0 {
			portalSections.WriteString(`<section class="card"><h2>Zuletzt blockiert (letzte 5 Min.)</h2>`)
			if len(recentBlocked) == 0 {
				portalSections.WriteString(`<p class="empty">In den letzten 5 Minuten wurde für dieses Gerät nichts blockiert.</p>`)
			} else {
				portalSections.WriteString(`<div class="list">`)
				for _, item := range recentBlocked {
					pl, _ := json.Marshal(map[string]any{
						"kind":    "domain_allow",
						"domain":  item.Domain,
						"minutes": 15,
					})
					fmt.Fprintf(&portalSections, `<div class="item">
  <div class="item-top">
    <span class="item-dom">%s</span>
    <span class="muted item-ago">%s</span>
  </div>
  <div class="item-bottom">
    <span class="muted">%s</span>
    <button type="button" class="btn-sm unlock-btn" data-payload="%s">15 Min. anfragen</button>
  </div>
  <div class="row-msg"></div>
</div>`,
						html.EscapeString(item.Domain),
						html.EscapeString(item.Ago),
						html.EscapeString(item.Reason),
						html.EscapeString(string(pl)),
					)
				}
				portalSections.WriteString(`</div>`)
			}
			portalSections.WriteString(`</section>`)
		}

		// Section 3: Manual domain unlock request (shown on portal mode)
		if isPortalMode {
			portalSections.WriteString(`<section class="card">
<h2>Andere Domain anfragen</h2>
<form id="manualReqForm" class="manual-form">
  <input type="text" id="manualDomainInput" placeholder="z. B. youtube.com oder beispiel.de" autocomplete="off" autocapitalize="none" required>
  <button type="submit" class="btn-primary">15 Min. anfragen</button>
</form>
<div class="row-msg" id="manualReqMsg"></div>
</section>`)
		}
	} else if isPortalMode {
		portalSections.WriteString(`<section class="card">
<p class="empty">Aus Datenschutzgründen werden Gerätedetails, Zeitbudgets und zuletzt blockierte Domains nur im lokalen Heimnetzwerk angezeigt.</p>
</section>`)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", blockPageCSP)

	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — LocalDNS</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:#0b101b;color:#e6edf7;font-family:system-ui,-apple-system,sans-serif;padding:18px 14px;display:flex;justify-content:center;align-items:flex-start}
.wrap{width:100%%;max-width:560px;display:flex;flex-direction:column;gap:14px}
.card{background:#151e30;border:1px solid #24324c;border-radius:16px;padding:20px 22px;box-shadow:0 16px 40px rgba(0,0,0,.35)}
h1{margin:0 0 6px;font-size:21px}
h2{margin:0 0 12px;font-size:15px;color:#cbd5e1;letter-spacing:.01em}
.accent-red{color:#f43f5e}.accent-amber{color:#fbbf24}.accent-green{color:#10b981}.accent-cyan{color:#38bdf8}
.head-row{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap}
.sub,.meta,.hint,.empty{color:#9aaac4;line-height:1.45;margin:6px 0;font-size:14px}
.hint{font-size:12.5px;margin-top:10px}
.empty{font-size:13px;font-style:italic}
.muted{color:#8fa3bf;font-size:12px}
.dom{font-family:ui-monospace,monospace;background:#0d1422;padding:10px 12px;border-radius:8px;word-break:break-all;margin:12px 0;border:1px solid #24324c}
.budget-badge{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.4);color:#fbbf24;padding:10px 12px;border-radius:8px;margin:10px 0;font-size:13px}
.badges{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.badge{display:inline-block;font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px}
.badge-group{background:rgba(56,189,248,.14);color:#7dd3fc;border:1px solid rgba(56,189,248,.3)}
.badge-ok{background:rgba(16,185,129,.14);color:#34d399}
.badge-warn{background:rgba(245,158,11,.16);color:#fbbf24}
.badge-danger{background:rgba(244,63,94,.16);color:#fb7185}
.list{display:flex;flex-direction:column;gap:10px}
.item{background:#0d1422;border:1px solid #24324c;border-radius:12px;padding:11px 12px;display:flex;flex-direction:column;gap:7px}
.item-top{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.item-num{margin-left:auto;font-size:12.5px;font-variant-numeric:tabular-nums;color:#cbd5e1}
.item-dom{font-family:ui-monospace,monospace;font-size:13px;font-weight:600;word-break:break-all;color:#f1f5f9}
.item-ago{margin-left:auto;white-space:nowrap}
.item-bottom{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.bar{height:6px;width:100%%;border-radius:999px;background:rgba(148,163,184,.2);overflow:hidden}
.bar-fill{height:100%%;border-radius:999px}
.bar-fill.ok{background:#10b981}.bar-fill.warn{background:#f59e0b}.bar-fill.danger{background:#ef4444}
button{border:0;border-radius:10px;font-weight:700;cursor:pointer;font-family:inherit}
.btn-primary{width:100%%;margin-top:12px;padding:12px 16px;background:#38bdf8;color:#06121e;font-size:15px}
.btn-ok{width:100%%;margin-top:12px;padding:12px 16px;background:#10b981;color:#052e1e;font-size:15px}
.btn-sm{padding:8px 12px;background:#38bdf8;color:#06121e;font-size:12.5px;white-space:nowrap}
.btn-ghost{padding:8px 12px;background:transparent;color:#cbd5e1;border:1px solid #334155;font-size:12.5px;font-weight:600}
button:disabled{opacity:.6;cursor:default}
.manual-form{display:flex;flex-direction:column;gap:8px}
.manual-form input{width:100%%;padding:11px 12px;border-radius:10px;border:1px solid #2b3b5a;background:#0d1422;color:#f1f5f9;font-size:14px}
.manual-form .btn-primary{margin-top:2px}
.row-msg{font-size:12.5px;color:#34d399;min-height:0}
.row-msg:empty{display:none}
.row-msg.err{color:#fb7185}
</style></head><body><main class="wrap">
%s
%s
</main>
<script>
const refreshBtn=document.getElementById("portalRefreshBtn");
if(refreshBtn){refreshBtn.addEventListener("click",()=>location.reload());}
const reloadBtn=document.getElementById("reloadDomainBtn");
if(reloadBtn){reloadBtn.addEventListener("click",()=>{const d=reloadBtn.dataset.domain;if(d){location.href="http://"+d+"/";}else{location.reload();}});}
async function sendUnlock(payload,btn,msgEl){
  btn.disabled=true;
  const origText=btn.textContent;
  btn.textContent="Sende…";
  if(msgEl){msgEl.className="row-msg";msgEl.textContent="";}
  try{
    const r=await fetch("/api/unlock/request",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||"Fehler");
    btn.textContent="Gesendet ✓";
    if(msgEl){msgEl.textContent=d.message||"Anfrage wurde gesendet.";}
  }catch(e){
    btn.disabled=false;
    btn.textContent=origText;
    if(msgEl){msgEl.className="row-msg err";msgEl.textContent=e.message;}
  }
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
    sendUnlock({kind:"domain_allow",domain:dom,minutes:15},btn,msgEl);
  });
}
</script></body></html>`,
		html.EscapeString(pageTitle),
		topCardHTML.String(),
		portalSections.String(),
	)
}

func (s *Server) handleRequestUnlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind     string `json:"kind"`
		Domain   string `json:"domain"`
		GroupID  string `json:"group_id"`
		BudgetID string `json:"budget_id"`
		Minutes  int    `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "domain_allow"
	}
	if kind != "domain_allow" && kind != "budget_bonus" {
		writeError(w, http.StatusBadRequest, "Ungültiger Anfrage-Typ")
		return
	}

	minutes := body.Minutes
	if minutes <= 0 {
		minutes = 15
	}
	if minutes > 60 {
		minutes = 60
	}

	domain := config.NormalizeDomain(body.Domain)
	if kind == "domain_allow" && domain == "" {
		writeError(w, http.StatusBadRequest, "Domain fehlt")
		return
	}

	clientIP := effectiveClientIP(r)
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
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:      base64.RawURLEncoding.EncodeToString(nonceBytes),
		Kind:       kind,
		Domain:     domain,
		ClientIP:   clientIP,
		GroupID:    groupID,
		BudgetID:   budgetID,
		BudgetName: budgetName,
		Minutes:    minutes,
		Exp:        time.Now().Add(10 * time.Minute).Unix(),
	})

	base := strings.TrimRight(strings.TrimSpace(s.store.Snapshot().BlockPageURL), "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	approveURL := base + "/unlock/approve?token=" + url.QueryEscape(tok)

	if s.notifier != nil {
		if kind == "budget_bonus" {
			s.notifier.NotifyAsync(notify.Message{
				Event: notify.EventTest, // always deliver regardless of secondary event toggles
				Level: notify.LevelWarning,
				Title: fmt.Sprintf("Zeitbudget-Anfrage: %s (%s)", budgetName, groupName),
				Body:  fmt.Sprintf("Gerät %s bittet um +%d Min. Bonus für das Zeitbudget %q (Gruppe %q).\n\n+%d Min. gewähren: %s", clientIP, minutes, budgetName, groupName, minutes, approveURL),
			})
		} else {
			s.notifier.NotifyAsync(notify.Message{
				Event: notify.EventTest, // always deliver regardless of secondary event toggles
				Level: notify.LevelWarning,
				Title: fmt.Sprintf("Freigabe-Anfrage: %s", domain),
				Body:  fmt.Sprintf("Gerät %s bittet um %d Min. Freigabe für %s.\n\n%d Min. freigeben: %s", clientIP, minutes, domain, minutes, approveURL),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"kind":    kind,
		"message": "Anfrage wurde gesendet (Discord / ntfy / Telegram).",
	})
}

func (s *Server) handleApproveUnlock(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	p, err := verifyAndConsumeUnlockToken(tok, time.Now())
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Fehler</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Link ungültig</h1><p>%s</p></div></body></html>`, html.EscapeString(err.Error()))
		return
	}

	if p.Kind == "budget_bonus" {
		today := time.Now().Format("2006-01-02")
		if err := s.store.Update(func(c *config.Config) error {
			for i := range c.Groups {
				if c.Groups[i].ID != p.GroupID {
					continue
				}
				for j := range c.Groups[i].TimeBudgets {
					b := &c.Groups[i].TimeBudgets[j]
					if b.ID != p.BudgetID {
						continue
					}
					if b.BonusDate != today {
						b.BonusDate = today
						b.BonusMinutes = 0
					}
					b.BonusMinutes += p.Minutes
					if b.BonusMinutes > 1440 {
						b.BonusMinutes = 1440
					}
					return nil
				}
			}
			return fmt.Errorf("Zeitbudget nicht gefunden")
		}); err != nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Fehler</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Fehler</h1><p>%s</p></div></body></html>`, html.EscapeString(err.Error()))
			return
		}
		if s.devices != nil {
			s.devices.Rebuild()
		}
		if s.dns != nil {
			s.dns.ClearCache()
		}
		s.syncPauseToCluster(r.Context())

		label := p.BudgetName
		if label == "" {
			label = p.BudgetID
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bonus gewährt</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:460px}h1{color:#10b981;margin-top:0}</style></head><body><div class="card"><h1>Bonusminuten gewährt</h1><p>Für <strong>%s</strong> wurden <strong>+%d Minuten</strong> für heute freigeschaltet.</p></div></body></html>`,
			html.EscapeString(label), p.Minutes)
		return
	}

	now := time.Now().UTC()
	rule := config.TempAllowRule{
		ID:        fmt.Sprintf("unlock-%d", now.UnixNano()),
		Domain:    p.Domain,
		ClientIP:  p.ClientIP,
		Note:      "Sperrseite Freigabe-Link",
		ExpiresAt: now.Add(time.Duration(p.Minutes) * time.Minute).Format(time.RFC3339),
	}
	_ = s.store.Update(func(c *config.Config) error {
		c.TempAllows = append(c.TempAllows, rule)
		return nil
	})
	if s.dns != nil {
		s.dns.ClearCache()
	}
	s.syncPauseToCluster(r.Context())

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Freigegeben</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh;padding:16px}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:460px}h1{color:#10b981;margin-top:0}</style></head><body><div class="card"><h1>Freigabe erteilt</h1><p><strong>%s</strong> wurde für <strong>%d Minuten</strong> für <code>%s</code> freigegeben.</p></div></body></html>`,
		html.EscapeString(p.Domain), p.Minutes, html.EscapeString(p.ClientIP))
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
