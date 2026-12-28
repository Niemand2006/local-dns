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

func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	s.renderBlockPage(w, r, domain, reason)
}

func (s *Server) renderBlockPage(w http.ResponseWriter, r *http.Request, rawDomain, explicitReason string) {
	clientIP := effectiveClientIP(r)
	domainNorm := config.NormalizeDomain(rawDomain)
	displayDomain := domainNorm
	if displayDomain == "" {
		displayDomain = strings.TrimSpace(rawDomain)
	}
	if displayDomain == "" {
		displayDomain = "unbekannt"
	}

	cfg := s.store.Snapshot()
	now := time.Now()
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

	escDomain := html.EscapeString(displayDomain)
	escReason := html.EscapeString(reason)
	escClientIP := html.EscapeString(clientIP)

	payloadMap := map[string]any{
		"domain":  domainNorm,
		"minutes": 15,
	}
	title := "Zugriff gesperrt"
	accentColor := "#f43f5e"
	badgeHTML := ""
	actionHTML := `<button id="reqBtn">15 Min. Freigabe anfragen</button>`

	if exhaustedBudget != nil {
		title = "Tageskontingent aufgebraucht"
		accentColor = "#f59e0b"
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
		actionHTML = `<button id="reqBtn">+15 Min. Zeitbudget-Bonus anfragen</button>`
	} else if alreadyAllowed && explicitReason == "" {
		title = "Domain ist freigegeben"
		accentColor = "#10b981"
		payloadMap["kind"] = "domain_allow"
		actionHTML = `<button id="reloadBtn" class="btn-ok">Seite neu laden</button>`
	} else {
		payloadMap["kind"] = "domain_allow"
	}

	payloadJSON, _ := json.Marshal(payloadMap)
	safePayloadJSON := strings.ReplaceAll(string(payloadJSON), "</", "<\\/")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", blockPageCSP)

	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — LocalDNS</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b101b;color:#e6edf7;font-family:system-ui,-apple-system,sans-serif;padding:16px}
.card{background:#151e30;border:1px solid #24324c;border-radius:16px;padding:28px;max-width:480px;width:100%%;box-shadow:0 20px 50px rgba(0,0,0,.4)}
h1{margin:0 0 8px;font-size:22px;color:%s}
.dom{font-family:ui-monospace,monospace;background:#0d1422;padding:10px 12px;border-radius:8px;word-break:break-all;margin:14px 0;border:1px solid #24324c}
.budget-badge{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.4);color:#fbbf24;padding:10px 12px;border-radius:8px;margin:12px 0;font-size:13px}
p{color:#9aaac4;line-height:1.5;margin:8px 0}
button{width:100%%;margin-top:16px;padding:12px 16px;border:0;border-radius:10px;background:#38bdf8;color:#06121e;font-weight:700;font-size:15px;cursor:pointer}
button.btn-ok{background:#10b981;color:#052e1e}
button:disabled{opacity:.6;cursor:default}
#msg{margin-top:12px;font-size:13px;color:#10b981}
</style></head><body><div class="card">
<h1>%s</h1>
<p>Diese Domain wird durch <strong>LocalDNS</strong> verwaltet:</p>
<div class="dom">%s</div>
%s
<p><strong>Grund:</strong> %s<br><strong>Gerät:</strong> %s</p>
%s
<div id="msg"></div>
</div>
<script>
const payload=%s;
const btn=document.getElementById("reqBtn");
const reloadBtn=document.getElementById("reloadBtn");
const msg=document.getElementById("msg");
if(reloadBtn){reloadBtn.addEventListener("click",()=>{if(payload.domain){location.href="http://"+payload.domain+"/";}else{location.reload();}});}
if(btn){btn.addEventListener("click",async()=>{
  btn.disabled=true;
  try{
    const r=await fetch("/api/unlock/request",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||"Fehler");
    msg.textContent=d.message||"Anfrage wurde gesendet.";
  }catch(e){
    msg.style.color="#f43f5e";
    msg.textContent=e.message;
    btn.disabled=false;
  }
});}
</script></body></html>`,
		html.EscapeString(title),
		accentColor,
		html.EscapeString(title),
		escDomain,
		badgeHTML,
		escReason,
		escClientIP,
		actionHTML,
		safePayloadJSON,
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
