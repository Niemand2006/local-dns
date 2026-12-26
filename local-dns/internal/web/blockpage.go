package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

type unlockTokenPayload struct {
	Nonce    string `json:"n"`
	Domain   string `json:"d"`
	ClientIP string `json:"ip"`
	Minutes  int    `json:"m"`
	Exp      int64  `json:"e"`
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

func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	domain := html.EscapeString(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		domain = "unbekannt"
	}
	reason := html.EscapeString(strings.TrimSpace(r.URL.Query().Get("reason")))
	if reason == "" {
		reason = "Durch LocalDNS-Richtlinie oder Blockliste gesperrt"
	}
	clientIP := html.EscapeString(effectiveClientIP(r))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Seite gesperrt — LocalDNS</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b101b;color:#e6edf7;font-family:system-ui,-apple-system,sans-serif;padding:16px}
.card{background:#151e30;border:1px solid #24324c;border-radius:16px;padding:28px;max-width:480px;width:100%%;box-shadow:0 20px 50px rgba(0,0,0,.4)}
h1{margin:0 0 8px;font-size:22px;color:#f43f5e}
.dom{font-family:ui-monospace,monospace;background:#0d1422;padding:10px 12px;border-radius:8px;word-break:break-all;margin:14px 0;border:1px solid #24324c}
p{color:#9aaac4;line-height:1.5;margin:8px 0}
button{width:100%%;margin-top:16px;padding:12px 16px;border:0;border-radius:10px;background:#38bdf8;color:#06121e;font-weight:700;font-size:15px;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
#msg{margin-top:12px;font-size:13px;color:#10b981}
</style></head><body><div class="card">
<h1>Zugriff gesperrt</h1>
<p>Diese Domain wurde durch <strong>LocalDNS</strong> blockiert:</p>
<div class="dom">%s</div>
<p><strong>Grund:</strong> %s<br><strong>Gerät:</strong> %s</p>
<button id="reqBtn">15 Min Freigabe anfragen</button>
<div id="msg"></div>
</div>
<script>
const btn=document.getElementById("reqBtn"),msg=document.getElementById("msg");
btn.addEventListener("click",async()=>{
  btn.disabled=true;
  try{
    const r=await fetch("/api/unlock/request",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({domain:%q})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||"Fehler");
    msg.textContent=d.message||"Anfrage wurde gesendet.";
  }catch(e){
    msg.style.color="#f43f5e";
    msg.textContent=e.message;
    btn.disabled=false;
  }
});
</script></body></html>`, domain, reason, clientIP, strings.TrimSpace(r.URL.Query().Get("domain")))
}

func (s *Server) handleRequestUnlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.ToLower(strings.TrimSpace(body.Domain))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "Domain fehlt")
		return
	}
	clientIP := effectiveClientIP(r)
	if !allowUnlockRequestRate(clientIP, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen — bitte kurz warten")
		return
	}
	nonceBytes := make([]byte, 12)
	_, _ = rand.Read(nonceBytes)
	tok := signUnlockToken(unlockTokenPayload{
		Nonce:    base64.RawURLEncoding.EncodeToString(nonceBytes),
		Domain:   domain,
		ClientIP: clientIP,
		Minutes:  15,
		Exp:      time.Now().Add(10 * time.Minute).Unix(),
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
		s.notifier.NotifyAsync(notify.Message{
			Event: notify.EventTest, // always deliver regardless of secondary event toggles
			Level: notify.LevelWarning,
			Title: fmt.Sprintf("Freigabe-Anfrage: %s", domain),
			Body:  fmt.Sprintf("Gerät %s bittet um 15 Min Freigabe für %s.\n\n15 Min freigeben: %s", clientIP, domain, approveURL),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Freigabe-Anfrage wurde gesendet (Discord / ntfy / Telegram).",
	})
}

func (s *Server) handleApproveUnlock(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	p, err := verifyAndConsumeUnlockToken(tok, time.Now())
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Fehler</title><style>body{font-family:system-ui,sans-serif;background:#0b101b;color:#e6edf7;display:grid;place-items:center;min-height:100vh}.card{background:#151e30;padding:28px;border-radius:14px;border:1px solid #24324c;max-width:440px}h1{color:#f43f5e;margin-top:0}</style></head><body><div class="card"><h1>Link ungültig</h1><p>%s</p></div></body></html>`, html.EscapeString(err.Error()))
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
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
