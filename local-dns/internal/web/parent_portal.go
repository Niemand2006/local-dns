package web

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"local-dns/internal/config"
)

// DeviceProfile describes a curated 1-click blocking preset tailored to a device type.
type DeviceProfile struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Icon            string   `json:"icon"`
	Description     string   `json:"description"`
	BlockedServices []string `json:"blocked_services"`
	CustomBlocked   []string `json:"custom_blocked"`
	SafeSearch      bool     `json:"safe_search"`
	YouTubeRestrict string   `json:"youtube_restricted,omitempty"`
}

var curatedDeviceProfiles = []DeviceProfile{
	{
		ID:          "smart_tv",
		Name:        "Smart-TV",
		Icon:        "📺",
		Description: "Blockiert TV-Tracking & Werbe-Overlays (Samsung, LG, Sony ACR). Netflix, Disney+ & Mediatheken laufen weiter.",
		CustomBlocked: []string{
			"acr.samsungcloudsolution.com", "samsungads.com", "lcprd1.samsungcloudsolution.net",
			"lgsmartad.com", "ad.lgappstv.com", "ngfts.lge.com", "smartclip.net",
			"bravia.tv", "ads.sony.com",
		},
	},
	{
		ID:          "console",
		Name:        "Spielekonsole",
		Icon:        "🎮",
		Description: "Für PlayStation, Xbox & Switch: reduziert Telemetrie/Werbung, lässt Multiplayer & Updates durch.",
		CustomBlocked: []string{
			"telemetry-console.api.playstation.com", "v10.events.data.microsoft.com", "telemetry.nintendo.net",
		},
	},
	{
		ID:          "iot",
		Name:        "IoT / Kamera / Smart-Home",
		Icon:        "🏠",
		Description: "Blockiert Social Media & bekannte Werbe-/Telemetrie-Endpunkte für Smart-Home-Geräte.",
		BlockedServices: []string{"tiktok", "instagram", "facebook", "snapchat", "reddit"},
		CustomBlocked: []string{
			"metrics.icloud.com", "tuya.com", "log-tb.sgsnssdk.com",
		},
	},
	{
		ID:              "kids_tablet",
		Name:            "Kinder-Tablet",
		Icon:            "🧒",
		Description:     "Social Media & normales YouTube aus, YouTube Kids bleibt frei, SafeSearch & YT-Streng aktiv.",
		BlockedServices: []string{"tiktok", "snapchat", "reddit", "youtube_main"},
		SafeSearch:      true,
		YouTubeRestrict: config.YouTubeRestrictStrict,
	},
	{
		ID:              "work_laptop",
		Name:            "Arbeits-Laptop",
		Icon:            "💻",
		Description:     "Ablenkende Social-Media- & Streaming-Plattformen aus für konzentriertes Arbeiten.",
		BlockedServices: []string{"tiktok", "instagram", "facebook", "twitch", "reddit"},
	},
}

func (s *Server) handleGetDeviceProfiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"profiles": curatedDeviceProfiles})
}

func (s *Server) handleApplyDeviceProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileID string `json:"profile_id"`
		GroupName string `json:"group_name,omitempty"`
		MAC       string `json:"mac,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var prof *DeviceProfile
	for i := range curatedDeviceProfiles {
		if curatedDeviceProfiles[i].ID == strings.ToLower(strings.TrimSpace(body.ProfileID)) {
			prof = &curatedDeviceProfiles[i]
			break
		}
	}
	if prof == nil {
		writeError(w, http.StatusNotFound, "Geräte-Profil nicht gefunden")
		return
	}
	gName := strings.TrimSpace(body.GroupName)
	if gName == "" {
		gName = prof.Name
	}
	var mac string
	if strings.TrimSpace(body.MAC) != "" {
		norm, err := config.NormalizeMAC(body.MAC)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige MAC-Adresse")
			return
		}
		mac = norm
	}

	var targetGroupID string
	if err := s.store.Update(func(c *config.Config) error {
		// Reuse existing group with same name if present, else create it.
		for i := range c.Groups {
			if strings.EqualFold(c.Groups[i].Name, gName) {
				targetGroupID = c.Groups[i].ID
				mergeUnique := func(dst []string, add []string) []string {
					seen := make(map[string]struct{}, len(dst))
					for _, x := range dst {
						seen[strings.ToLower(x)] = struct{}{}
					}
					for _, x := range add {
						if _, ok := seen[strings.ToLower(x)]; !ok {
							seen[strings.ToLower(x)] = struct{}{}
							dst = append(dst, x)
						}
					}
					return dst
				}
				c.Groups[i].BlockedServices = mergeUnique(c.Groups[i].BlockedServices, prof.BlockedServices)
				c.Groups[i].CustomBlocked = mergeUnique(c.Groups[i].CustomBlocked, prof.CustomBlocked)
				if prof.SafeSearch {
					c.Groups[i].SafeSearch = true
				}
				if prof.YouTubeRestrict != "" {
					c.Groups[i].YouTubeRestricted = prof.YouTubeRestrict
				}
				break
			}
		}
		if targetGroupID == "" {
			targetGroupID = makeUniqueGroupID(gName, c.Groups)
			c.Groups = append(c.Groups, config.Group{
				ID:                targetGroupID,
				Name:              gName,
				Description:       prof.Description,
				BlockedServices:   append([]string(nil), prof.BlockedServices...),
				CustomBlocked:     append([]string(nil), prof.CustomBlocked...),
				SafeSearch:        prof.SafeSearch,
				YouTubeRestricted: prof.YouTubeRestrict,
			})
		}
		if mac != "" {
			found := false
			for i := range c.Devices {
				if strings.EqualFold(c.Devices[i].MAC, mac) {
					found = true
					hasG := false
					for _, gid := range c.Devices[i].GroupIDs {
						if gid == targetGroupID {
							hasG = true
							break
						}
					}
					if !hasG {
						c.Devices[i].GroupIDs = append(c.Devices[i].GroupIDs, targetGroupID)
					}
					break
				}
			}
			if !found {
				c.Devices = append(c.Devices, config.Device{
					MAC:      mac,
					Name:     mac,
					GroupIDs: []string{targetGroupID},
				})
			}
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"group_id": targetGroupID,
		"profile":  prof.Name,
		"message":  fmt.Sprintf("Profil %q angewendet (Gruppe %q)", prof.Name, gName),
	})
}

func (s *Server) handleSetScheduleOverride(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Minutes int    `json:"minutes"`
		Until   string `json:"until"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	untilStr := ""
	if raw := strings.TrimSpace(body.Until); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültiges RFC3339-Datum")
			return
		}
		untilStr = t.UTC().Format(time.RFC3339)
	} else if body.Minutes > 0 {
		if body.Minutes > 24*60 {
			body.Minutes = 24 * 60
		}
		untilStr = time.Now().UTC().Add(time.Duration(body.Minutes) * time.Minute).Format(time.RFC3339)
	}
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == id {
				c.Groups[i].ScheduleOverrideUntil = untilStr
				return nil
			}
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"group_id":                id,
		"schedule_override_until": untilStr,
	})
}

// handleParentPortal serves the dedicated, mobile-friendly single-page parent view at GET /parent.
func (s *Server) handleParentPortal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", blockPageCSP)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>Eltern-Ansicht — LocalDNS</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b101b;color:#e6edf7;font-family:system-ui,-apple-system,sans-serif;padding:16px 14px;display:flex;justify-content:center}
.wrap{width:100%;max-width:560px;display:flex;flex-direction:column;gap:14px}
.card{background:#151e30;border:1px solid #24324c;border-radius:16px;padding:16px 18px}
.hdr{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
h1{margin:0;font-size:20px;color:#38bdf8}
h2{margin:0 0 10px;font-size:15px;color:#cbd5e1}
.muted{color:#8fa3bf;font-size:12.5px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button,select,input{font-family:inherit;border-radius:10px;font-size:14px}
button{border:0;padding:10px 14px;font-weight:700;cursor:pointer;background:#38bdf8;color:#06121e}
button.ok{background:#10b981;color:#052e1e}
button.bad{background:#f43f5e;color:#fff}
button.sec{background:#1e293b;color:#e2e8f0;border:1px solid #334155}
select,input{padding:9px 11px;border:1px solid #2b3b5a;background:#0d1422;color:#f1f5f9}
.item{background:#0d1422;border:1px solid #24324c;border-radius:12px;padding:11px 12px;margin-bottom:8px;display:flex;flex-direction:column;gap:8px}
.badge{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;background:#1e293b;color:#cbd5e1}
.badge.ok{background:rgba(16,185,129,.2);color:#34d399}
.badge.warn{background:rgba(245,158,11,.2);color:#fbbf24}
a.link{color:#94a3b8;text-decoration:none;font-size:12.5px;border:1px solid #334155;padding:6px 10px;border-radius:8px}
#toast{position:fixed;bottom:16px;left:50%;transform:translateX(-50%);background:#10b981;color:#052e1e;padding:10px 18px;border-radius:999px;font-weight:700;display:none;box-shadow:0 8px 24px rgba(0,0,0,.4)}
</style></head><body><main class="wrap">
<section class="card hdr">
  <div><h1>👨‍👩‍👧 Eltern-Ansicht</h1><div class="muted" id="who">Lade…</div></div>
  <div class="row"><a class="link" href="/blocked">Portal</a><a class="link" href="/?full=1">Admin-UI</a></div>
</section>

<section class="card">
  <div class="hdr"><h2>Offene Anfragen</h2><span class="badge" id="pCount">0 offen</span></div>
  <div id="pList" class="muted">Lade…</div>
</section>

<section class="card">
  <div class="hdr"><h2>⭐ Aufgaben fürs Sparkonto</h2><span class="badge" id="cCount">0 offen</span></div>
  <div id="cList" class="muted">Lade…</div>
</section>

<section class="card">
  <h2>Schnellsteuerung für Gruppe</h2>
  <div class="row" style="margin-bottom:10px"><select id="grpSel" style="flex:1"></select></div>
  <div class="muted" style="margin-bottom:6px">Auszeit (sperrt sofort):</div>
  <div class="row" style="margin-bottom:6px">
    <button class="sec" data-to="15" data-tr="Kurze Pause">15 Min.</button>
    <button class="sec" data-to="30" data-tr="Essenszeit">🍽️ Essenszeit (30m)</button>
    <button class="sec" data-to="45" data-tr="Hausaufgaben">📚 Hausaufgaben (45m)</button>
    <button class="bad" data-to="0" data-tr="">Beenden</button>
  </div>
  <div id="toStatus" class="muted" style="margin-bottom:10px"></div>
  <div class="muted" style="margin-bottom:6px">Einmalige Schlafenszeit-Verlängerung (nur heute):</div>
  <div class="row" style="margin-bottom:10px">
    <button class="ok" data-ov="60">+1 Std. heute</button>
    <button class="ok" data-ov="120">+2 Std. heute</button>
    <button class="sec" data-ov="0">Normaler Plan</button>
  </div>
  <div class="muted" style="margin-bottom:6px">Wochenend- / Ferien-Modus (pausiert Tageskontingente):</div>
  <div class="row" style="margin-bottom:10px">
    <button class="sec" data-hol="24" data-hl="Wochenende">+24 Std.</button>
    <button class="sec" data-hol="168" data-hl="Ferien">+7 Tage</button>
    <button class="bad" data-hol="0" data-hl="">Aus</button>
  </div>
  <div class="muted" style="margin-bottom:6px">🏦 Medienzeit-Sparkonto:</div>
  <div class="row" style="margin-bottom:6px">
    <span class="badge ok" id="bankBal">0 / 240 Min.</span>
    <button class="ok" data-bd="15">+15m</button>
    <button class="ok" data-bd="30">+30m</button>
    <button class="sec" data-bd="-15">-15m</button>
  </div>
  <details style="margin-bottom:10px"><summary class="muted" style="cursor:pointer">📜 Sparkonto-Verlauf</summary><div id="bankHist" class="muted" style="margin-top:6px"></div></details>
  <div class="muted" style="margin-bottom:6px">⏱ Zeitkontingente (Tag / Woche / Monat):</div>
  <div id="pBudgets" class="muted">Lade…</div>
</section>

<section class="card">
  <h2>🎟️ Gutschein erstellen</h2>
  <div class="row" style="margin-bottom:8px">
    <select id="vSvc"><option value="youtube_main">YouTube (normal)</option><option value="youtube">YouTube (komplett)</option><option value="youtube_kids">YouTube Kids</option><option value="roblox">Roblox</option><option value="minecraft">Minecraft</option><option value="tiktok">TikTok</option></select>
    <select id="vMin"><option value="15">+15m</option><option value="30" selected>+30m</option><option value="60">+60m</option></select>
    <button class="ok" id="vBtn">Erstellen</button>
    <a class="link" href="/vouchers/print" target="_blank">🖨️ Drucken</a>
  </div>
  <div id="vList" class="muted">Lade…</div>
</section>

<section class="card">
  <h2>⚡ Geräte-Typ-Profil (1-Klick)</h2>
  <div id="profList" class="muted">Lade…</div>
</section>
</main>
<div id="toast"></div>
<script>
const H={"Content-Type":"application/json","X-Requested-With":"LocalDNS"};
const esc=(s)=>String(s||"").replace(/[&<>"']/g,(c)=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
function toast(m,err){const t=document.getElementById("toast");t.textContent=m;t.style.background=err?"#f43f5e":"#10b981";t.style.color=err?"#fff":"#052e1e";t.style.display="block";setTimeout(()=>t.style.display="none",2600);}
async function api(u,o){const r=await fetch(u,Object.assign({headers:H},o||{}));const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||("HTTP "+r.status));return d;}
let groupsCache=[];
let budgetsCache=[];
function renderBudgetsSummary(){
  const el=document.getElementById("pBudgets");if(!el)return;
  const gid=document.getElementById("grpSel").value;
  const list=budgetsCache.filter((b)=>b.group_id===gid&&b.enabled);
  if(!list.length){el.textContent="Keine aktiven Zeitbudgets.";return;}
  el.innerHTML=list.map((b)=>{
    const parts=[];
    if(b.daily_minutes>0)parts.push("Tag: "+b.used_minutes+"/"+(b.daily_minutes+(b.bonus_minutes||0))+"m");
    if(b.weekly_minutes>0)parts.push("Woche: "+b.week_used_minutes+"/"+b.week_limit_minutes+"m (noch "+b.week_remaining_minutes+"m)");
    if(b.monthly_minutes>0)parts.push("Monat: "+b.month_used_minutes+"/"+b.month_limit_minutes+"m (noch "+b.month_remaining_minutes+"m)");
    const cls=b.exhausted?"warn":"ok";
    return "<div class='item'><div class='hdr'><strong>"+esc(b.name)+"</strong><button class='ok' data-bb='"+esc(b.budget_id)+"' data-bg='"+esc(b.group_id)+"'>+15m</button></div><div class='muted'><span class='badge "+cls+"'>"+esc(parts.join(" · "))+"</span></div></div>";
  }).join("");
  el.querySelectorAll("[data-bb]").forEach((btn)=>btn.addEventListener("click",async()=>{
    try{await api("/api/groups/"+encodeURIComponent(btn.dataset.bg)+"/budgets/"+encodeURIComponent(btn.dataset.bb)+"/bonus",{method:"POST",body:JSON.stringify({minutes:15})});toast("+15 Min. Bonus ✓");loadBudgets();}catch(e){toast(e.message,true);}
  }));
}
async function loadBudgets(){
  try{const d=await api("/api/groups/budgets");budgetsCache=d.budgets||[];renderBudgetsSummary();}catch(_){}
}
async function loadChoreClaims(){
  try{
    const d=await api("/api/chores");
    const open=(d.claims||[]).filter((c)=>c.status==="pending");
    const badge=document.getElementById("cCount");
    badge.textContent=open.length+" offen";
    badge.className="badge "+(open.length?"warn":"");
    const el=document.getElementById("cList");
    if(!open.length){el.textContent="Keine offenen Aufgaben-Meldungen.";return;}
    el.innerHTML=open.map((c)=>"<div class='item'><div><strong>"+esc(c.task_icon||"⭐")+" "+esc(c.task_title)+"</strong> <span class='badge ok'>+"+(c.minutes||0)+" Min.</span><div class='muted'>"+esc(c.claimed_by||"")+" · Gruppe „"+esc(c.group_name||"")+"“</div></div><div class='row'><button class='ok' data-cc='"+esc(c.id)+"' data-ca='approve'>✓ Bestätigen</button><button class='bad' data-cc='"+esc(c.id)+"' data-ca='deny'>✕ Ablehnen</button></div></div>").join("");
    el.querySelectorAll("[data-cc]").forEach((btn)=>btn.addEventListener("click",async()=>{
      try{
        const res=await api("/api/chores/claims/"+encodeURIComponent(btn.dataset.cc)+"/decide",{method:"POST",body:JSON.stringify({action:btn.dataset.ca})});
        toast(res.message||"Gespeichert");
        loadChoreClaims();
        if(btn.dataset.ca==="approve"){
          const g=groupsCache.find((x)=>x.id===(res.claim&&res.claim.group_id));
          if(g&&typeof res.bank_minutes==="number"){g.bank_minutes=res.bank_minutes;g.bank_max_minutes=res.bank_max_minutes;load().catch(()=>{});}
        }
      }catch(e){toast(e.message,true);}
    }));
  }catch(_){}
}
function renderToStatus(){
  const el=document.getElementById("toStatus");if(!el)return;
  const gid=document.getElementById("grpSel").value;
  const g=groupsCache.find((x)=>x.id===gid);
  if(g&&g.timeout_until){
    const endMs=Date.parse(g.timeout_until);
    if(Number.isFinite(endMs)&&endMs>Date.now()){
      const mins=Math.max(1,Math.ceil((endMs-Date.now())/60000));
      const hhmm=new Date(endMs).toLocaleTimeString("de-DE",{hour:"2-digit",minute:"2-digit"});
      el.innerHTML="<span class='badge warn'>⏸ Auszeit aktiv</span> <strong>"+esc(g.timeout_reason||"Familien-Auszeit")+"</strong> — bis <strong>"+hhmm+"</strong> Uhr (noch "+mins+" Min.)";
      return;
    }
  }
  el.textContent="Keine aktive Auszeit für diese Gruppe.";
}
function renderBankStatus(){
  const el=document.getElementById("bankBal");if(!el)return;
  const gid=document.getElementById("grpSel").value;
  const g=groupsCache.find((x)=>x.id===gid);
  const bal=g?g.bank_minutes||0:0;
  const max=g?g.bank_max_minutes||240:240;
  el.textContent=bal+" / "+max+" Min.";
  el.className="badge "+(bal>0?"ok":"");
  const bh=document.getElementById("bankHist");
  if(bh){
    const hist=(g&&Array.isArray(g.bank_history))?g.bank_history.slice(-6).reverse():[];
    if(!hist.length){bh.textContent="Noch keine Buchungen.";}
    else{bh.innerHTML=hist.map((tx)=>{
      const sign=tx.delta_minutes>0?("+"+tx.delta_minutes+"m"):(tx.delta_minutes+"m");
      const col=tx.delta_minutes>0?"#34d399":"#fb7185";
      const dt=tx.timestamp?new Date(tx.timestamp).toLocaleString("de-DE",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"}):"";
      return "<div style='display:flex;justify-content:space-between;gap:8px;padding:3px 0;font-size:12px'><span><strong style='color:"+col+"'>"+sign+"</strong> "+esc(tx.reason||"")+(tx.actor?" · "+esc(tx.actor):"")+"</span><span>"+esc(dt)+"</span></div>";
    }).join("");}
  }
}
async function loadServices(){
  try{
    const d=await api("/api/services");
    const sel=document.getElementById("vSvc");
    if(!sel||!Array.isArray(d.services)||!d.services.length)return;
    const prev=sel.value||"youtube_main";
    sel.innerHTML=d.services.map((s)=>"<option value='"+esc(s.id)+"'>"+esc((s.icon?s.icon+" ":"")+s.name)+"</option>").join("");
    if(prev&&d.services.some((s)=>s.id===prev))sel.value=prev;
  }catch(_){}
}
async function load(){
  try{
    const a=await api("/api/auth/status");
    document.getElementById("who").textContent=a.enabled?("Angemeldet als "+a.username+" ("+a.role+")"):"Heimnetz-Modus";
  }catch(_){}
  try{
    const g=await api("/api/groups");
    groupsCache=g.groups||[];
    const sel=document.getElementById("grpSel");
    const prev=sel.value;
    sel.innerHTML=groupsCache.map((x)=>"<option value='"+esc(x.id)+"'>"+esc(x.name)+"</option>").join("");
    if(prev)sel.value=prev;
    renderToStatus();
    renderBankStatus();
  }catch(_){}
  loadServices();loadPending();loadChoreClaims();loadBudgets();loadVouchers();loadProfiles();
}
document.getElementById("grpSel").addEventListener("change",()=>{renderToStatus();renderBankStatus();renderBudgetsSummary();});
async function loadPending(){
  try{
    const d=await api("/api/unlock/pending");
    const open=(d.items||[]).filter((i)=>i.status==="pending");
    const badge=document.getElementById("pCount");
    badge.textContent=open.length+" offen";
    badge.className="badge "+(open.length?"warn":"");
    const el=document.getElementById("pList");
    if(!open.length){el.textContent="Keine offenen Anfragen.";return;}
    el.innerHTML=open.map((it)=>{
      const what=it.service_name||it.budget_name||it.domain||it.kind;
      const rsn=it.reason?(" · „"+esc(it.reason)+"“"):"";
      return "<div class='item'><div><strong>"+esc(what)+"</strong> ("+(it.minutes||15)+"m) — "+esc(it.requester||it.client_ip||"")+rsn+"</div><div class='row'><button class='ok' data-d='"+esc(it.id)+"' data-a='approve'>✓ Genehmigen</button><button class='bad' data-d='"+esc(it.id)+"' data-a='deny'>✕ Ablehnen</button></div></div>";
    }).join("");
    el.querySelectorAll("[data-d]").forEach((b)=>b.addEventListener("click",async()=>{
      let reply="";
      if(b.dataset.a==="deny"){reply=prompt("Kurze Nachricht ans Kind (optional):","Erst Hausaufgaben fertig");if(reply===null)return;}
      try{await api("/api/unlock/pending/"+encodeURIComponent(b.dataset.d)+"/decide",{method:"POST",body:JSON.stringify({action:b.dataset.a,reply})});toast(b.dataset.a==="approve"?"Genehmigt ✓":"Abgelehnt");loadPending();}catch(e){toast(e.message,true);}
    }));
  }catch(_){}
}
async function loadVouchers(){
  try{
    const d=await api("/api/vouchers");
    const list=(d.vouchers||[]).slice(-6).reverse();
    const nowMs=Date.now();
    document.getElementById("vList").innerHTML=list.length?list.map((v)=>{
      let cls="ok",txt="Offen";
      if(v.used_at){
        const usedMs=Date.parse(v.used_at);
        const endMs=Number.isFinite(usedMs)?usedMs+(v.minutes||0)*60000:0;
        if(endMs>nowMs){cls="warn";txt="Läuft bis "+new Date(endMs).toLocaleTimeString("de-DE",{hour:"2-digit",minute:"2-digit"});}
        else{cls="";txt="Eingelöst";}
      }else if(v.expires_at&&nowMs>Date.parse(v.expires_at)){cls="";txt="Abgelaufen";}
      return "<div style='padding:4px 0'><code>"+esc(v.code)+"</code> — "+esc(v.label)+" <span class='badge "+cls+"'>"+txt+"</span></div>";
    }).join(""):"Noch keine Gutscheine.";
  }catch(_){}
}
async function loadProfiles(){
  try{
    const d=await api("/api/device-profiles");
    const el=document.getElementById("profList");
    el.innerHTML=(d.profiles||[]).map((p)=>"<div class='item'><div class='hdr'><strong>"+esc(p.icon)+" "+esc(p.name)+"</strong><button class='sec' data-prof='"+esc(p.id)+"'>Gruppe anlegen</button></div><div class='muted'>"+esc(p.description)+"</div></div>").join("");
    el.querySelectorAll("[data-prof]").forEach((b)=>b.addEventListener("click",async()=>{
      try{const res=await api("/api/devices/apply-profile",{method:"POST",body:JSON.stringify({profile_id:b.dataset.prof})});toast(res.message||"Profil angewendet");load();}catch(e){toast(e.message,true);}
    }));
  }catch(_){}
}
document.querySelectorAll("[data-to]").forEach((b)=>b.addEventListener("click",async()=>{
  const gid=document.getElementById("grpSel").value;if(!gid)return;
  const mins=parseInt(b.dataset.to,10)||0;
  try{
    const res=await api("/api/groups/"+encodeURIComponent(gid)+"/timeout",{method:"POST",body:JSON.stringify({minutes:mins,reason:b.dataset.tr})});
    const g=groupsCache.find((x)=>x.id===gid);
    if(g){g.timeout_until=res.timeout_until||"";g.timeout_reason=res.timeout_reason||"";}
    renderToStatus();
    toast(mins>0?("Auszeit aktiv ("+mins+"m)"):"Auszeit beendet");
  }catch(e){toast(e.message,true);}
}));
document.querySelectorAll("[data-ov]").forEach((b)=>b.addEventListener("click",async()=>{
  const gid=document.getElementById("grpSel").value;if(!gid)return;
  try{await api("/api/groups/"+encodeURIComponent(gid)+"/schedule-override",{method:"POST",body:JSON.stringify({minutes:parseInt(b.dataset.ov,10)})});toast("Abend-Ausnahme aktualisiert");}catch(e){toast(e.message,true);}
}));
document.querySelectorAll("[data-bd]").forEach((b)=>b.addEventListener("click",async()=>{
  const gid=document.getElementById("grpSel").value;if(!gid)return;
  try{
    const res=await api("/api/groups/"+encodeURIComponent(gid)+"/bank",{method:"POST",body:JSON.stringify({delta_minutes:parseInt(b.dataset.bd,10)||0})});
    const g=groupsCache.find((x)=>x.id===gid);
    if(g){g.bank_minutes=res.bank_minutes;g.bank_max_minutes=res.bank_max_minutes;if(res.bank_history)g.bank_history=res.bank_history;}
    renderBankStatus();
    toast("Sparkonto: "+res.bank_minutes+" Min.");
  }catch(e){toast(e.message,true);}
}));
document.querySelectorAll("[data-hol]").forEach((b)=>b.addEventListener("click",async()=>{
  try{await api("/api/holiday-mode",{method:"PUT",body:JSON.stringify({hours:parseInt(b.dataset.hol,10),label:b.dataset.hl})});toast("Ferien-Modus aktualisiert");}catch(e){toast(e.message,true);}
}));
document.getElementById("vBtn").addEventListener("click",async()=>{
  try{const res=await api("/api/vouchers",{method:"POST",body:JSON.stringify({kind:"service_allow",service_id:document.getElementById("vSvc").value,minutes:parseInt(document.getElementById("vMin").value,10)})});toast("Code: "+(res.voucher?.code||""));loadVouchers();}catch(e){toast(e.message,true);}
});
load();setInterval(()=>{loadPending();loadChoreClaims();loadBudgets();loadVouchers();renderToStatus();},8000);
</script></body></html>`))
}

// handlePrintVouchers renders a clean printable cut-out card sheet with embedded SVG QR codes
// pointing directly to /blocked?voucher=<code> for 1-tap redemption.
func (s *Server) handlePrintVouchers(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	onlyCode := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("code")))
	now := time.Now()

	base := strings.TrimRight(strings.TrimSpace(cfg.BlockPageURL), "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	portalTitle := strings.TrimSpace(cfg.BlockPageTitle)
	if portalTitle == "" {
		portalTitle = "LocalDNS Gutschein"
	}

	var cardsHTML strings.Builder
	count := 0
	for _, v := range cfg.Vouchers {
		if v.UsedAt != "" {
			continue
		}
		if onlyCode != "" && !strings.EqualFold(v.Code, onlyCode) {
			continue
		}
		expNote := "Unbegrenzt gültig"
		if strings.TrimSpace(v.ExpiresAt) != "" {
			if exp, err := time.Parse(time.RFC3339, v.ExpiresAt); err == nil {
				if now.After(exp) {
					continue
				}
				expNote = "Gültig bis " + exp.Local().Format("02.01.2006")
			}
		}
		redeemURL := base + "/blocked?voucher=" + url.QueryEscape(v.Code)
		qrSVG, err := generateQRSVG(redeemURL)
		if err != nil {
			qrSVG = ""
		}
		label := v.Label
		if label == "" {
			label = fmt.Sprintf("+%s Freigabe", formatDurationDE(v.Minutes))
		}
		fmt.Fprintf(&cardsHTML, `<article class="vcard">
  <div class="vinfo">
    <div class="vbrand">%s</div>
    <div class="vlabel">%s</div>
    <div class="vcode">%s</div>
    <div class="vmeta">%s · QR-Code scannen &amp; einlösen</div>
  </div>
  <div class="vqr">%s</div>
</article>`,
			html.EscapeString(portalTitle),
			html.EscapeString(label),
			html.EscapeString(v.Code),
			html.EscapeString(expNote),
			qrSVG,
		)
		count++
	}
	if count == 0 {
		cardsHTML.WriteString(`<p class="empty">Aktuell gibt es keine offenen Gutscheine zum Drucken. Erstelle zuerst einen Gutschein im Dashboard oder in der Eltern-Ansicht.</p>`)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", blockPageCSP)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gutscheine drucken — LocalDNS</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:20px;font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a}
.toolbar{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;padding-bottom:12px;border-bottom:1px solid #cbd5e1}
.toolbar button{border:0;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;background:#0ea5e9;color:#fff;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px}
.vcard{background:#fff;border:2px dashed #64748b;border-radius:14px;padding:14px 16px;display:flex;align-items:center;justify-content:space-between;gap:14px;break-inside:avoid}
.vbrand{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:#0284c7}
.vlabel{font-size:16px;font-weight:700;margin:4px 0 6px}
.vcode{font-family:ui-monospace,monospace;font-size:18px;font-weight:800;letter-spacing:1px;background:#f1f5f9;padding:4px 8px;border-radius:6px;display:inline-block}
.vmeta{font-size:11.5px;color:#475569;margin-top:6px}
.vqr{width:96px;height:96px;flex:0 0 96px}
.vqr svg{width:100%%;height:100%%;display:block}
.empty{color:#475569;font-size:14px}
@media print{
  body{background:#fff;padding:8mm}
  .toolbar{display:none}
  .grid{grid-template-columns:1fr 1fr;gap:8mm}
}
</style></head><body>
<div class="toolbar">
  <div><strong>LocalDNS Gutschein-Kärtchen</strong> (%d offen)</div>
  <button type="button" onclick="window.print()">🖨️ Jetzt drucken</button>
</div>
<section class="grid">%s</section>
</body></html>`, count, cardsHTML.String())
}

// --- Point 7: Internal Health Watchdog ---

type watchdogCheck struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "warn" | "error"
	Detail string `json:"detail"`
}

func (s *Server) handleHealthWatchdog(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	now := time.Now()
	checks := make([]watchdogCheck, 0, 6)

	// 1. DNS Listener & Blocking
	if !cfg.BlockingEnabled {
		checks = append(checks, watchdogCheck{ID: "dns", Name: "DNS-Blocker", Status: "warn", Detail: "Blockierung ist global deaktiviert"})
	} else if !cfg.IsBlockingActive(now) {
		checks = append(checks, watchdogCheck{ID: "dns", Name: "DNS-Blocker", Status: "warn", Detail: "Blockierung ist temporär pausiert"})
	} else {
		checks = append(checks, watchdogCheck{ID: "dns", Name: "DNS-Blocker", Status: "ok", Detail: "Aktiv auf " + cfg.DNSAddr})
	}

	// 2. Upstreams
	if len(cfg.Upstreams) == 0 {
		checks = append(checks, watchdogCheck{ID: "upstreams", Name: "Upstream-DNS", Status: "error", Detail: "Kein Upstream-DNS konfiguriert"})
	} else {
		checks = append(checks, watchdogCheck{ID: "upstreams", Name: "Upstream-DNS", Status: "ok", Detail: fmt.Sprintf("%d Server konfiguriert", len(cfg.Upstreams))})
	}

	// 3. Blocklists freshness
	enabledLists, staleLists, errLists := 0, 0, 0
	for _, bl := range cfg.Blocklists {
		if !bl.Enabled {
			continue
		}
		enabledLists++
		if bl.LastError != "" {
			errLists++
			continue
		}
		if bl.LastUpdated != "" {
			if ts, err := time.Parse(time.RFC3339, bl.LastUpdated); err == nil && now.Sub(ts) > 7*24*time.Hour {
				staleLists++
			}
		}
	}
	if enabledLists == 0 {
		checks = append(checks, watchdogCheck{ID: "blocklists", Name: "Blocklisten", Status: "warn", Detail: "Keine Blockliste aktiviert"})
	} else if errLists > 0 {
		checks = append(checks, watchdogCheck{ID: "blocklists", Name: "Blocklisten", Status: "warn", Detail: fmt.Sprintf("%d/%d Listen mit Download-Fehler", errLists, enabledLists)})
	} else if staleLists > 0 {
		checks = append(checks, watchdogCheck{ID: "blocklists", Name: "Blocklisten", Status: "warn", Detail: fmt.Sprintf("%d Liste(n) älter als 7 Tage", staleLists)})
	} else {
		checks = append(checks, watchdogCheck{ID: "blocklists", Name: "Blocklisten", Status: "ok", Detail: fmt.Sprintf("%d Listen aktiv & aktuell", enabledLists)})
	}

	// 4. TLS Certificates
	if !cfg.TLS.Enabled {
		checks = append(checks, watchdogCheck{ID: "tls", Name: "TLS-Zertifikate", Status: "ok", Detail: "HTTPS optional (deaktiviert)"})
	} else if s.tlsMgr != nil {
		st := s.tlsMgr.Status()
		if !st.HasCert {
			checks = append(checks, watchdogCheck{ID: "tls", Name: "TLS-Zertifikate", Status: "error", Detail: "HTTPS aktiv, aber kein Zertifikat vorhanden"})
		} else if st.DaysLeft <= 0 {
			checks = append(checks, watchdogCheck{ID: "tls", Name: "TLS-Zertifikate", Status: "error", Detail: "Zertifikat abgelaufen"})
		} else if st.DaysLeft <= 14 {
			checks = append(checks, watchdogCheck{ID: "tls", Name: "TLS-Zertifikate", Status: "warn", Detail: fmt.Sprintf("Läuft in %d Tagen ab", st.DaysLeft)})
		} else {
			checks = append(checks, watchdogCheck{ID: "tls", Name: "TLS-Zertifikate", Status: "ok", Detail: fmt.Sprintf("Gültig (%d Tage verbleibend)", st.DaysLeft)})
		}
	}

	// 5. Cluster Sync
	if cfg.Cluster.Role != config.ClusterRoleStandalone && s.cluster != nil {
		cst := s.cluster.Status()
		if cst.LastError != "" {
			checks = append(checks, watchdogCheck{ID: "cluster", Name: "Multi-Site-Cluster", Status: "warn", Detail: cst.LastError})
		} else {
			checks = append(checks, watchdogCheck{ID: "cluster", Name: "Multi-Site-Cluster", Status: "ok", Detail: fmt.Sprintf("Rolle: %s", cfg.Cluster.Role)})
		}
	}

	// 6. License / Security
	if !cfg.Auth.Enabled {
		checks = append(checks, watchdogCheck{ID: "auth", Name: "Admin-Login", Status: "warn", Detail: "Passwortschutz im LAN deaktiviert"})
	} else {
		checks = append(checks, watchdogCheck{ID: "auth", Name: "Admin-Login", Status: "ok", Detail: "Passwortschutz aktiv"})
	}

	overall := "ok"
	okCount := 0
	for _, c := range checks {
		if c.Status == "ok" {
			okCount++
		} else if c.Status == "error" {
			overall = "error"
		} else if c.Status == "warn" && overall == "ok" {
			overall = "warn"
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":      overall,
		"ok_count":    okCount,
		"total_count": len(checks),
		"checked_at":  now.UTC().Format(time.RFC3339),
		"checks":      checks,
	})
}
