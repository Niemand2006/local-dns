package web

import (
	"fmt"
	"net/http"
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
  <div class="row"><a class="link" href="/blocked">Portal</a><a class="link" href="/">Admin-UI</a></div>
</section>

<section class="card">
  <div class="hdr"><h2>Offene Anfragen</h2><span class="badge" id="pCount">0 offen</span></div>
  <div id="pList" class="muted">Lade…</div>
</section>

<section class="card">
  <h2>Schnellsteuerung für Gruppe</h2>
  <div class="row" style="margin-bottom:10px"><select id="grpSel" style="flex:1"></select></div>
  <div class="muted" style="margin-bottom:6px">Auszeit (sperrt sofort):</div>
  <div class="row" style="margin-bottom:10px">
    <button class="sec" data-to="15" data-tr="Kurze Pause">15 Min.</button>
    <button class="sec" data-to="30" data-tr="Essenszeit">🍽️ Essenszeit (30m)</button>
    <button class="sec" data-to="45" data-tr="Hausaufgaben">📚 Hausaufgaben (45m)</button>
    <button class="bad" data-to="0" data-tr="">Beenden</button>
  </div>
  <div class="muted" style="margin-bottom:6px">Einmalige Schlafenszeit-Verlängerung (nur heute):</div>
  <div class="row" style="margin-bottom:10px">
    <button class="ok" data-ov="60">+1 Std. heute</button>
    <button class="ok" data-ov="120">+2 Std. heute</button>
    <button class="sec" data-ov="0">Normaler Plan</button>
  </div>
  <div class="muted" style="margin-bottom:6px">Wochenend- / Ferien-Modus (pausiert Tageskontingente):</div>
  <div class="row">
    <button class="sec" data-hol="24" data-hl="Wochenende">+24 Std.</button>
    <button class="sec" data-hol="168" data-hl="Ferien">+7 Tage</button>
    <button class="bad" data-hol="0" data-hl="">Aus</button>
  </div>
</section>

<section class="card">
  <h2>🎟️ Gutschein erstellen</h2>
  <div class="row" style="margin-bottom:8px">
    <select id="vSvc"><option value="youtube_main">YouTube (normal)</option><option value="youtube">YouTube (komplett)</option><option value="youtube_kids">YouTube Kids</option><option value="roblox">Roblox</option><option value="minecraft">Minecraft</option><option value="tiktok">TikTok</option></select>
    <select id="vMin"><option value="15">+15m</option><option value="30" selected>+30m</option><option value="60">+60m</option></select>
    <button class="ok" id="vBtn">Erstellen</button>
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
async function load(){
  try{
    const a=await api("/api/auth/status");
    document.getElementById("who").textContent=a.enabled?("Angemeldet als "+a.username+" ("+a.role+")"):"Heimnetz-Modus";
  }catch(_){}
  try{
    const g=await api("/api/groups");
    const sel=document.getElementById("grpSel");
    const prev=sel.value;
    sel.innerHTML=(g.groups||[]).map((x)=>"<option value='"+esc(x.id)+"'>"+esc(x.name)+"</option>").join("");
    if(prev)sel.value=prev;
  }catch(_){}
  loadPending();loadVouchers();loadProfiles();
}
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
    document.getElementById("vList").innerHTML=list.length?list.map((v)=>"<div style='padding:4px 0'><code>"+esc(v.code)+"</code> — "+esc(v.label)+" <span class='badge "+(v.used_at?"":"ok")+"'>"+(v.used_at?"Eingelöst":"Offen")+"</span></div>").join(""):"Noch keine Gutscheine.";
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
  try{await api("/api/groups/"+encodeURIComponent(gid)+"/timeout",{method:"POST",body:JSON.stringify({minutes:parseInt(b.dataset.to,10),reason:b.dataset.tr})});toast("Auszeit aktualisiert");load();}catch(e){toast(e.message,true);}
}));
document.querySelectorAll("[data-ov]").forEach((b)=>b.addEventListener("click",async()=>{
  const gid=document.getElementById("grpSel").value;if(!gid)return;
  try{await api("/api/groups/"+encodeURIComponent(gid)+"/schedule-override",{method:"POST",body:JSON.stringify({minutes:parseInt(b.dataset.ov,10)})});toast("Abend-Ausnahme aktualisiert");}catch(e){toast(e.message,true);}
}));
document.querySelectorAll("[data-hol]").forEach((b)=>b.addEventListener("click",async()=>{
  try{await api("/api/holiday-mode",{method:"PUT",body:JSON.stringify({hours:parseInt(b.dataset.hol,10),label:b.dataset.hl})});toast("Ferien-Modus aktualisiert");}catch(e){toast(e.message,true);}
}));
document.getElementById("vBtn").addEventListener("click",async()=>{
  try{const res=await api("/api/vouchers",{method:"POST",body:JSON.stringify({kind:"service_allow",service_id:document.getElementById("vSvc").value,minutes:parseInt(document.getElementById("vMin").value,10)})});toast("Code: "+(res.voucher?.code||""));loadVouchers();}catch(e){toast(e.message,true);}
});
load();setInterval(loadPending,8000);
</script></body></html>`))
}
