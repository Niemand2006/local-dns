/* LocalDNS Extended Web UI Features:
 * 1. 60s Client Diagnose ("Warum geht diese Seite nicht?")
 * 2. Global Command Palette (Ctrl+K / Cmd+K)
 * 3. Live TLS Verification for Cert-Deploy targets
 * 4. Cluster Full Update Cascade (Primary -> Secondaries)
 * 5. Scoped API Tokens management
 * 6. Config Audit Log & Backup Snapshot Diff
 */
(function () {
  "use strict";

  const CSRF = { "X-Requested-With": "LocalDNS" };

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function notify(msg, type) {
    if (typeof window.toast === "function") {
      window.toast(msg, type || "info");
    }
  }

  async function apiFetch(url, opts) {
    const o = Object.assign({ method: "GET", headers: {} }, opts || {});
    o.headers = Object.assign({}, CSRF, o.headers || {});
    if (o.body && typeof o.body !== "string") {
      o.headers["Content-Type"] = "application/json";
      o.body = JSON.stringify(o.body);
    }
    const resp = await fetch(url, o);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      if (resp.status === 402 && typeof window.openProUpgradeModal === "function") {
        window.openProUpgradeModal(data.error || "Diese Funktion erfordert einen LocalDNS Pro- oder Owner-Lizenzkey.");
      }
      throw new Error(data.error || "HTTP " + resp.status);
    }
    return data;
  }

  function fmtDateTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString("de-DE", {
        day: "2-digit", month: "2-digit", year: "2-digit",
        hour: "2-digit", minute: "2-digit", second: "2-digit"
      });
    } catch (_) {
      return iso;
    }
  }

  // --- Feature 1: 60s Client Diagnose ---
  let diagClient = "";
  let diagLabel = "";
  let diagWindowSec = 60;

  async function openClientDiagnose(client, label, windowSec) {
    diagClient = client;
    diagLabel = label || client;
    diagWindowSec = windowSec || 60;
    const modal = document.getElementById("client-diagnose-modal");
    const title = document.getElementById("diag-client-title");
    const sub = document.getElementById("diag-client-subtitle");
    if (!modal) return;
    title.textContent = "Diagnose: " + diagLabel;
    sub.textContent = "Geblockte DNS-Anfragen der letzten " + (diagWindowSec >= 60 ? (diagWindowSec / 60) + " Min." : diagWindowSec + " Sek.") + " (" + diagClient + ")";
    document.querySelectorAll("#diag-client-windows .pill").forEach((btn) => {
      btn.classList.toggle("active", Number(btn.dataset.window) === diagWindowSec);
    });
    modal.classList.remove("hidden");
    await refreshClientDiagnose();
  }

  async function refreshClientDiagnose() {
    const body = document.getElementById("diag-client-body");
    if (!body || !diagClient) return;
    body.innerHTML = '<div class="empty-state">Lade geblockte Anfragen…</div>';
    try {
      const data = await apiFetch("/api/clients/diagnose?client=" + encodeURIComponent(diagClient) + "&window_sec=" + diagWindowSec);
      const list = data.domains || [];
      if (list.length === 0) {
        body.innerHTML = '<div class="empty-state">Keine geblockten Domains in diesem Zeitfenster gefunden.</div>';
        return;
      }
      const rows = list.map((d) =>
        '<tr>' +
          '<td><code>' + esc(d.domain) + '</code><div class="muted" style="font-size:11.5px">' + esc(d.reason || "Blocklist") + ' · ' + esc(d.query_type || "A") + '</div></td>' +
          '<td style="text-align:center"><strong>' + esc(d.count) + '×</strong></td>' +
          '<td class="col-right" style="white-space:nowrap">' +
            '<button type="button" class="btn btn-sm btn-ghost" data-diag-temp="' + esc(d.domain) + '">15m frei</button> ' +
            '<button type="button" class="btn btn-sm btn-primary" data-diag-allow="' + esc(d.domain) + '">Erlauben</button>' +
          '</td>' +
        '</tr>'
      ).join("");
      body.innerHTML =
        '<div class="table-wrap"><table class="data-table"><thead><tr><th>Domain &amp; Treffer-Quelle</th><th style="text-align:center">Anzahl</th><th class="col-right">Aktion</th></tr></thead><tbody>' +
        rows + '</tbody></table></div>';
      body.querySelectorAll("[data-diag-temp]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const dom = btn.dataset.diagTemp;
          try {
            await apiFetch("/api/temp-allows", { method: "POST", body: { domain: dom, duration_minutes: 15, note: "60s-Diagnose" } });
            notify(dom + " für 15 Min. freigegeben", "success");
            btn.disabled = true;
            btn.textContent = "Frei (15m)";
          } catch (e) { notify(e.message, "error"); }
        });
      });
      body.querySelectorAll("[data-diag-allow]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const dom = btn.dataset.diagAllow;
          try {
            await apiFetch("/api/whitelist", { method: "POST", body: { domain: dom } });
            notify(dom + " zur Whitelist hinzugefügt", "success");
            btn.disabled = true;
            btn.textContent = "Erlaubt";
          } catch (e) { notify(e.message, "error"); }
        });
      });
    } catch (e) {
      body.innerHTML = '<div class="empty-state" style="color:var(--danger,#f43f5e)">' + esc(e.message) + '</div>';
    }
  }

  function injectDeviceDiagnoseButtons() {
    document.querySelectorAll("#discovered-devices-tbody tr, #registered-devices-tbody tr").forEach((tr) => {
      if (tr.querySelector(".btn-dev-diag") || tr.querySelector(".empty-state")) return;
      const actionTd = tr.querySelector("td.col-right") || tr.lastElementChild;
      if (!actionTd) return;
      const ipMatch = (tr.textContent || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      if (!ipMatch) return;
      const ip = ipMatch[0];
      const nameCell = tr.children[0];
      const label = (nameCell ? nameCell.textContent.trim().split("\n")[0] : ip) || ip;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-ghost btn-dev-diag";
      btn.textContent = "60s";
      btn.title = "60s-Diagnose: Geblockte Domains dieses Geräts anzeigen";
      btn.style.marginRight = "4px";
      btn.addEventListener("click", () => openClientDiagnose(ip, label, 60));
      actionTd.insertBefore(btn, actionTd.firstChild);
    });
  }

  // --- Feature 2: Global Command Palette (Ctrl+K) ---
  const STATIC_COMMANDS = [
    { group: "Navigation", label: "Dashboard", view: "dashboard" },
    { group: "Navigation", label: "Blocklisten", view: "blocklists" },
    { group: "Navigation", label: "Geräte & Gruppen", view: "devices" },
    { group: "Navigation", label: "Familie & Portal", view: "family" },
    { group: "Navigation", label: "FRITZ!Box (TR-064)", view: "fritzbox" },
    { group: "Aktion", label: "🧙 Einrichtungs-Assistent starten", run: () => { if (window.openOnboardingWizard) window.openOnboardingWizard(); } },
    { group: "Aktion", label: "🛡️ Multi-Site HA-Assistent (MikroTik / OPNsense)", view: "cluster" },
    { group: "Aktion", label: "✨ LocalDNS Pro freischalten", run: () => { if (window.openProUpgradeModal) window.openProUpgradeModal("Gib deinen Offline-Lizenzkey (LDNS1.*) ein, um alle Pro-Features dauerhaft freizuschalten."); } },
    { group: "Navigation", label: "Query-Log (Live)", view: "querylog" },
    { group: "Navigation", label: "Whitelist & Sperrlisten", view: "domains" },
    { group: "Navigation", label: "Lokale DNS-Einträge", view: "localrecords" },
    { group: "Navigation", label: "Unterwegs / DynDNS / IP-Schutz", view: "remote" },
    { group: "Navigation", label: "Multi-Site Cluster", view: "cluster" },
    { group: "Navigation", label: "Hetzner DNS Manager", view: "hetznerdns" },
    { group: "Navigation", label: "MikroTik RouterOS v7", view: "mikrotik" },
    { group: "Navigation", label: "Diagnose-Center", view: "diagnostics" },
    { group: "Navigation", label: "System-Log & Audit-Log", view: "systemlog" },
    { group: "Navigation", label: "Updates & Cluster-Update", view: "updates" },
    { group: "Navigation", label: "Zertifikate & 1-Klick-Deploy", view: "certificates" },
    { group: "Navigation", label: "Einstellungen, API-Tokens & Backups", view: "settings" },
    { group: "Aktion", label: "Blocker 15 Minuten pausieren", run: async () => { await apiFetch("/api/blocking/pause", { method: "POST", body: { duration_seconds: 900 } }); notify("Blocker für 15 Min. pausiert", "success"); } },
    { group: "Aktion", label: "Blocker sofort fortsetzen", run: async () => { await apiFetch("/api/blocking/pause", { method: "POST", body: { duration_seconds: 0 } }); notify("Blocker wieder aktiv", "success"); } },
    { group: "Aktion", label: "DNS-Cache leeren", run: async () => { await apiFetch("/api/cache/clear", { method: "POST" }); notify("DNS-Cache geleert", "success"); } },
    { group: "Aktion", label: "Nach Server-Update suchen", run: async () => { const d = await apiFetch("/api/updater/check", { method: "POST" }); const st = d.status || {}; notify(st.update_available ? "Update verfügbar: " + st.latest_version : "Aktuell (" + (st.current_version || "—") + ")", "success"); } },
    { group: "Aktion", label: "Manuelles Config-Backup erstellen", run: async () => { await apiFetch("/api/backups/run", { method: "POST" }); notify("Backup-Snapshot erstellt", "success"); } }
  ];

  let cmdIndex = 0;
  let cmdFiltered = [];

  function switchToView(viewName) {
    const navBtn = document.querySelector('.nav-item[data-view="' + viewName + '"], [data-view="' + viewName + '"]');
    if (navBtn) {
      navBtn.click();
    } else if (typeof window.switchView === "function") {
      window.switchView(viewName);
    }
  }

  function openCommandPalette() {
    const modal = document.getElementById("cmd-palette-modal");
    const input = document.getElementById("cmd-palette-input");
    if (!modal || !input) return;
    modal.classList.remove("hidden");
    input.value = "";
    cmdIndex = 0;
    renderCommandPalette("");
    setTimeout(() => input.focus(), 20);
  }

  function closeCommandPalette() {
    const modal = document.getElementById("cmd-palette-modal");
    if (modal) modal.classList.add("hidden");
  }

  function renderCommandPalette(q) {
    const listEl = document.getElementById("cmd-palette-list");
    if (!listEl) return;
    const needle = (q || "").trim().toLowerCase();
    cmdFiltered = STATIC_COMMANDS.filter((c) => !needle || c.label.toLowerCase().includes(needle) || c.group.toLowerCase().includes(needle));
    if (cmdIndex >= cmdFiltered.length) cmdIndex = 0;
    if (cmdFiltered.length === 0) {
      listEl.innerHTML = '<div class="empty-state">Kein passender Befehl gefunden.</div>';
      return;
    }
    listEl.innerHTML = cmdFiltered.map((c, i) =>
      '<button type="button" class="cmd-item' + (i === cmdIndex ? ' active' : '') + '" data-cmd-idx="' + i + '">' +
        '<span>' + esc(c.label) + '</span>' +
        '<span class="cmd-group">' + esc(c.group) + '</span>' +
      '</button>'
    ).join("");
    listEl.querySelectorAll("[data-cmd-idx]").forEach((btn) => {
      btn.addEventListener("click", () => executeCommand(Number(btn.dataset.cmdIdx)));
    });
  }

  async function executeCommand(idx) {
    const item = cmdFiltered[idx];
    if (!item) return;
    closeCommandPalette();
    if (item.view) {
      switchToView(item.view);
    } else if (item.run) {
      try { await item.run(); } catch (e) { notify(e.message, "error"); }
    }
  }

  // --- Feature 3: Live TLS Verification for Cert-Deploy targets ---
  async function verifyDeployTargetTLS(targetId, targetName) {
    const modal = document.getElementById("tls-verify-modal");
    const title = document.getElementById("tls-verify-title");
    const body = document.getElementById("tls-verify-body");
    if (!modal || !body) return;
    title.textContent = "Live-TLS-Prüfung: " + (targetName || targetId);
    body.innerHTML = '<div class="empty-state">Führe TLS-Handshake durch…</div>';
    modal.classList.remove("hidden");
    try {
      const res = await apiFetch("/api/tls/deploy/targets/" + encodeURIComponent(targetId) + "/verify", { method: "POST" });
      if (!res.reachable) {
        body.innerHTML = '<div class="badge-error-box">' + esc(res.error || "Zielhost nicht erreichbar") + '</div>';
        return;
      }
      const matchBadge = res.local_fingerprint_sha256
        ? (res.matches_local
            ? '<span class="badge badge-ok">✓ Identisch mit lokalem Zertifikat</span>'
            : '<span class="badge badge-warn">⚠ Abweichung vom lokalen Zertifikat</span>')
        : '<span class="badge badge-type">Kein lokales Vergleichszertifikat</span>';
      body.innerHTML =
        '<div style="display:grid;gap:8px;font-size:13px">' +
          '<div>' + matchBadge + '</div>' +
          '<div><strong>Endpunkt:</strong> <code>' + esc(res.host) + ':' + esc(res.port) + '</code></div>' +
          '<div><strong>CN / Subject:</strong> ' + esc(res.subject_cn || "—") + '</div>' +
          '<div><strong>Aussteller:</strong> ' + esc(res.issuer || "—") + '</div>' +
          '<div><strong>Restlaufzeit:</strong> ' + esc(res.days_left) + ' Tage (bis ' + esc(fmtDateTime(res.not_after)) + ')</div>' +
          (res.dns_names && res.dns_names.length ? '<div><strong>SANs:</strong> <code>' + esc(res.dns_names.join(", ")) + '</code></div>' : '') +
          '<div><strong>SHA256 (Live):</strong> <code style="font-size:11px;word-break:break-all">' + esc(res.fingerprint_sha256 || "—") + '</code></div>' +
        '</div>';
    } catch (e) {
      body.innerHTML = '<div class="empty-state" style="color:var(--danger,#f43f5e)">' + esc(e.message) + '</div>';
    }
  }

  function injectTLSVerifyButtons() {
    document.querySelectorAll("#deploy-targets-tbody tr").forEach((tr) => {
      if (tr.querySelector(".btn-tls-verify") || tr.querySelector(".empty-state")) return;
      const runBtn = tr.querySelector("[data-deploy-run], [data-action='deploy-run'], button");
      const idSource = tr.querySelector("[data-id], [data-deploy-id], [data-deploy-run], [data-target-id]");
      let targetId = "";
      if (idSource) {
        targetId = idSource.dataset.deployId || idSource.dataset.deployRun || idSource.dataset.targetId || idSource.dataset.id || "";
      }
      if (!targetId) return;
      const actionTd = tr.querySelector("td.col-right") || tr.lastElementChild;
      if (!actionTd) return;
      const nameCell = tr.children[0];
      const name = (nameCell ? nameCell.textContent.trim().split("\n")[0] : targetId);
      const histBtn = document.createElement("button");
      histBtn.type = "button";
      histBtn.className = "btn btn-sm btn-ghost btn-tls-hist";
      histBtn.textContent = "Historie";
      histBtn.style.marginRight = "4px";
      histBtn.addEventListener("click", async () => {
        try {
          const data = await apiFetch("/api/tls/deploy/targets/" + encodeURIComponent(targetId) + "/history");
          const rows = (data.history || []).map((h) =>
            "<tr><td>" + esc(h.timestamp) + "</td><td>" + esc(h.trigger) + "</td><td>" + (h.success ? "OK" : "Fehler") + "</td><td>" + esc(h.message) + "</td></tr>"
          ).join("") || '<tr><td colspan="4" class="empty-state">Noch keine Deploy-Versuche gespeichert.</td></tr>';
          const dlg = document.createElement("div");
          dlg.className = "modal-backdrop";
          dlg.innerHTML = '<div class="modal-card" style="max-width:720px;width:95%"><div class="modal-header"><h3>Deploy-Historie: ' + esc(name) + '</h3><button type="button" class="btn btn-sm btn-ghost dlg-close">Schließen</button></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Zeit</th><th>Auslöser</th><th>Status</th><th>Meldung</th></tr></thead><tbody>' + rows + '</tbody></table></div></div>';
          dlg.querySelector(".dlg-close").addEventListener("click", () => dlg.remove());
          dlg.addEventListener("click", (ev) => { if (ev.target === dlg) dlg.remove(); });
          document.body.appendChild(dlg);
        } catch (err) {
          notify("Historie Fehler: " + err.message, "error");
        }
      });

      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "btn btn-sm btn-ghost btn-tls-test";
      testBtn.textContent = "Test";
      testBtn.style.marginRight = "4px";
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true;
        try {
          const res = await apiFetch("/api/tls/deploy/targets/" + encodeURIComponent(targetId) + "/test", { method: "POST" });
          notify(res.message || "Dry-Run erfolgreich", "success");
        } catch (err) {
          notify("Dry-Run fehlgeschlagen: " + err.message, "error");
        } finally {
          testBtn.disabled = false;
        }
      });

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-ghost btn-tls-verify";
      btn.textContent = "TLS prüfen";
      btn.style.marginRight = "4px";
      btn.addEventListener("click", () => verifyDeployTargetTLS(targetId, name));
      actionTd.insertBefore(histBtn, actionTd.firstChild || runBtn);
      actionTd.insertBefore(testBtn, histBtn);
      actionTd.insertBefore(btn, testBtn);
    });
  }

  // --- Feature 4: Cluster Full Update Cascade (Primary -> Secondaries) ---
  async function runClusterFullUpdate() {
    const modal = document.getElementById("cluster-update-modal");
    const body = document.getElementById("cluster-update-body");
    if (!modal || !body) return;
    modal.classList.remove("hidden");
    body.innerHTML = '<div class="muted">Prüfe Primary-Status &amp; GitHub Releases…</div>';

    try {
      let updData = await apiFetch("/api/updater");
      let st = updData.status || {};
      if (!st.latest_version) {
        try {
          updData = await apiFetch("/api/updater/check", { method: "POST" });
          st = updData.status || {};
        } catch (chkErr) {
          body.innerHTML = '<div style="color:var(--danger,#f43f5e)">GitHub-Update-Prüfung fehlgeschlagen: ' + esc(chkErr.message) + '</div>';
          return;
        }
      }
      const canPrimary = st.update_available && st.can_self_update && st.has_sha256sums && st.deb_asset_name;

      if (canPrimary) {
        const prevVer = (st.current_version || "").replace(/^v/, "");
        const targetVer = (st.latest_version || "").replace(/^v/, "");
        body.innerHTML = '<div class="muted"><strong>Schritt 1/2:</strong> Starte Primary-Update auf <code>' + esc(st.latest_version) + '</code>…</div>';
        await apiFetch("/api/updater/install", { method: "POST" });

        let primaryOk = false;
        let sawRestart = false;
        let lastErr = "";
        for (let i = 0; i < 45; i++) {
          await new Promise((r) => setTimeout(r, 2500));
          try {
            const poll = await apiFetch("/api/updater");
            const pst = poll.status || {};
            const curVer = (pst.current_version || "").replace(/^v/, "");
            body.innerHTML = '<div class="muted"><strong>Schritt 1/2:</strong> Primary-Update läuft (<code>' + esc(pst.install_phase || "warte") + '</code>)…</div>';
            if (curVer && ((targetVer && curVer === targetVer) || (prevVer && curVer !== prevVer))) {
              primaryOk = true;
              break;
            }
            if (!pst.install_pending && (pst.install_phase === "error" || pst.install_phase === "rolled_back")) {
              lastErr = pst.last_install_err || "Primary-Update fehlgeschlagen";
              break;
            }
            if (sawRestart && !pst.install_pending && pst.install_phase === "done") {
              primaryOk = true;
              break;
            }
          } catch (_) {
            sawRestart = true;
            body.innerHTML = '<div class="muted"><strong>Schritt 1/2:</strong> Primary startet neu — warte auf Verbindung…</div>';
          }
        }
        if (!primaryOk) {
          body.innerHTML = '<div style="color:var(--danger,#f43f5e)">Primary-Update abgebrochen (Secondaries wurden nicht gestartet): ' + esc(lastErr || "Zeitüberschreitung") + '</div>';
          return;
        }
      } else if (st.update_available && !st.can_self_update) {
        body.innerHTML = '<div style="color:var(--warn,#f59e0b);margin-bottom:6px">Primary kann auf diesem Host nicht automatisch aktualisiert werden (kein aktiver systemd-Updater). Aktualisiere Secondary-Nodes…</div>';
      }

      body.innerHTML += '<div class="muted"><strong>Schritt 2/2:</strong> Stoße Secondary-Nodes an…</div>';
      const peerRes = await apiFetch("/api/cluster/update-peers", { method: "POST" });
      const results = peerRes.results || [];
      if (results.length === 0) {
        body.innerHTML = '<div class="badge badge-ok">Primary ist aktuell (' + esc(st.current_version || "—") + '). Keine aktivierten Secondary-Push-Nodes konfiguriert.</div>';
        return;
      }
      const rows = results.map((r) =>
        '<div style="display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px solid var(--border)">' +
          '<strong>' + esc(r.peer_name || r.peer_id) + '</strong>' +
          '<span style="color:' + (r.success ? "#10b981" : "#f43f5e") + '">' + esc(r.message || (r.success ? "Gestartet" : "Fehler")) + '</span>' +
        '</div>'
      ).join("");
      body.innerHTML =
        '<div class="badge badge-ok" style="margin-bottom:6px">' + (canPrimary ? "Primary &amp; Secondaries angestoßen" : "Primary bereits aktuell · Secondaries angestoßen") + '</div>' +
        rows;
    } catch (e) {
      body.innerHTML = '<div style="color:var(--danger,#f43f5e)">' + esc(e.message) + '</div>';
    }
  }

  // --- Feature 5: Scoped API Tokens ---
  async function loadAPITokens() {
    const tbody = document.getElementById("api-tokens-tbody");
    const count = document.getElementById("api-tokens-count");
    if (!tbody) return;
    try {
      const data = await apiFetch("/api/auth/tokens");
      const list = data.tokens || [];
      if (count) count.textContent = list.length + (list.length === 1 ? " Token" : " Tokens");
      if (list.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Noch keine API-Tokens erstellt.</td></tr>';
        return;
      }
      tbody.innerHTML = list.map((t) =>
        '<tr>' +
          '<td><strong>' + esc(t.name) + '</strong></td>' +
          '<td><code>' + esc(t.prefix) + '</code></td>' +
          '<td>' + (t.scopes || []).map((s) => '<span class="badge badge-type" style="margin-right:4px">' + esc(s) + '</span>').join("") + '</td>' +
          '<td class="muted">' + esc(t.last_used_at ? fmtDateTime(t.last_used_at) : "Nie") + '</td>' +
          '<td class="col-right"><button type="button" class="btn btn-sm btn-danger-ghost" data-del-token="' + esc(t.id) + '">Widerrufen</button></td>' +
        '</tr>'
      ).join("");
      tbody.querySelectorAll("[data-del-token]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await apiFetch("/api/auth/tokens/" + encodeURIComponent(btn.dataset.delToken), { method: "DELETE" });
            notify("API-Token widerrufen", "success");
            loadAPITokens();
          } catch (e) { notify(e.message, "error"); }
        });
      });
    } catch (_) {}
  }

  // --- Feature 6: Config Audit Log & Backup Diff ---
  async function loadAuditLog() {
    const listEl = document.getElementById("audit-log-list");
    if (!listEl) return;
    try {
      const data = await apiFetch("/api/audit");
      const entries = data.entries || [];
      if (entries.length === 0) {
        listEl.innerHTML = '<div class="empty-state">Noch keine Konfigurationsänderungen seit dem letzten Start protokolliert.</div>';
        return;
      }
      listEl.innerHTML = entries.map((e) => {
        const badges = (e.sections || []).map((s) => '<span class="badge badge-type">' + esc(s) + '</span>').join(" ");
        const diffs = (e.changes || []).map((c) =>
          '<div class="audit-diff-row"><code>' + esc(c.path) + '</code>: ' +
          '<span class="audit-before">' + esc(c.before || "—") + '</span> → ' +
          '<span class="audit-after">' + esc(c.after || "—") + '</span></div>'
        ).join("");
        return '<div class="audit-entry">' +
          '<div class="audit-entry-head"><span>' + esc(fmtDateTime(e.timestamp)) + '</span><span>' + badges + '</span></div>' +
          diffs +
        '</div>';
      }).join("");
    } catch (_) {}
  }

  async function openBackupDiff(name) {
    const modal = document.getElementById("backup-diff-modal");
    const title = document.getElementById("backup-diff-title");
    const body = document.getElementById("backup-diff-body");
    if (!modal || !body) return;
    title.textContent = "Diff: " + name + " → Live-Config";
    body.innerHTML = '<div class="empty-state">Berechne Unterschiede…</div>';
    modal.classList.remove("hidden");
    try {
      const data = await apiFetch("/api/backups/diff?name=" + encodeURIComponent(name));
      const changes = data.changes || [];
      if (changes.length === 0) {
        body.innerHTML = '<div class="empty-state">Keine Unterschiede zur aktuellen Live-Konfiguration.</div>';
        return;
      }
      body.innerHTML = changes.map((c) =>
        '<div class="audit-diff-row" style="padding:6px 0;border-bottom:1px solid var(--border)">' +
          '<code>' + esc(c.path) + '</code><br>' +
          '<span class="audit-before">Snapshot: ' + esc(c.before || "—") + '</span><br>' +
          '<span class="audit-after">Live: ' + esc(c.after || "—") + '</span>' +
        '</div>'
      ).join("");
    } catch (e) {
      body.innerHTML = '<div class="empty-state" style="color:var(--danger,#f43f5e)">' + esc(e.message) + '</div>';
    }
  }

  function injectBackupDiffButtons() {
    document.querySelectorAll("#backup-list-tbody tr, #backups-tbody tr").forEach((tr) => {
      if (tr.querySelector(".btn-backup-diff") || tr.querySelector(".empty-state")) return;
      const dl = tr.querySelector('a[href*="/api/backups/"]');
      if (!dl) return;
      const m = (dl.getAttribute("href") || "").match(/\/api\/backups\/([^/]+)\/download/);
      if (!m) return;
      const name = decodeURIComponent(m[1]);
      const actionTd = tr.querySelector("td.col-right") || tr.lastElementChild;
      if (!actionTd) return;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-ghost btn-backup-diff";
      btn.textContent = "Diff";
      btn.style.marginRight = "4px";
      btn.addEventListener("click", () => openBackupDiff(name));
      actionTd.insertBefore(btn, actionTd.firstChild);
    });
  }

  // --- Feature 7: Cluster Node Versions Table in #view-updates ---
  async function loadUpdateNodeVersions() {
    const tbody = document.getElementById("upd-nodes-tbody");
    const countEl = document.getElementById("upd-nodes-count");
    if (!tbody) return;
    try {
      const [clusterData, updData] = await Promise.all([
        apiFetch("/api/cluster"),
        apiFetch("/api/updater").catch(() => ({}))
      ]);
      const cfg = clusterData.config || {};
      const st = clusterData.status || {};
      const updSt = updData.status || {};
      const latestNorm = (updSt.latest_version || "").replace(/^v/, "");
      const selfVer = (st.version || updSt.current_version || "").replace(/^v/, "");
      const refVer = latestNorm || selfVer;

      const rows = [];
      const selfRole = cfg.role === "primary" ? "Primary (dieser Server)" : cfg.role === "secondary" ? "Secondary (dieser Server)" : "Standalone (dieser Server)";
      const selfOutdated = refVer && selfVer && latestNorm && selfVer !== latestNorm;
      rows.push(
        '<tr>' +
          '<td><strong>' + esc(cfg.node_name || cfg.node_id || "Dieser Server") + '</strong></td>' +
          '<td class="muted">' + esc(selfRole) + (cfg.site_label ? " · " + esc(cfg.site_label) : "") + '</td>' +
          '<td><code>' + esc(selfVer ? "v" + selfVer : "—") + '</code></td>' +
          '<td>' + (selfOutdated
            ? '<span class="badge badge-warn">Update verfügbar (v' + esc(latestNorm) + ')</span>'
            : '<span class="badge badge-ok">● Aktuell</span>') + '</td>' +
        '</tr>'
      );

      const nodes = st.nodes || [];
      const peers = cfg.peers || [];

      function resolveNodeUrl(n) {
        const nameLower = String(n.node_name || "").toLowerCase();
        const idLower = String(n.node_id || "").toLowerCase();
        const match = peers.find((p) => {
          const pn = String(p.name || "").toLowerCase();
          const pid = String(p.id || "").toLowerCase();
          const pu = String(p.url || "").toLowerCase();
          return (nameLower && pn === nameLower) ||
            (idLower && pid === idLower) ||
            (n.remote_ip && pu.includes(String(n.remote_ip).toLowerCase()));
        });
        if (match && match.url) {
          return String(match.url).replace(/\/+$/, "");
        }
        if (n.remote_ip) {
          const proto = window.location.protocol === "https:" ? "https:" : "http:";
          const port = window.location.port ? ":" + window.location.port : "";
          const host = String(n.remote_ip).includes(":") ? "[" + n.remote_ip + "]" : n.remote_ip;
          return proto + "//" + host + port;
        }
        return "";
      }

      // Self row gets a subtle placeholder cell in the Connect column
      rows[0] = rows[0].replace(
        '</tr>',
        '<td class="col-right"><span class="muted" style="font-size:12px">Lokal</span></td></tr>'
      );

      nodes.forEach((n) => {
        const nv = (n.version || "").replace(/^v/, "");
        const roleLabel = n.site_label ? "Secondary · " + n.site_label : "Secondary";
        const baseUrl = resolveNodeUrl(n);
        let badge;
        if (!n.online) {
          badge = '<span class="badge badge-error">Offline</span>';
        } else if (refVer && nv && nv !== refVer) {
          badge = '<span class="badge badge-warn">Abweichend (Ziel: v' + esc(refVer) + ')</span>';
        } else if (nv) {
          badge = '<span class="badge badge-ok">● Aktuell</span>';
        } else {
          badge = '<span class="badge badge-type">Unbekannt</span>';
        }
        const actions = baseUrl
          ? '<a class="btn btn-sm btn-ghost" href="' + esc(baseUrl) + '" target="_blank" rel="noopener noreferrer" title="Webinterface von ' + esc(n.node_name || n.node_id) + ' öffnen">Öffnen ↗</a> ' +
            '<a class="btn btn-sm btn-primary" href="' + esc(baseUrl) + '/#settings" target="_blank" rel="noopener noreferrer" title="Direkt zu den Einstellungen dieses Secondary-Nodes">Einstellungen ↗</a>'
          : '<span class="muted" style="font-size:12px">Keine URL</span>';
        rows.push(
          '<tr>' +
            '<td><strong>' + esc(n.node_name || n.node_id) + '</strong>' + (n.remote_ip ? '<div class="muted" style="font-size:11px"><code>' + esc(n.remote_ip) + '</code></div>' : '') + '</td>' +
            '<td class="muted">' + esc(roleLabel) + '</td>' +
            '<td><code>' + esc(nv ? "v" + nv : "—") + '</code></td>' +
            '<td>' + badge + '</td>' +
            '<td class="col-right" style="white-space:nowrap">' + actions + '</td>' +
          '</tr>'
        );
      });

      tbody.innerHTML = rows.join("");
      if (countEl) {
        const total = 1 + nodes.length;
        countEl.textContent = total + (total === 1 ? " Node" : " Nodes");
      }
    } catch (e) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state" style="color:var(--danger,#f43f5e)">' + esc(e.message) + '</td></tr>';
    }
  }

  // --- Wiring ---
  function initFeatures() {
    // Ctrl+K / Cmd+K Command Palette
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openCommandPalette();
      } else if (e.key === "Escape") {
        ["cmd-palette-modal", "client-diagnose-modal", "tls-verify-modal", "cluster-update-modal", "backup-diff-modal"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.classList.add("hidden");
        });
      }
    });
    const cmdBtn = document.getElementById("btn-cmd-palette");
    if (cmdBtn) cmdBtn.addEventListener("click", openCommandPalette);
    const cmdInput = document.getElementById("cmd-palette-input");
    if (cmdInput) {
      cmdInput.addEventListener("input", () => { cmdIndex = 0; renderCommandPalette(cmdInput.value); });
      cmdInput.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") { e.preventDefault(); cmdIndex = (cmdIndex + 1) % Math.max(1, cmdFiltered.length); renderCommandPalette(cmdInput.value); }
        else if (e.key === "ArrowUp") { e.preventDefault(); cmdIndex = (cmdIndex - 1 + Math.max(1, cmdFiltered.length)) % Math.max(1, cmdFiltered.length); renderCommandPalette(cmdInput.value); }
        else if (e.key === "Enter") { e.preventDefault(); executeCommand(cmdIndex); }
      });
    }
    const cmdModal = document.getElementById("cmd-palette-modal");
    if (cmdModal) cmdModal.addEventListener("click", (e) => { if (e.target === cmdModal) closeCommandPalette(); });

    // Modal close buttons
    const closeMap = {
      "btn-close-client-diag": "client-diagnose-modal",
      "btn-close-tls-verify": "tls-verify-modal",
      "btn-close-cluster-upd": "cluster-update-modal",
      "btn-close-backup-diff": "backup-diff-modal"
    };
    Object.keys(closeMap).forEach((btnId) => {
      const btn = document.getElementById(btnId);
      const modal = document.getElementById(closeMap[btnId]);
      if (btn && modal) btn.addEventListener("click", () => modal.classList.add("hidden"));
      if (modal) modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.add("hidden"); });
    });

    // Client Diagnose window pills & refresh
    document.querySelectorAll("#diag-client-windows .pill").forEach((pill) => {
      pill.addEventListener("click", () => openClientDiagnose(diagClient, diagLabel, Number(pill.dataset.window)));
    });
    const diagRefresh = document.getElementById("btn-refresh-client-diag");
    if (diagRefresh) diagRefresh.addEventListener("click", refreshClientDiagnose);

    // Cluster Full Update button
    const clusterAllBtn = document.getElementById("btn-cluster-update-all");
    if (clusterAllBtn) clusterAllBtn.addEventListener("click", runClusterFullUpdate);

    // API Token form
    const tokForm = document.getElementById("api-token-form");
    if (tokForm) {
      tokForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const name = document.getElementById("api-token-name").value.trim();
        const scopes = Array.from(document.querySelectorAll(".api-token-scope:checked")).map((c) => c.value);
        try {
          const data = await apiFetch("/api/auth/tokens", { method: "POST", body: { name, scopes } });
          document.getElementById("api-token-name").value = "";
          const box = document.getElementById("api-token-created-box");
          const val = document.getElementById("api-token-created-value");
          if (box && val) {
            val.textContent = data.token || "";
            box.classList.remove("hidden");
          }
          notify("API-Token erstellt", "success");
          loadAPITokens();
        } catch (err) {
          notify(err.message, "error");
        }
      });
    }
    const copyTokBtn = document.getElementById("btn-copy-api-token");
    if (copyTokBtn) {
      copyTokBtn.addEventListener("click", async () => {
        const val = document.getElementById("api-token-created-value");
        if (!val || !val.textContent) return;
        try {
          await navigator.clipboard.writeText(val.textContent);
          notify("Token kopiert", "success");
        } catch (_) {
          notify("Bitte manuell kopieren", "error");
        }
      });
    }

    // Audit Log & Update Node Versions refresh
    const auditBtn = document.getElementById("btn-audit-refresh");
    if (auditBtn) auditBtn.addEventListener("click", loadAuditLog);
    const updNodesBtn = document.getElementById("btn-upd-nodes-refresh");
    if (updNodesBtn) updNodesBtn.addEventListener("click", loadUpdateNodeVersions);

    // --- Extended Auto-Deploy target fields (SSH / Webhook) ---
    const deployTypeSel = document.getElementById("deploy-type");
    const syncDeployExtFields = () => {
      const t = deployTypeSel ? deployTypeSel.value : "";
      const isSSH = t === "ssh";
      const isWH = t === "webhook";
      ["deploy-ssh-certpath-field", "deploy-ssh-keypath-field", "deploy-ssh-reload-field"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.classList.toggle("hidden", !isSSH);
      });
      ["deploy-webhook-secret-field", "deploy-p12-pwd-field", "deploy-webhook-template-field"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.classList.toggle("hidden", !isWH);
      });
    };
    if (deployTypeSel) {
      deployTypeSel.addEventListener("change", syncDeployExtFields);
      syncDeployExtFields();
    }

    // --- Updater: Pre-Release channel + 1-Click Rollback ---
    const updRollbackBtn = document.getElementById("upd-rollback-btn");
    const updPreRelBox = document.getElementById("upd-include-prereleases");
    async function refreshUpdaterExtras() {
      try {
        const data = await apiFetch("/api/updater");
        if (updPreRelBox && data.config) updPreRelBox.checked = !!data.config.include_prereleases;
        if (updRollbackBtn && data.status) {
          updRollbackBtn.classList.toggle("hidden", !data.status.has_rollback);
          const v = data.status.rollback_version ? ` (${data.status.rollback_version})` : "";
          updRollbackBtn.textContent = `1-Klick-Rollback${v}`;
        }
      } catch (_) {}
    }
    if (updRollbackBtn) {
      updRollbackBtn.addEventListener("click", async () => {
        if (!confirm("Möchtest du LocalDNS wirklich auf die gesicherte Vorgänger-Version zurückrollen?")) return;
        try {
          const res = await apiFetch("/api/updater/rollback", { method: "POST" });
          notify(res.message || "Rollback angefordert", "success");
        } catch (err) {
          notify("Rollback fehlgeschlagen: " + err.message, "error");
        }
      });
    }
    if (updPreRelBox) {
      updPreRelBox.addEventListener("change", async () => {
        try {
          const cur = await apiFetch("/api/updater");
          const cfg = Object.assign({}, cur.config || {}, { include_prereleases: updPreRelBox.checked });
          await apiFetch("/api/updater", { method: "PUT", body: JSON.stringify(cfg) });
          notify(updPreRelBox.checked ? "Pre-Release-Kanal aktiviert" : "Nur stabile Releases aktiv", "success");
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
    }

    // --- Home Assistant MQTT Settings Card ---
    function mountMQTTCard() {
      if (document.getElementById("mqtt-settings-card")) return;
      const settingsView = document.getElementById("view-settings");
      if (!settingsView) return;
      const card = document.createElement("article");
      card.className = "card";
      card.id = "mqtt-settings-card";
      card.style.marginTop = "16px";
      card.innerHTML = `
        <div class="card-header">
          <h3>Home Assistant MQTT</h3>
          <span class="badge badge-muted">Auto-Discovery</span>
        </div>
        <p class="muted card-desc">Veröffentlicht Live-Kennzahlen (Queries, Block-Rate, Cache-Hit-Rate, Clients, TLS-Laufzeit) und einen Ad-Blocking-Schalter direkt an Home Assistant.</p>
        <form class="form-grid" id="mqtt-form">
          <div class="field field-wide">
            <label class="checkbox-label"><input type="checkbox" id="mqtt-enabled"> <span><strong>MQTT-Integration aktivieren</strong></span></label>
          </div>
          <div class="field">
            <label for="mqtt-broker">Broker-URL</label>
            <input type="text" id="mqtt-broker" placeholder="tcp://192.168.1.10:1883">
          </div>
          <div class="field">
            <label for="mqtt-base-topic">Base-Topic</label>
            <input type="text" id="mqtt-base-topic" placeholder="localdns">
          </div>
          <div class="field">
            <label for="mqtt-username">Benutzername (optional)</label>
            <input type="text" id="mqtt-username" autocomplete="off">
          </div>
          <div class="field">
            <label for="mqtt-password">Passwort (optional)</label>
            <input type="password" id="mqtt-password" placeholder="Leer lassen zum Behalten" autocomplete="new-password">
          </div>
          <div class="field">
            <label for="mqtt-discovery">Discovery-Prefix</label>
            <input type="text" id="mqtt-discovery" placeholder="homeassistant">
          </div>
          <div class="field">
            <label for="mqtt-interval">Intervall (Sekunden)</label>
            <input type="number" id="mqtt-interval" min="5" max="3600" value="30">
          </div>
          <div class="field-actions field-wide">
            <button type="submit" class="btn btn-primary">MQTT speichern</button>
            <button type="button" class="btn btn-secondary" id="mqtt-test-btn">Verbindung testen</button>
          </div>
        </form>`;
      settingsView.appendChild(card);

      const loadMQTT = async () => {
        try {
          const data = await apiFetch("/api/mqtt");
          const c = data.config || {};
          document.getElementById("mqtt-enabled").checked = !!c.enabled;
          document.getElementById("mqtt-broker").value = c.broker || "";
          document.getElementById("mqtt-base-topic").value = c.base_topic || "localdns";
          document.getElementById("mqtt-username").value = c.username || "";
          document.getElementById("mqtt-discovery").value = c.discovery_prefix || "homeassistant";
          document.getElementById("mqtt-interval").value = c.publish_interval_sec || 30;
          document.getElementById("mqtt-password").value = "";
        } catch (_) {}
      };
      card.querySelector("#mqtt-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const payload = {
            enabled: document.getElementById("mqtt-enabled").checked,
            broker: document.getElementById("mqtt-broker").value.trim(),
            base_topic: document.getElementById("mqtt-base-topic").value.trim(),
            username: document.getElementById("mqtt-username").value.trim(),
            password: document.getElementById("mqtt-password").value,
            discovery_prefix: document.getElementById("mqtt-discovery").value.trim(),
            publish_interval_sec: parseInt(document.getElementById("mqtt-interval").value, 10) || 30,
          };
          await apiFetch("/api/mqtt", { method: "PUT", body: JSON.stringify(payload) });
          document.getElementById("mqtt-password").value = "";
          notify("MQTT-Einstellungen gespeichert", "success");
        } catch (err) {
          notify("MQTT Fehler: " + err.message, "error");
        }
      });
      card.querySelector("#mqtt-test-btn").addEventListener("click", async () => {
        try {
          const payload = {
            broker: document.getElementById("mqtt-broker").value.trim(),
            username: document.getElementById("mqtt-username").value.trim(),
            password: document.getElementById("mqtt-password").value,
          };
          const res = await apiFetch("/api/mqtt/test", { method: "POST", body: JSON.stringify(payload) });
          notify(res.message || "MQTT verbunden", "success");
        } catch (err) {
          notify("MQTT Test fehlgeschlagen: " + err.message, "error");
        }
      });
      loadMQTT();
    }

    // --- Mount MikroTik Write-Back-All, Cache Inspector, TOTP 2FA, and PKCS#12 Export ---
    function mountExtraCards() {
      // 1. MikroTik: Alle Gerätenamen zurückschreiben
      const mtView = document.getElementById("view-mikrotik");
      if (mtView && !document.getElementById("btn-mt-write-all")) {
        const hdr = mtView.querySelector(".card-header");
        if (hdr) {
          const b = document.createElement("button");
          b.type = "button";
          b.id = "btn-mt-write-all";
          b.className = "btn btn-sm btn-secondary";
          b.textContent = "Alle Namen zu MikroTik schreiben";
          b.addEventListener("click", async () => {
            b.disabled = true;
            try {
              const res = await apiFetch("/api/mikrotik/write-back-all", { method: "POST" });
              notify(`MikroTik: ${res.ok_count || 0} OK, ${res.error_count || 0} Fehler`, (res.error_count || 0) > 0 ? "warning" : "success");
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            } finally {
              b.disabled = false;
            }
          });
          hdr.appendChild(b);
        }
      }

      // 2. Certificates: PKCS#12 (.p12) Export
      const certView = document.getElementById("view-certificates");
      if (certView && !document.getElementById("btn-export-p12")) {
        const hdr = certView.querySelector(".card-header");
        if (hdr) {
          const b = document.createElement("button");
          b.type = "button";
          b.id = "btn-export-p12";
          b.className = "btn btn-sm btn-secondary";
          b.textContent = "PKCS#12 (.p12) exportieren";
          b.addEventListener("click", async () => {
            const pw = prompt("Optionales Passwort für die .p12-Datei (leer = ohne Passwort):", "");
            if (pw === null) return;
            try {
              const r = await fetch("/api/tls/export/p12", {
                method: "POST",
                headers: Object.assign({ "Content-Type": "application/json" }, CSRF),
                body: JSON.stringify({ password: pw }),
              });
              if (!r.ok) throw new Error(await r.text());
              const blob = await r.blob();
              const a = document.createElement("a");
              a.href = URL.createObjectURL(blob);
              a.download = "localdns.p12";
              a.click();
              URL.revokeObjectURL(a.href);
              notify("PKCS#12 (.p12) heruntergeladen", "success");
            } catch (err) {
              notify("Export fehlgeschlagen: " + err.message, "error");
            }
          });
          hdr.appendChild(b);
        }
      }

      // 3. Diagnostics: DNS-Cache-Inspektor
      const diagView = document.getElementById("view-diagnostics");
      if (diagView && !document.getElementById("cache-inspector-card")) {
        const card = document.createElement("article");
        card.className = "card";
        card.id = "cache-inspector-card";
        card.style.marginTop = "16px";
        card.innerHTML = '<div class="card-header"><h3>DNS-Cache-Inspektor</h3><div style="display:flex;gap:8px"><input type="text" id="cache-search" placeholder="Domain filtern…" style="max-width:220px"><button type="button" class="btn btn-sm btn-ghost" id="btn-cache-refresh">Aktualisieren</button></div></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Domain</th><th>Typ</th><th>Rest-TTL</th><th>Hits</th><th class="col-right">Aktion</th></tr></thead><tbody id="cache-inspector-tbody"><tr><td colspan="5" class="empty-state">Auf Aktualisieren klicken…</td></tr></tbody></table></div>';
        diagView.appendChild(card);
        const loadCache = async () => {
          const q = (document.getElementById("cache-search").value || "").trim();
          try {
            const data = await apiFetch("/api/cache/entries?q=" + encodeURIComponent(q) + "&limit=150");
            const tbody = document.getElementById("cache-inspector-tbody");
            const rows = (data.entries || []).map((e) =>
              `<tr><td>${esc(e.domain)}</td><td>${esc(e.type)}</td><td>${e.stale ? "stale" : e.ttl_remaining + "s"}</td><td>${e.hits}</td><td class="col-right"><button type="button" class="btn btn-xs btn-ghost" data-cache-del="${esc(e.domain)}">Leeren</button></td></tr>`
            ).join("");
            tbody.innerHTML = rows || '<tr><td colspan="5" class="empty-state">Keine passenden Cache-Einträge.</td></tr>';
            tbody.querySelectorAll("[data-cache-del]").forEach((btn) => {
              btn.addEventListener("click", async () => {
                const dom = btn.dataset.cacheDel;
                await apiFetch("/api/cache/entries?domain=" + encodeURIComponent(dom), { method: "DELETE" });
                notify(`Cache für ${dom} geleert`, "success");
                loadCache();
              });
            });
          } catch (err) {
            notify("Cache Fehler: " + err.message, "error");
          }
        };
        card.querySelector("#btn-cache-refresh").addEventListener("click", loadCache);
        card.querySelector("#cache-search").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); loadCache(); } });
      }

      // 4. Settings: 2FA (TOTP)
      const settingsView = document.getElementById("view-settings");
      if (settingsView && !document.getElementById("totp-settings-card")) {
        const card = document.createElement("article");
        card.className = "card";
        card.id = "totp-settings-card";
        card.style.marginTop = "16px";
        card.innerHTML = '<div class="card-header"><h3>Zwei-Faktor-Authentifizierung (2FA / TOTP)</h3><span class="badge" id="totp-status-badge">Prüfe…</span></div><p class="muted card-desc">Schützt das Web-UI zusätzlich zum Passwort mit einem 6-stelligen Code aus einer Authenticator-App (z. B. Bitwarden, Aegis, Google Authenticator).</p><div id="totp-setup-area" class="hidden" style="margin:12px 0"><img id="totp-qr-img" alt="TOTP QR" style="background:#fff;padding:8px;border-radius:8px;max-width:180px"><div class="muted" style="margin:8px 0">Secret: <code id="totp-secret-text"></code></div><div style="display:flex;gap:8px;flex-wrap:wrap"><input type="text" id="totp-verify-code" placeholder="6-stelliger Code" maxlength="6" style="max-width:160px"><button type="button" class="btn btn-primary" id="btn-totp-confirm">2FA aktivieren</button></div></div><div style="display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-secondary" id="btn-totp-start">2FA einrichten</button><button type="button" class="btn btn-danger hidden" id="btn-totp-disable">2FA deaktivieren</button></div>';
        settingsView.appendChild(card);
        let pendingSecret = "";
        const refreshTOTP = async () => {
          try {
            const st = await apiFetch("/api/auth/totp");
            const badge = document.getElementById("totp-status-badge");
            badge.textContent = st.enabled ? "Aktiv" : "Inaktiv";
            badge.className = st.enabled ? "badge badge-ok" : "badge badge-muted";
            document.getElementById("btn-totp-disable").classList.toggle("hidden", !st.enabled);
          } catch (_) {}
        };
        card.querySelector("#btn-totp-start").addEventListener("click", async () => {
          try {
            const res = await apiFetch("/api/auth/totp/setup", { method: "POST" });
            pendingSecret = res.secret;
            document.getElementById("totp-qr-img").src = res.qr_data_url;
            document.getElementById("totp-secret-text").textContent = res.secret;
            document.getElementById("totp-setup-area").classList.remove("hidden");
          } catch (err) {
            notify("2FA Setup fehlgeschlagen: " + err.message, "error");
          }
        });
        card.querySelector("#btn-totp-confirm").addEventListener("click", async () => {
          try {
            await apiFetch("/api/auth/totp/enable", { method: "POST", body: { secret: pendingSecret, code: document.getElementById("totp-verify-code").value.trim() } });
            document.getElementById("totp-setup-area").classList.add("hidden");
            notify("2FA (TOTP) erfolgreich aktiviert", "success");
            refreshTOTP();
          } catch (err) {
            notify("Code ungültig: " + err.message, "error");
          }
        });
        card.querySelector("#btn-totp-disable").addEventListener("click", async () => {
          const code = prompt("Bitte aktuellen 6-stelligen 2FA-Code zum Deaktivieren eingeben:", "");
          if (code === null) return;
          try {
            await apiFetch("/api/auth/totp/disable", { method: "POST", body: { code: code.trim() } });
            notify("2FA deaktiviert", "success");
            refreshTOTP();
          } catch (err) {
            notify("Fehler: " + err.message, "error");
          }
        });
        refreshTOTP();
      }

      // 4b. Settings: Offline-Lizenzkey (Ed25519)
      if (settingsView && !document.getElementById("license-settings-card")) {
        const lCard = document.createElement("article");
        lCard.className = "card";
        lCard.id = "license-settings-card";
        lCard.style.marginTop = "16px";
        lCard.innerHTML = '<div class="card-header"><h3>Lizenz (Offline-Key)</h3><span class="badge badge-muted" id="lic-tier-badge">Free</span></div><p class="muted card-desc" id="lic-desc">Offline Ed25519-Lizenzprüfung — kein Lizenzserver, kein Phone-Home.</p><div id="lic-status-box" class="muted" style="margin-bottom:10px;font-size:13px">Lade Lizenzstatus…</div><div class="field"><label for="license-key-input">Offline-Lizenzkey (<code>LDNS1.…</code>)</label><textarea id="license-key-input" rows="2" placeholder="LDNS1.eyJ…"></textarea></div><div class="field-actions" style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-primary" id="btn-lic-save">Lizenzkey aktivieren</button><button type="button" class="btn btn-danger hidden" id="btn-lic-delete">Lizenz entfernen</button><a id="btn-lic-buy" class="btn btn-secondary hidden" target="_blank" rel="noopener noreferrer">Pro-Key holen</a></div>';
        settingsView.appendChild(lCard);
        const loadLicense = async () => {
          try {
            const d = await apiFetch("/api/license");
            const st = d.status || {};
            const descEl = document.getElementById("lic-desc");
            if (descEl) {
              if (st.enforced && !st.active) {
                descEl.innerHTML = 'Offline Ed25519-Lizenzprüfung — kein Lizenzserver, kein Phone-Home. <strong>Free-Modus aktiv:</strong> max. 1 TLS-Zertifikat, 1 Auto-Deploy-Ziel, 2 Gruppen, 3 Uptime-Hosts. Pro schaltet Cluster, MQTT, Fokus-Modus, Gruppen-Upstreams, Threat Auto-Block und unbegrenzte Einträge frei.';
              } else {
                descEl.textContent = 'Offline Ed25519-Lizenzprüfung — kein Lizenzserver, kein Phone-Home.';
              }
            }
            const badge = document.getElementById("lic-tier-badge");
            const isOwner = Boolean(st.active && (st.is_owner || st.tier === "owner"));
            const tierLabel = isOwner ? "Owner" : (st.tier === "business" ? "Business" : (st.tier === "pro" ? "Pro" : "Free"));
            badge.textContent = st.active ? tierLabel : (st.expired ? "Abgelaufen" : "Free");
            badge.className = st.active ? "badge badge-ok" : (st.expired ? "badge badge-warn" : "badge badge-muted");
            const lines = [];
            if (d.key_preview) lines.push("Aktiver Key: <code>" + esc(d.key_preview) + "</code>");
            if (st.active) {
              if (isOwner) {
                lines.push("<strong>Owner-Status aktiv</strong> — Voller, unbegrenzter Zugriff auf alle aktuellen und künftigen Funktionen.");
              }
              if (st.license_id) lines.push("ID: <strong>" + esc(st.license_id) + "</strong>");
              if (st.holder) lines.push("Inhaber: " + esc(st.holder));
              lines.push("Gültig bis: <strong>" + ((isOwner || !st.expires_at) ? "Lifetime" : esc(st.expires_at)) + "</strong>" + (st.in_grace_period ? ' <span class="badge badge-warn">Kulanzzeit</span>' : ""));
              if (Array.isArray(st.features) && st.features.length) {
                lines.push("Features: " + st.features.map((f) => '<code>' + esc(f) + '</code>').join(" "));
              }
            } else if (st.error) {
              lines.push('<span style="color:#f59e0b">' + esc(st.error) + '</span>');
            } else if (!st.public_key_configured) {
              lines.push('Public Key noch nicht hinterlegt — lokal per <code>go run ./cmd/keygen init</code> erzeugen und per <code>LOCALDNS_LICENSE_PUBKEY</code> oder Build-Flag einbinden.');
            } else {
              lines.push(st.enforced ? "Kein Lizenzkey hinterlegt (Free-Modus mit aktiver Lizenzprüfung)." : "Kein Lizenzkey hinterlegt (Free-Modus).");
            }
            document.getElementById("lic-status-box").innerHTML = lines.join("<br>");
            document.getElementById("btn-lic-delete").classList.toggle("hidden", !d.has_key);
            const buyLink = document.getElementById("btn-lic-buy");
            if (d.checkout_url) {
              buyLink.href = d.checkout_url;
              buyLink.classList.remove("hidden");
            } else {
              buyLink.classList.add("hidden");
            }
          } catch (_) {}
        };
        lCard.querySelector("#btn-lic-save").addEventListener("click", async () => {
          const val = (document.getElementById("license-key-input").value || "").trim();
          if (!val) {
            notify("Bitte einen LDNS1-Lizenzkey eingeben", "error");
            return;
          }
          try {
            await apiFetch("/api/license", { method: "PUT", body: { license_key: val } });
            document.getElementById("license-key-input").value = "";
            notify("Lizenzkey gespeichert", "success");
            loadLicense();
          } catch (err) {
            notify("Lizenzkey ungültig: " + err.message, "error");
          }
        });
        lCard.querySelector("#btn-lic-delete").addEventListener("click", async () => {
          if (!confirm("Gespeicherten Lizenzkey wirklich entfernen?")) return;
          try {
            await apiFetch("/api/license", { method: "DELETE" });
            notify("Lizenzkey entfernt", "success");
            loadLicense();
          } catch (err) {
            notify("Fehler: " + err.message, "error");
          }
        });
        loadLicense();
      }

      // 5. Certificates: Auto-Deploy Wartungsfenster (03:00–05:00)
      const certViewEl = document.getElementById("view-certificates");
      if (certViewEl && !document.getElementById("deploy-window-card")) {
        const card = document.createElement("article");
        card.className = "card";
        card.id = "deploy-window-card";
        card.style.marginTop = "16px";
        card.innerHTML = '<div class="card-header"><h3>Auto-Deploy Wartungsfenster</h3></div><p class="muted card-desc">Optional: Automatische Zertifikats-Deploys nach Erneuerung nur innerhalb dieses Zeitfensters (z. B. 03:00–05:00) ausführen. Leer lassen für sofortiges Deploy.</p><form class="form-grid" id="deploy-window-form"><div class="field"><label for="dw-start">Start (HH:MM)</label><input type="time" id="dw-start"></div><div class="field"><label for="dw-end">Ende (HH:MM)</label><input type="time" id="dw-end"></div><div class="field-actions field-wide"><button type="submit" class="btn btn-primary">Wartungsfenster speichern</button></div></form>';
        certViewEl.appendChild(card);
        const loadDW = async () => {
          try {
            const data = await apiFetch("/api/tls");
            const c = data.config || data || {};
            document.getElementById("dw-start").value = c.deploy_window_start || "";
            document.getElementById("dw-end").value = c.deploy_window_end || "";
          } catch (_) {}
        };
        card.querySelector("#deploy-window-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const cur = await apiFetch("/api/tls");
            const cfg = Object.assign({}, cur.config || cur || {}, {
              deploy_window_start: document.getElementById("dw-start").value.trim(),
              deploy_window_end: document.getElementById("dw-end").value.trim(),
            });
            await apiFetch("/api/tls", { method: "PUT", body: cfg });
            notify("Wartungsfenster gespeichert", "success");
          } catch (err) {
            notify("Fehler: " + err.message, "error");
          }
        });
        loadDW();
      }

      // 7. Certificates: Let's Encrypt 7-Day Rate-Limit Status
      if (certViewEl && !document.getElementById("le-ratelimit-card")) {
        const rlCard = document.createElement("article");
        rlCard.className = "card";
        rlCard.id = "le-ratelimit-card";
        rlCard.style.marginTop = "16px";
        rlCard.innerHTML = '<div class="card-header"><h3>Let\'s Encrypt Rate-Limit-Schutz (7 Tage)</h3><button type="button" class="btn btn-sm btn-ghost" id="btn-rl-refresh">Aktualisieren</button></div><p class="muted card-desc">Verhindert versehentliche <code>429 rateLimited</code>-Fehler (max. 5 identische Zertifikate / 168 Std) und sperrt redundante Ausstellungen auf Cluster-Secondaries.</p><div id="le-ratelimit-body" class="muted">Lade…</div>';
        certViewEl.appendChild(rlCard);
        const loadRL = async () => {
          try {
            const d = await apiFetch("/api/tls/rate-limit");
            const items = d.items || [];
            const box = document.getElementById("le-ratelimit-body");
            if (!items.length) {
              box.innerHTML = '<span class="muted">Noch keine Produktions-Ausstellungen in den letzten 7 Tagen erfasst (0 / 5).</span>';
              return;
            }
            box.innerHTML = '<div class="table-wrap"><table class="data-table"><thead><tr><th>Domains</th><th>Ausstellungen (7 Tage)</th><th>Status</th><th>Nächste Ausstellung</th></tr></thead><tbody>' +
              items.map((it) => `<tr><td><code>${esc(it.key)}</code></td><td>${it.used} / ${it.limit}</td><td>${it.blocked ? '<span class="badge badge-warn">Blockiert</span>' : '<span class="badge badge-ok">Frei</span>'}</td><td>${it.retry_after ? esc(new Date(it.retry_after).toLocaleString("de-DE")) : "sofort möglich"}</td></tr>`).join("") +
              '</tbody></table></div>';
          } catch (_) {}
        };
        rlCard.querySelector("#btn-rl-refresh").addEventListener("click", loadRL);
        loadRL();
      }

      // 8. Diagnostics: Uptime-Monitor & Wake-on-LAN
      if (diagView && !document.getElementById("uptime-monitor-card")) {
        const upCard = document.createElement("article");
        upCard.className = "card";
        upCard.id = "uptime-monitor-card";
        upCard.style.marginTop = "16px";
        upCard.innerHTML = '<div class="card-header"><h3>Uptime-Monitor &amp; Wake-on-LAN</h3><button type="button" class="btn btn-sm btn-ghost" id="btn-uptime-refresh">Aktualisieren</button></div><form class="form-grid" id="uptime-add-form" style="margin-bottom:12px"><div class="field"><input type="text" id="up-name" placeholder="Name (z. B. Proxmox)"></div><div class="field"><input type="text" id="up-host" placeholder="Host / IP" required></div><div class="field"><input type="number" id="up-port" placeholder="Port" value="443"></div><div class="field"><input type="text" id="up-mac" placeholder="MAC für WoL (optional)"></div><div class="field-actions field-wide"><label class="checkbox-label"><input type="checkbox" id="up-notify" checked> <span>Bei Ausfall melden</span></label><button type="submit" class="btn btn-sm btn-primary">Host hinzufügen</button></div></form><div class="table-wrap"><table class="data-table"><thead><tr><th>Host</th><th>Status</th><th>Latenz</th><th>Uptime</th><th class="col-right">Aktion</th></tr></thead><tbody id="uptime-tbody"><tr><td colspan="5" class="empty-state">Noch keine Hosts überwacht.</td></tr></tbody></table></div>';
        diagView.appendChild(upCard);
        const loadUptime = async () => {
          try {
            const d = await apiFetch("/api/uptime");
            const tbody = document.getElementById("uptime-tbody");
            const list = d.targets || [];
            if (!list.length) {
              tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Noch keine Hosts überwacht.</td></tr>';
              return;
            }
            tbody.innerHTML = list.map((t) => {
              const badge = !t.checked ? '<span class="badge badge-muted">Prüfe…</span>' : (t.up ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-warn">Offline</span>');
              const wolBtn = t.mac ? `<button type="button" class="btn btn-xs btn-ghost" data-wol="${esc(t.mac)}">WoL</button>` : "";
              return `<tr><td><strong>${esc(t.name)}</strong><div class="muted">${esc(t.host)}:${t.port}</div></td><td>${badge}</td><td>${t.checked ? t.latency_ms + " ms" : "—"}</td><td>${t.checks_total ? t.uptime_pct + "%" : "—"}</td><td class="col-right">${wolBtn}<button type="button" class="btn btn-xs btn-ghost" data-up-del="${esc(t.id)}">Löschen</button></td></tr>`;
            }).join("");
            tbody.querySelectorAll("[data-wol]").forEach((btn) => {
              btn.addEventListener("click", async () => {
                try {
                  const res = await apiFetch("/api/uptime/wol", { method: "POST", body: { mac: btn.dataset.wol } });
                  notify(res.message || "WoL gesendet", "success");
                } catch (err) { notify("WoL Fehler: " + err.message, "error"); }
              });
            });
            tbody.querySelectorAll("[data-up-del]").forEach((btn) => {
              btn.addEventListener("click", async () => {
                await apiFetch("/api/uptime/" + encodeURIComponent(btn.dataset.upDel), { method: "DELETE" });
                loadUptime();
              });
            });
          } catch (_) {}
        };
        upCard.querySelector("#uptime-add-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            await apiFetch("/api/uptime", {
              method: "POST",
              body: {
                name: document.getElementById("up-name").value.trim(),
                host: document.getElementById("up-host").value.trim(),
                port: parseInt(document.getElementById("up-port").value, 10) || 80,
                mac: document.getElementById("up-mac").value.trim(),
                enabled: true,
                notify_on_down: document.getElementById("up-notify").checked,
              },
            });
            e.target.reset();
            document.getElementById("up-port").value = "443";
            notify("Host zur Uptime-Überwachung hinzugefügt", "success");
            setTimeout(loadUptime, 300);
          } catch (err) { notify("Fehler: " + err.message, "error"); }
        });
        upCard.querySelector("#btn-uptime-refresh").addEventListener("click", loadUptime);
        loadUptime();
      }

      // 9. Weekly Report (opt-in, default OFF — preview never sends to Discord)
      const notifyForm = document.getElementById("notify-form");
      if (notifyForm && !document.getElementById("weekly-report-box")) {
        const wbox = document.createElement("div");
        wbox.id = "weekly-report-box";
        wbox.className = "field field-wide";
        wbox.innerHTML = '<hr style="border-color:var(--border);margin:8px 0"><div class="tls-checkbox-row"><label class="checkbox-label"><input type="checkbox" id="weekly-report-enabled"> <span><strong>Wöchentlicher DNS-Bericht</strong> (opt-in — standardmäßig AUS)</span></label></div><div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px"><button type="button" class="btn btn-sm btn-ghost" id="btn-weekly-preview">Vorschau anzeigen (sendet nichts)</button><button type="button" class="btn btn-sm btn-secondary" id="btn-weekly-save">Berichts-Option speichern</button></div><div id="weekly-preview-text" class="muted" style="margin-top:6px"></div>';
        notifyForm.appendChild(wbox);
        const loadW = async () => {
          try {
            const d = await apiFetch("/api/notify");
            const c = d.config || d || {};
            document.getElementById("weekly-report-enabled").checked = !!c.weekly_report_enabled;
          } catch (_) {}
        };
        wbox.querySelector("#btn-weekly-preview").addEventListener("click", async () => {
          try {
            const r = await apiFetch("/api/reports/weekly/preview", { method: "POST" });
            document.getElementById("weekly-preview-text").textContent = r.summary || "";
          } catch (err) { notify("Fehler: " + err.message, "error"); }
        });
        wbox.querySelector("#btn-weekly-save").addEventListener("click", async () => {
          try {
            const cur = await apiFetch("/api/notify");
            const cfg = Object.assign({}, cur.config || cur || {}, {
              weekly_report_enabled: document.getElementById("weekly-report-enabled").checked,
            });
            await apiFetch("/api/notify", { method: "PUT", body: cfg });
            notify("Wochenbericht-Einstellung gespeichert", "success");
          } catch (err) { notify("Fehler: " + err.message, "error"); }
        });
        loadW();
      }

      // 10. Diagnostics: DNS-Tunneling & Malware-DGA-Erkennung
      if (diagView && !document.getElementById("threat-detection-card")) {
        const tCard = document.createElement("article");
        tCard.className = "card";
        tCard.id = "threat-detection-card";
        tCard.style.marginTop = "16px";
        tCard.innerHTML = '<div class="card-header"><h3>DNS-Tunneling &amp; Malware-DGA-Erkennung</h3><div style="display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-sm btn-ghost" id="btn-threats-refresh">Aktualisieren</button><button type="button" class="btn btn-sm btn-ghost" id="btn-threats-clear">Leeren</button></div></div><p class="muted card-desc">Heuristische Erkennung verdächtig langer bzw. zufällig wirkender Domains (Entropie-, Hex/Base32- &amp; Konsonanten-Analyse). Standardmäßig zum Testen nur protokollieren — optional automatisch blockieren.</p><div class="tls-checkbox-row" style="margin-bottom:10px"><label class="checkbox-label"><input type="checkbox" id="threat-enabled"> <span><strong>Erkennung aktivieren</strong></span></label><label class="checkbox-label"><input type="checkbox" id="threat-autoblock"> <span><strong>Verdächtige Domains automatisch blockieren</strong></span></label><button type="button" class="btn btn-sm btn-secondary" id="btn-threats-save">Speichern</button></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Zeit</th><th>Typ</th><th>Client</th><th>Domain</th><th>Status</th></tr></thead><tbody id="threats-tbody"><tr><td colspan="5" class="empty-state">Noch keine verdächtigen Domains erkannt.</td></tr></tbody></table></div>';
        diagView.appendChild(tCard);
        const loadThreats = async () => {
          try {
            const d = await apiFetch("/api/threats");
            document.getElementById("threat-enabled").checked = !!d.enabled;
            document.getElementById("threat-autoblock").checked = !!d.auto_block;
            const tbody = document.getElementById("threats-tbody");
            const evs = d.events || [];
            if (!evs.length) {
              tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Noch keine verdächtigen Domains erkannt.</td></tr>';
              return;
            }
            tbody.innerHTML = evs.map((ev) => {
              const kindBadge = ev.kind === "dns_tunneling" ? '<span class="badge badge-warn">Tunneling</span>' : '<span class="badge badge-warn">DGA</span>';
              const who = ev.client_name ? `${esc(ev.client_name)} (${esc(ev.client_ip)})` : esc(ev.client_ip);
              const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString("de-DE") : "—";
              const st = ev.blocked ? '<span class="badge badge-warn">Blockiert</span>' : '<span class="badge badge-muted">Protokolliert</span>';
              return `<tr><td>${esc(ts)}</td><td>${kindBadge}</td><td>${who}</td><td><code title="${esc(ev.reason)}">${esc(ev.domain)}</code></td><td>${st}</td></tr>`;
            }).join("");
          } catch (_) {}
        };
        tCard.querySelector("#btn-threats-save").addEventListener("click", async () => {
          try {
            const cur = await apiFetch("/api/settings");
            const payload = Object.assign({}, cur, {
              threat_detection_enabled: document.getElementById("threat-enabled").checked,
              threat_auto_block: document.getElementById("threat-autoblock").checked,
            });
            await apiFetch("/api/settings", { method: "PUT", body: payload });
            notify("Bedrohungserkennung gespeichert", "success");
            loadThreats();
          } catch (err) { notify("Fehler: " + err.message, "error"); }
        });
        tCard.querySelector("#btn-threats-refresh").addEventListener("click", loadThreats);
        tCard.querySelector("#btn-threats-clear").addEventListener("click", async () => {
          try {
            await apiFetch("/api/threats", { method: "DELETE" });
            notify("Threat-Log geleert", "success");
            loadThreats();
          } catch (err) { notify("Fehler: " + err.message, "error"); }
        });
        loadThreats();
      }

      // 6. Notify: Neue-Geräte-, Anomalie- & Bedrohungs-Alerts (opt-in)
      if (notifyForm && !document.getElementById("notify-extra-alerts")) {
        const box = document.createElement("div");
        box.id = "notify-extra-alerts";
        box.className = "field field-wide";
        box.innerHTML = '<div class="tls-checkbox-row"><label class="checkbox-label"><input type="checkbox" id="notify-on-new-device"> <span><strong>Neues Gerät im Netzwerk</strong> melden (MAC-Erkennung)</span></label><label class="checkbox-label"><input type="checkbox" id="notify-on-anomaly"> <span><strong>DNS-Anomalie-Alert</strong> bei ungewöhnlich vielen Anfragen/Min</span></label><label class="checkbox-label"><input type="checkbox" id="notify-on-threat"> <span><strong>DNS-Tunneling / Malware-DGA</strong> melden (opt-in)</span></label></div><div style="margin-top:8px;max-width:220px"><label for="notify-anomaly-qpm" class="muted">Schwellwert (Queries/Min pro Gerät)</label><input type="number" id="notify-anomaly-qpm" min="30" max="5000" value="300"></div><div style="margin-top:8px"><button type="button" class="btn btn-sm btn-secondary" id="btn-save-extra-alerts">Alert-Optionen speichern</button></div>';
        notifyForm.appendChild(box);
        const loadExtraAlerts = async () => {
          try {
            const d = await apiFetch("/api/notify");
            const c = d.config || d || {};
            document.getElementById("notify-on-new-device").checked = !!c.on_new_device;
            document.getElementById("notify-on-anomaly").checked = !!c.on_anomaly;
            document.getElementById("notify-on-threat").checked = !!c.on_threat_detected;
            document.getElementById("notify-anomaly-qpm").value = c.anomaly_qpm || 300;
          } catch (_) {}
        };
        box.querySelector("#btn-save-extra-alerts").addEventListener("click", async () => {
          try {
            const cur = await apiFetch("/api/notify");
            const cfg = Object.assign({}, cur.config || cur || {}, {
              on_new_device: document.getElementById("notify-on-new-device").checked,
              on_anomaly: document.getElementById("notify-on-anomaly").checked,
              on_threat_detected: document.getElementById("notify-on-threat").checked,
              anomaly_qpm: parseInt(document.getElementById("notify-anomaly-qpm").value, 10) || 300,
            });
            await apiFetch("/api/notify", { method: "PUT", body: cfg });
            notify("Alert-Optionen gespeichert", "success");
          } catch (err) {
            notify("Fehler: " + err.message, "error");
          }
        });
        loadExtraAlerts();
      }
    }

    // Load lazy data when views open
    document.querySelectorAll("[data-view]").forEach((nav) => {
      nav.addEventListener("click", () => {
        const v = nav.dataset.view;
        if (v === "settings") {
          setTimeout(loadAPITokens, 150);
          setTimeout(mountMQTTCard, 150);
        }
        if (v === "systemlog") setTimeout(loadAuditLog, 150);
        if (v === "cluster") setTimeout(loadUpdateNodeVersions, 150);
        if (v === "updates") {
          setTimeout(refreshUpdaterExtras, 150);
        }
      });
    });

    // --- Ensure all tables are touch-scrollable & show subtle ◀ / ▶ hints when overflowing ---
    let scrollEnhanceTimer = null;
    function enhanceScrollableTables() {
      document.querySelectorAll("table.data-table").forEach((tbl) => {
        if (!tbl.closest(".table-wrap")) {
          const wrap = document.createElement("div");
          wrap.className = "table-wrap";
          tbl.parentNode.insertBefore(wrap, tbl);
          wrap.appendChild(tbl);
        }
      });
      document.querySelectorAll(".table-wrap").forEach((wrap) => {
        const overflow = wrap.scrollWidth > wrap.clientWidth + 4;
        let bar = wrap.previousElementSibling;
        if (!bar || !bar.classList.contains("table-scroll-bar")) {
          if (!overflow) return;
          bar = document.createElement("div");
          bar.className = "table-scroll-bar";
          bar.innerHTML = '<span>Wischen oder tippen</span><button type="button" class="table-scroll-btn" data-dir="-1" aria-label="Nach links scrollen">◀</button><button type="button" class="table-scroll-btn" data-dir="1" aria-label="Nach rechts scrollen">▶</button>';
          bar.querySelectorAll(".table-scroll-btn").forEach((btn) => {
            btn.addEventListener("click", () => {
              const dir = parseInt(btn.dataset.dir, 10) || 1;
              wrap.scrollBy({ left: dir * Math.max(160, Math.round(wrap.clientWidth * 0.7)), behavior: "smooth" });
            });
          });
          wrap.parentNode.insertBefore(bar, wrap);
        } else {
          const shouldHide = !overflow;
          if (bar.classList.contains("hidden") !== shouldHide) {
            bar.classList.toggle("hidden", shouldHide);
          }
        }
      });
    }
    function scheduleScrollEnhance() {
      clearTimeout(scrollEnhanceTimer);
      scrollEnhanceTimer = setTimeout(enhanceScrollableTables, 120);
    }

    // --- Inject Group Focus (2h) + Group Upstreams + Query-Log 15m Device Allow ---
    function injectGroupEnhancements() {
      document.querySelectorAll(".group-card").forEach((card) => {
        if (card.querySelector(".btn-group-focus")) return;
        const idEl = card.querySelector("[data-group-id]") || card;
        const gid = (idEl.dataset && idEl.dataset.groupId) || card.dataset.groupId || "";
        if (!gid) return;
        const actions = card.querySelector(".group-head-actions, .group-card-actions, .card-header") || card;
        const focusBtn = document.createElement("button");
        focusBtn.type = "button";
        focusBtn.className = "btn btn-sm btn-ghost btn-group-focus";
        focusBtn.textContent = "Fokus 2h";
        focusBtn.title = "Social Media & Spiele für 2 Stunden sperren";
        focusBtn.addEventListener("click", async () => {
          try {
            const data = await apiFetch("/api/groups");
            const grp = (data.groups || []).find((g) => g.id === gid);
            const active = grp && grp.focus_until && new Date(grp.focus_until) > new Date();
            const mins = active ? 0 : 120;
            await apiFetch("/api/groups/" + encodeURIComponent(gid) + "/focus", { method: "POST", body: { minutes: mins } });
            focusBtn.textContent = mins > 0 ? "Fokus stoppen" : "Fokus 2h";
            notify(mins > 0 ? "Fokus-/Lernmodus für 2 Std aktiviert" : "Fokus-/Lernmodus beendet", "success");
          } catch (err) {
            notify("Fokus Fehler: " + err.message, "error");
          }
        });
        const upBtn = document.createElement("button");
        upBtn.type = "button";
        upBtn.className = "btn btn-sm btn-ghost btn-group-upstreams";
        upBtn.textContent = "Upstreams";
        upBtn.addEventListener("click", async () => {
          try {
            const data = await apiFetch("/api/groups");
            const grp = (data.groups || []).find((g) => g.id === gid);
            if (!grp) return;
            const cur = (grp.upstreams || []).join(", ");
            const next = prompt(`Eigene DNS-Upstreams für "${grp.name}" (kommagetrennt, leer = global):`, cur);
            if (next === null) return;
            const list = next.split(",").map((s) => s.trim()).filter(Boolean);
            await apiFetch("/api/groups/" + encodeURIComponent(gid), {
              method: "PUT",
              body: Object.assign({}, grp, { upstreams: list }),
            });
            notify("Gruppen-Upstreams gespeichert", "success");
          } catch (err) {
            notify("Fehler: " + err.message, "error");
          }
        });
        actions.appendChild(focusBtn);
        actions.appendChild(upBtn);
      });

      document.querySelectorAll("#registered-devices-tbody tr, #discovered-devices-tbody tr").forEach((tr) => {
        if (tr.querySelector(".btn-dev-wol") || tr.querySelector(".empty-state")) return;
        const macSrc = tr.querySelector("[data-pick-mac], [data-dev-temp-bypass]");
        let mac = macSrc ? (macSrc.dataset.pickMac || macSrc.dataset.devTempBypass || "") : "";
        if (!mac) {
          const m = tr.textContent.match(/\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b/i);
          if (m) mac = m[0];
        }
        if (!mac || mac.includes("•")) return;
        const actionTd = tr.querySelector("td.col-right") || tr.lastElementChild;
        if (!actionTd) return;
        const wolBtn = document.createElement("button");
        wolBtn.type = "button";
        wolBtn.className = "btn btn-xs btn-ghost btn-dev-wol";
        wolBtn.textContent = "WoL";
        wolBtn.title = "Wake-on-LAN Paket senden (" + mac + ")";
        wolBtn.style.marginLeft = "4px";
        wolBtn.addEventListener("click", async () => {
          wolBtn.disabled = true;
          try {
            const res = await apiFetch("/api/uptime/wol", { method: "POST", body: { mac } });
            notify(res.message || "WoL-Paket gesendet", "success");
          } catch (err) {
            notify("WoL Fehler: " + err.message, "error");
          } finally {
            wolBtn.disabled = false;
          }
        });
        actionTd.appendChild(wolBtn);
      });

      document.querySelectorAll("#query-tbody tr.row-blocked").forEach((tr) => {
        if (tr.querySelector(".btn-q-temp15")) return;
        const actionTd = tr.querySelector("td.col-right") || tr.lastElementChild;
        if (!actionTd) return;
        const domBtn = tr.querySelector("[data-domain]");
        const dom = domBtn ? domBtn.dataset.domain : "";
        const cells = tr.querySelectorAll("td");
        const clientText = cells[1] ? cells[1].textContent.trim() : "";
        const ipMatch = clientText.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
        if (!dom) return;
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn btn-xs btn-ghost btn-q-temp15";
        b.textContent = "15m Gerät";
        b.title = "15 Min nur für dieses Gerät freigeben";
        b.style.marginLeft = "4px";
        b.addEventListener("click", async () => {
          try {
            await apiFetch("/api/temp-allows", {
              method: "POST",
              body: {
                domain: dom,
                client_ip: ipMatch ? ipMatch[1] : "",
                duration_minutes: 15,
                note: "Query-Log 15m Gerät",
              },
            });
            b.disabled = true;
            b.textContent = "Frei (15m)";
            notify(`${dom} für 15 Min freigegeben`, "success");
          } catch (err) {
            notify("Fehler: " + err.message, "error");
          }
        });
        actionTd.appendChild(b);
      });
    }

    // Observe dynamic tables to attach 60s Diagnose / TLS Verify / Backup Diff buttons
    const observer = new MutationObserver(() => {
      injectDeviceDiagnoseButtons();
      injectTLSVerifyButtons();
      injectBackupDiffButtons();
      injectGroupEnhancements();
      scheduleScrollEnhance();
    });
    window.addEventListener("resize", scheduleScrollEnhance);
    document.querySelectorAll("[data-view]").forEach((nav) => nav.addEventListener("click", scheduleScrollEnhance));
    observer.observe(document.body, { childList: true, subtree: true });
    injectDeviceDiagnoseButtons();
    injectTLSVerifyButtons();
    injectBackupDiffButtons();
    injectGroupEnhancements();
    enhanceScrollableTables();
    mountExtraCards();
    mountBlockpageCACard();
    mountFamilyDashboardCard();
    mountClusterHAAssistantCard();
    mountHealthWatchdogPill();
    checkParentAutoRedirect();
    loadAPITokens();
    loadAuditLog();
    loadUpdateNodeVersions();
    refreshUpdaterExtras();
    mountMQTTCard();
  }

  function mountFamilyDashboardCard() {
    const famHost = document.getElementById("family-view-grid") || document.getElementById("view-family");
    if (!famHost || document.getElementById("family-dashboard-card")) return;
    const card = document.createElement("article");
    card.className = "card";
    card.id = "family-dashboard-card";
    card.innerHTML = [
      '<div class="card-header"><h3>Familien-Steuerung (/blocked)</h3><div style="display:flex;gap:8px;align-items:center"><a href="/parent" class="btn btn-sm btn-secondary">📱 Eltern-Ansicht</a><span class="badge badge-muted" id="fam-pending-badge">0 offen</span></div></div>',
      '<div id="fam-pending-list" class="muted" style="font-size:13px;margin-bottom:14px">Lade offene Anfragen…</div>',
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px;margin-bottom:14px">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:8px">Familien-Auszeit (sperrt Gruppe sofort)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">',
      '    <select id="fam-timeout-group" style="min-width:160px"></select>',
      '    <button type="button" class="btn btn-sm btn-secondary" data-to-min="15" data-to-reason="Kurze Pause">15 Min.</button>',
      '    <button type="button" class="btn btn-sm btn-secondary" data-to-min="30" data-to-reason="Essenszeit">🍽️ Essenszeit (30m)</button>',
      '    <button type="button" class="btn btn-sm btn-secondary" data-to-min="45" data-to-reason="Hausaufgaben">📚 Hausaufgaben (45m)</button>',
      '    <button type="button" class="btn btn-sm btn-danger" data-to-min="0" data-to-reason="">Beenden</button>',
      '  </div>',
      '  <div id="fam-timeout-status" class="muted" style="font-size:12.5px;margin-top:8px">Lade Auszeit-Status…</div>',
      '  <div style="border-top:1px solid var(--border,#2a354d);padding-top:10px;margin-top:10px">',
      '    <div style="font-weight:600;font-size:13px;margin-bottom:6px">🏦 Medienzeit-Sparkonto (für ausgewählte Gruppe)</div>',
      '    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">',
      '      <span id="fam-bank-balance" class="badge badge-ok">0 / 240 Min.</span>',
      '      <button type="button" class="btn btn-sm btn-primary" data-bank-delta="15">+15m</button>',
      '      <button type="button" class="btn btn-sm btn-primary" data-bank-delta="30">+30m</button>',
      '      <button type="button" class="btn btn-sm btn-secondary" data-bank-delta="60">+60m</button>',
      '      <button type="button" class="btn btn-sm btn-secondary" data-bank-delta="-15">-15m</button>',
      '      <button type="button" class="btn btn-sm btn-ghost" data-bank-set="0">Leeren</button>',
      '    </div>',
      '    <details style="margin-top:8px"><summary class="muted" style="cursor:pointer;font-size:12px">📜 Sparkonto-Kontoauszug</summary><div id="fam-bank-history" class="muted" style="margin-top:6px;font-size:12px"></div></details>',
      '  </div>',
      '</div>',
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:8px">Zeit-Gutscheine (Codes für /blocked)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px">',
      '    <select id="fam-voucher-svc"><option value="youtube">YouTube (komplett)</option><option value="youtube_main">YouTube (normal)</option><option value="youtube_kids">YouTube Kids</option><option value="tiktok">TikTok</option><option value="instagram">Instagram</option><option value="roblox">Roblox</option><option value="minecraft">Minecraft</option><option value="netflix">Netflix</option><option value="twitch">Twitch</option></select>',
      '    <select id="fam-voucher-min"><option value="15">+15 Min.</option><option value="30" selected>+30 Min.</option><option value="60">+60 Min.</option><option value="120">+2 Std.</option></select>',
      '    <button type="button" class="btn btn-sm btn-primary" id="btn-fam-voucher-create">Gutschein erstellen</button>',
      '    <a href="/vouchers/print" target="_blank" class="btn btn-sm btn-secondary">🖨️ Drucken (QR)</a>',
      '  </div>',
      '  <div id="fam-voucher-list" class="muted" style="font-size:12px">Lade Gutscheine…</div>',
      '</div>',
    ].join("\n");
    famHost.appendChild(card);

    const loadPending = async () => {
      try {
        const d = await apiFetch("/api/unlock/pending");
        const items = Array.isArray(d.items) ? d.items : [];
        const openItems = items.filter((i) => i.status === "pending");
        const badge = card.querySelector("#fam-pending-badge");
        if (badge) {
          badge.textContent = openItems.length + " offen";
          badge.className = openItems.length > 0 ? "badge badge-warn" : "badge badge-muted";
        }
        const navBadge = document.getElementById("nav-family-badge");
        if (navBadge) {
          navBadge.textContent = String(openItems.length);
          navBadge.classList.toggle("hidden", openItems.length === 0);
        }
        const listEl = card.querySelector("#fam-pending-list");
        if (!openItems.length) {
          listEl.innerHTML = '<span class="muted">Aktuell keine offenen Freigabe-Anfragen.</span>';
          return;
        }
        listEl.innerHTML = openItems.map((it) => {
          const what = it.service_name || it.budget_name || it.domain || it.kind;
          const rsn = it.reason ? ` · „${esc(it.reason)}“` : "";
          return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:8px 0;border-bottom:1px solid var(--border,#2a354d)"><div><strong>${esc(what)}</strong> (${it.minutes || 15}m) — ${esc(it.requester || it.client_ip || "")}${rsn}</div><div style="display:flex;gap:6px"><button type="button" class="btn btn-sm btn-primary" data-decide-id="${esc(it.id)}" data-decide-act="approve">✓ Genehmigen</button><button type="button" class="btn btn-sm btn-danger" data-decide-id="${esc(it.id)}" data-decide-act="deny">✕ Ablehnen</button></div></div>`;
        }).join("");
        listEl.querySelectorAll("[data-decide-id]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const id = btn.dataset.decideId;
            const act = btn.dataset.decideAct;
            let reply = "";
            if (act === "deny") {
              reply = prompt("Kurze Nachricht ans Kind (optional):", "Erst Hausaufgaben fertig");
              if (reply === null) return;
            }
            try {
              await apiFetch("/api/unlock/pending/" + encodeURIComponent(id) + "/decide", { method: "POST", body: { action: act, reply } });
              notify(act === "approve" ? "Freigabe erteilt" : "Anfrage abgelehnt", "success");
              loadPending();
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
      } catch (_) {}
    };

    let cachedGroups = [];
    const renderTimeoutStatus = () => {
      const sel = card.querySelector("#fam-timeout-group");
      const statusEl = card.querySelector("#fam-timeout-status");
      if (!statusEl) return;
      const gid = sel?.value || "";
      const nowMs = Date.now();
      const selGrp = cachedGroups.find((g) => g.id === gid);
      const formatActive = (g) => {
        if (!g || !g.timeout_until) return null;
        const endMs = Date.parse(g.timeout_until);
        if (!Number.isFinite(endMs) || endMs <= nowMs) return null;
        const minsLeft = Math.max(1, Math.ceil((endMs - nowMs) / 60000));
        const hhmm = new Date(endMs).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" });
        return { name: g.name, reason: g.timeout_reason || "Familien-Auszeit", hhmm, minsLeft };
      };
      const lines = [];
      const cur = formatActive(selGrp);
      if (cur) {
        lines.push(`<span class="badge badge-warn">⏸ Auszeit aktiv</span> <strong>${esc(cur.reason)}</strong> — bis <strong>${cur.hhmm}</strong> Uhr (noch <strong>${cur.minsLeft} Min.</strong>)`);
      } else if (selGrp) {
        lines.push(`Keine aktive Auszeit für <strong>${esc(selGrp.name)}</strong>.`);
      } else {
        lines.push("Keine Gruppe ausgewählt.");
      }
      const others = cachedGroups.filter((g) => g.id !== gid).map(formatActive).filter(Boolean);
      if (others.length) {
        lines.push("Weitere aktive Auszeiten: " + others.map((o) => `<strong>${esc(o.name)}</strong> (${esc(o.reason)} bis ${o.hhmm}, noch ${o.minsLeft}m)`).join(" · "));
      }
      statusEl.innerHTML = lines.join("<br>");
      const bankEl = card.querySelector("#fam-bank-balance");
      if (bankEl) {
        const bal = selGrp?.bank_minutes || 0;
        const max = selGrp?.bank_max_minutes || 240;
        bankEl.textContent = `${bal} / ${max} Min.`;
        bankEl.className = bal > 0 ? "badge badge-ok" : "badge badge-muted";
      }
      const histEl = card.querySelector("#fam-bank-history");
      if (histEl) {
        const hist = Array.isArray(selGrp?.bank_history) ? selGrp.bank_history.slice(-6).reverse() : [];
        if (!hist.length) {
          histEl.textContent = "Noch keine Buchungen für diese Gruppe.";
        } else {
          histEl.innerHTML = hist.map((tx) => {
            const sign = tx.delta_minutes > 0 ? `+${tx.delta_minutes}m` : `${tx.delta_minutes}m`;
            const col = tx.delta_minutes > 0 ? "#10b981" : "#f43f5e";
            const dt = tx.timestamp ? new Date(tx.timestamp).toLocaleString("de-DE", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "";
            return `<div style="display:flex;justify-content:space-between;gap:8px;padding:3px 0;border-bottom:1px solid var(--border,#2a354d)"><span><strong style="color:${col}">${sign}</strong> ${esc(tx.reason || "")}${tx.actor ? ` · ${esc(tx.actor)}` : ""}</span><span class="muted">${esc(dt)}</span></div>`;
          }).join("");
        }
      }
    };

    const loadGroups = async () => {
      try {
        const d = await apiFetch("/api/groups");
        const sel = card.querySelector("#fam-timeout-group");
        cachedGroups = Array.isArray(d.groups) ? d.groups : [];
        if (sel) {
          const prev = sel.value;
          sel.innerHTML = cachedGroups.map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join("");
          if (prev && cachedGroups.some((g) => g.id === prev)) sel.value = prev;
        }
        renderTimeoutStatus();
      } catch (_) {}
    };
    card.querySelector("#fam-timeout-group")?.addEventListener("change", renderTimeoutStatus);

    const loadVouchers = async () => {
      try {
        const d = await apiFetch("/api/vouchers");
        const list = Array.isArray(d.vouchers) ? d.vouchers : [];
        const el = card.querySelector("#fam-voucher-list");
        if (!list.length) {
          el.textContent = "Noch keine Gutscheine erstellt.";
          return;
        }
        const nowMs = Date.now();
        el.innerHTML = list.map((v) => {
          let badgeHTML = '<span class="badge badge-ok">Offen</span>';
          if (v.used_at) {
            const usedMs = Date.parse(v.used_at);
            const endMs = Number.isFinite(usedMs) ? usedMs + (v.minutes || 0) * 60000 : 0;
            const who = v.used_by ? ` (${esc(v.used_by)})` : "";
            if (endMs > nowMs) {
              const hhmm = new Date(endMs).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" });
              badgeHTML = `<span class="badge badge-warn">Läuft bis ${hhmm}${who}</span>`;
            } else {
              badgeHTML = `<span class="badge badge-muted">Eingelöst${who}</span>`;
            }
          } else if (v.expires_at && nowMs > Date.parse(v.expires_at)) {
            badgeHTML = '<span class="badge badge-danger">Abgelaufen</span>';
          }
          return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 0"><span><code>${esc(v.code)}</code> — ${esc(v.label || "")} ${badgeHTML}</span><button type="button" class="btn btn-sm btn-ghost" data-del-voucher="${esc(v.code)}">Löschen</button></div>`;
        }).join("");
        el.querySelectorAll("[data-del-voucher]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await apiFetch("/api/vouchers/" + encodeURIComponent(btn.dataset.delVoucher), { method: "DELETE" });
              loadVouchers();
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
      } catch (_) {}
    };

    card.querySelectorAll("[data-bank-delta],[data-bank-set]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const gid = card.querySelector("#fam-timeout-group")?.value;
        if (!gid) return notify("Keine Gruppe ausgewählt", "error");
        const body = btn.dataset.bankSet !== undefined
          ? { set_minutes: parseInt(btn.dataset.bankSet, 10) || 0 }
          : { delta_minutes: parseInt(btn.dataset.bankDelta, 10) || 0 };
        try {
          const res = await apiFetch("/api/groups/" + encodeURIComponent(gid) + "/bank", { method: "POST", body });
          const target = cachedGroups.find((g) => g.id === gid);
          if (target) {
            target.bank_minutes = res.bank_minutes;
            target.bank_max_minutes = res.bank_max_minutes;
            if (Array.isArray(res.bank_history)) target.bank_history = res.bank_history;
          }
          renderTimeoutStatus();
          notify(`Sparkonto: ${res.bank_minutes} / ${res.bank_max_minutes} Min.`, "success");
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
    });

    card.querySelectorAll("[data-to-min]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const gid = card.querySelector("#fam-timeout-group")?.value;
        const statusEl = card.querySelector("#fam-timeout-status");
        if (!gid) return notify("Keine Gruppe ausgewählt", "error");
        const mins = parseInt(btn.dataset.toMin, 10) || 0;
        const reason = btn.dataset.toReason || "";
        if (statusEl) statusEl.textContent = "Speichere…";
        try {
          const res = await apiFetch("/api/groups/" + encodeURIComponent(gid) + "/timeout", { method: "POST", body: { minutes: mins, reason } });
          const target = cachedGroups.find((g) => g.id === gid);
          if (target) {
            target.timeout_until = res.timeout_until || "";
            target.timeout_reason = res.timeout_reason || "";
          }
          renderTimeoutStatus();
          notify(mins > 0 ? `Auszeit gestartet: ${res.timeout_reason || reason} (${mins}m)` : "Auszeit beendet", "success");
          loadGroups();
        } catch (err) {
          if (statusEl) statusEl.innerHTML = `<span style="color:#f43f5e">Fehler: ${esc(err.message)}</span>`;
          notify("Fehler: " + err.message, "error");
        }
      });
    });

    card.querySelector("#btn-fam-voucher-create")?.addEventListener("click", async () => {
      const service_id = card.querySelector("#fam-voucher-svc")?.value || "youtube";
      const minutes = parseInt(card.querySelector("#fam-voucher-min")?.value, 10) || 30;
      try {
        const res = await apiFetch("/api/vouchers", { method: "POST", body: { kind: "service_allow", service_id, minutes } });
        notify(`Gutschein erstellt: ${res.voucher?.code || ""}`, "success");
        loadVouchers();
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });

    loadPending();
    loadGroups();
    loadVouchers();
    window.addEventListener("localdns:vouchers-changed", loadVouchers);
    window.addEventListener("localdns:bank-changed", loadGroups);
    document.querySelector('[data-view="family"]')?.addEventListener("click", () => {
      loadPending();
      loadVouchers();
      loadGroups();
    });
    setInterval(() => {
      loadPending();
      loadVouchers();
      renderTimeoutStatus();
    }, 10000);
    mountChoresCard();
    mountUnknownDevicesCard();
    mountCustomServicesCard();
    mountFamilySuiteCard();
    syncVoucherServiceSelect();
  }

  async function syncVoucherServiceSelect() {
    const sel = document.getElementById("fam-voucher-svc");
    if (!sel) return;
    try {
      const d = await apiFetch("/api/services");
      if (!Array.isArray(d.services) || !d.services.length) return;
      const prev = sel.value || "youtube_main";
      sel.innerHTML = d.services.map((s) => `<option value="${esc(s.id)}">${esc((s.icon ? s.icon + " " : "") + s.name)}</option>`).join("");
      if (prev && d.services.some((s) => s.id === prev)) sel.value = prev;
    } catch (_) {}
  }

  function mountUnknownDevicesCard() {
    const famHost = document.getElementById("family-view-grid") || document.getElementById("view-family");
    if (!famHost || document.getElementById("family-unknown-card")) return;
    const card = document.createElement("article");
    card.className = "card";
    card.id = "family-unknown-card";
    card.innerHTML = [
      '<div class="card-header"><h3>🛡️ Zufalls-MAC-Wächter &amp; Neue Geräte</h3><span class="badge badge-muted" id="unk-count-badge">0 neu</span></div>',
      '<p class="muted" style="font-size:12.5px;margin:0 0 10px">Unbekannte Geräte (Zufalls-MACs zuerst) — verhindert, dass Kinder Gruppenregeln per „Privater WLAN-Adresse“ umgehen.</p>',
      '<div id="unk-devices-list" class="muted" style="font-size:13px">Prüfe Netzwerk…</div>',
    ].join("\n");
    famHost.appendChild(card);

    const loadUnknown = async () => {
      try {
        const d = await apiFetch("/api/devices/unknown");
        const items = Array.isArray(d.items) ? d.items : [];
        const groups = Array.isArray(d.groups) ? d.groups : [];
        const randCnt = d.random_mac_count || 0;
        const badge = card.querySelector("#unk-count-badge");
        if (badge) {
          badge.textContent = randCnt > 0 ? `${items.length} neu · ${randCnt} Zufalls-MAC!` : `${items.length} neu`;
          badge.className = randCnt > 0 ? "badge badge-danger" : (items.length > 0 ? "badge badge-warn" : "badge badge-ok");
        }
        const el = card.querySelector("#unk-devices-list");
        if (!items.length) {
          el.innerHTML = '<span class="muted">Alles sauber — keine neuen oder unbekannten Geräte offen.</span>';
          return;
        }
        const grpOpts = '<option value="">— Gruppe wählen —</option>' + groups.map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join("");
        el.innerHTML = items.slice(0, 12).map((u) => {
          const name = u.hostname || u.device_hint || u.ip || u.mac;
          const randBadge = u.random_mac ? '<span class="badge badge-danger">⚠ Zufalls-MAC</span>' : '<span class="badge badge-type">Neu</span>';
          return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:8px 0;border-bottom:1px solid var(--border,#2a354d)">
            <div><strong>${esc(name)}</strong> ${randBadge}<div class="muted" style="font-size:11.5px">${esc(u.ip || "—")} · <code>${esc(u.mac)}</code>${u.vendor ? ` · ${esc(u.vendor)}` : ""}</div></div>
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
              <select data-unk-grp="${esc(u.mac)}" style="min-width:120px">${grpOpts}</select>
              <button type="button" class="btn btn-sm btn-primary" data-unk-assign="${esc(u.mac)}" data-unk-name="${esc(name)}" data-unk-ip="${esc(u.ip || "")}">Zuordnen</button>
              <button type="button" class="btn btn-sm btn-ghost" data-unk-dismiss="${esc(u.mac)}">Abhaken</button>
            </div>
          </div>`;
        }).join("");
        el.querySelectorAll("[data-unk-assign]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const mac = btn.dataset.unkAssign;
            const gid = card.querySelector(`[data-unk-grp="${CSS.escape(mac)}"]`)?.value || "";
            if (!gid) return notify("Bitte zuerst eine Gruppe auswählen", "error");
            try {
              await apiFetch("/api/devices", { method: "POST", body: { mac, name: btn.dataset.unkName || mac, last_ip: btn.dataset.unkIp || "", group_ids: [gid] } });
              notify("Gerät der Gruppe zugeordnet", "success");
              loadUnknown();
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
        el.querySelectorAll("[data-unk-dismiss]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await apiFetch("/api/devices/unknown/dismiss", { method: "POST", body: { mac: btn.dataset.unkDismiss } });
              notify("Gerät als bekannt abgehakt", "success");
              loadUnknown();
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
      } catch (_) {}
    };

    loadUnknown();
    document.querySelector('[data-view="family"]')?.addEventListener("click", loadUnknown);
    setInterval(loadUnknown, 15000);
  }

  function mountCustomServicesCard() {
    const devView = document.getElementById("view-devices");
    if (!devView || document.getElementById("custom-services-card")) return;
    const card = document.createElement("article");
    card.className = "card";
    card.id = "custom-services-card";
    card.style.marginTop = "14px";
    card.innerHTML = [
      '<div class="card-header"><div><h3>🧩 Eigene 1-Klick-Dienste</h3><p class="muted" style="margin:3px 0 0;font-size:12.5px">Eigene Kacheln (z. B. Brawl Stars, Disney+, EA) erscheinen automatisch in Gruppen, Zeitbudgets, Gutscheinen, /blocked &amp; /parent.</p></div></div>',
      '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">',
      '  <select id="cs-icon" style="width:62px"><option>🎮</option><option>📺</option><option>⚽</option><option>🎧</option><option>💬</option><option>🛒</option><option>🧩</option><option>📱</option></select>',
      '  <input type="text" id="cs-name" placeholder="Dienstname (z. B. Brawl Stars)" style="min-width:170px">',
      '  <input type="text" id="cs-category" placeholder="Kategorie (optional)" style="min-width:130px">',
      '  <input type="text" id="cs-domains" placeholder="Domains kommagetrennt (z. B. supercell.com, brawlstars.com)" style="flex:1;min-width:220px">',
      '  <button type="button" class="btn btn-sm btn-primary" id="btn-cs-add">+ Dienst anlegen</button>',
      '</div>',
      '<div id="cs-list" class="muted" style="font-size:12.5px">Lade eigene Dienste…</div>',
    ].join("\n");
    devView.appendChild(card);

    const loadCustom = async () => {
      try {
        const d = await apiFetch("/api/services/custom");
        const list = Array.isArray(d.custom_services) ? d.custom_services : [];
        const el = card.querySelector("#cs-list");
        if (!list.length) {
          el.textContent = "Noch keine eigenen 1-Klick-Dienste angelegt.";
          return;
        }
        el.innerHTML = list.map((s) => `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border,#2a354d)"><div><strong>${esc(s.icon || "🧩")} ${esc(s.name)}</strong> <span class="badge badge-type">${esc(s.category || "Eigene Dienste")}</span><div class="muted" style="font-size:11.5px">${esc((s.domains || []).join(", "))}</div></div><button type="button" class="btn btn-sm btn-danger-ghost" data-cs-del="${esc(s.id)}">Löschen</button></div>`).join("");
        el.querySelectorAll("[data-cs-del]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!confirm("Eigenen Dienst wirklich löschen?")) return;
            try {
              await apiFetch("/api/services/custom/" + encodeURIComponent(btn.dataset.csDel), { method: "DELETE" });
              notify("Eigener Dienst gelöscht", "success");
              loadCustom();
              syncVoucherServiceSelect();
              window.dispatchEvent(new Event("localdns:services-changed"));
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
      } catch (_) {}
    };

    card.querySelector("#btn-cs-add")?.addEventListener("click", async () => {
      const name = (card.querySelector("#cs-name")?.value || "").trim();
      const rawDoms = (card.querySelector("#cs-domains")?.value || "").trim();
      const domains = rawDoms.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
      if (!name || !domains.length) return notify("Bitte Name und mindestens eine Domain angeben", "error");
      try {
        await apiFetch("/api/services/custom", {
          method: "POST",
          body: {
            icon: card.querySelector("#cs-icon")?.value || "🧩",
            name,
            category: (card.querySelector("#cs-category")?.value || "").trim(),
            domains,
          },
        });
        card.querySelector("#cs-name").value = "";
        card.querySelector("#cs-category").value = "";
        card.querySelector("#cs-domains").value = "";
        notify(`Dienst „${name}“ angelegt`, "success");
        loadCustom();
        syncVoucherServiceSelect();
        window.dispatchEvent(new Event("localdns:services-changed"));
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });

    loadCustom();
    document.querySelector('[data-view="devices"]')?.addEventListener("click", loadCustom);
  }

  function mountChoresCard() {
    const famHost = document.getElementById("family-view-grid") || document.getElementById("view-family");
    if (!famHost || document.getElementById("family-chores-card")) return;
    const card = document.createElement("article");
    card.className = "card";
    card.id = "family-chores-card";
    card.innerHTML = [
      '<div class="card-header"><h3>⭐ Aufgaben gegen Medienzeit (Sparkonto)</h3><span class="badge badge-muted" id="chore-pending-badge">0 offen</span></div>',
      '<div id="chore-claims-list" class="muted" style="font-size:13px;margin-bottom:14px">Lade offene Meldungen…</div>',
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">',
      '    <strong style="font-size:13px">Aufgaben verwalten</strong>',
      '    <button type="button" class="btn btn-sm btn-secondary" id="btn-chore-presets">Standard-Aufgaben laden</button>',
      '  </div>',
      '  <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:10px">',
      '    <select id="chore-icon" style="width:62px"><option>📚</option><option>🧹</option><option>🍽️</option><option>📖</option><option>🛏️</option><option>🐕</option><option>🗑️</option><option>⭐</option></select>',
      '    <input type="text" id="chore-title" placeholder="z. B. Zimmer aufräumen" style="flex:1;min-width:150px">',
      '    <input type="number" id="chore-minutes" min="5" max="120" value="15" style="width:76px" title="Bonusminuten fürs Sparkonto">',
      '    <select id="chore-group" style="min-width:120px"><option value="">Alle Gruppen</option></select>',
      '    <input type="number" id="chore-maxday" min="1" max="10" value="1" style="width:64px" title="Max. pro Tag">',
      '    <button type="button" class="btn btn-sm btn-primary" id="btn-chore-add">+ Anlegen</button>',
      '  </div>',
      '  <div id="chore-tasks-list" class="muted" style="font-size:12.5px">Lade Aufgaben…</div>',
      '</div>',
    ].join("\n");
    famHost.appendChild(card);

    const loadChores = async () => {
      try {
        const d = await apiFetch("/api/chores");
        const tasks = Array.isArray(d.tasks) ? d.tasks : [];
        const claims = Array.isArray(d.claims) ? d.claims : [];
        const groups = Array.isArray(d.groups) ? d.groups : [];
        const gSel = card.querySelector("#chore-group");
        if (gSel) {
          const prev = gSel.value;
          gSel.innerHTML = '<option value="">Alle Gruppen</option>' + groups.map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join("");
          if (prev) gSel.value = prev;
        }
        const openClaims = claims.filter((c) => c.status === "pending");
        const badge = card.querySelector("#chore-pending-badge");
        if (badge) {
          badge.textContent = openClaims.length + " offen";
          badge.className = openClaims.length ? "badge badge-warn" : "badge badge-muted";
        }
        const claimsEl = card.querySelector("#chore-claims-list");
        if (claimsEl) {
          if (!openClaims.length) {
            claimsEl.innerHTML = '<span class="muted">Aktuell keine offenen Aufgaben-Meldungen.</span>';
          } else {
            claimsEl.innerHTML = openClaims.map((c) => `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:8px 0;border-bottom:1px solid var(--border,#2a354d)"><div><strong>${esc(c.task_icon || "⭐")} ${esc(c.task_title)}</strong> <span class="badge badge-ok">+${c.minutes}m</span> — ${esc(c.claimed_by || "")} (${esc(c.group_name || "")})</div><div style="display:flex;gap:6px"><button type="button" class="btn btn-sm btn-primary" data-chore-decide="${esc(c.id)}" data-chore-act="approve">✓ Bestätigen (+${c.minutes}m)</button><button type="button" class="btn btn-sm btn-danger" data-chore-decide="${esc(c.id)}" data-chore-act="deny">✕ Ablehnen</button></div></div>`).join("");
            claimsEl.querySelectorAll("[data-chore-decide]").forEach((btn) => {
              btn.addEventListener("click", async () => {
                try {
                  const res = await apiFetch("/api/chores/claims/" + encodeURIComponent(btn.dataset.choreDecide) + "/decide", { method: "POST", body: { action: btn.dataset.choreAct } });
                  notify(res.message || "Aktualisiert", "success");
                  loadChores();
                  if (btn.dataset.choreAct === "approve") window.dispatchEvent(new Event("localdns:bank-changed"));
                } catch (err) {
                  notify("Fehler: " + err.message, "error");
                }
              });
            });
          }
        }
        const tasksEl = card.querySelector("#chore-tasks-list");
        if (tasksEl) {
          if (!tasks.length) {
            tasksEl.innerHTML = '<span class="muted">Noch keine Aufgaben angelegt. Klicke auf „Standard-Aufgaben laden“ für einen schnellen Start.</span>';
          } else {
            const gMap = new Map(groups.map((g) => [g.id, g.name]));
            tasksEl.innerHTML = tasks.map((t) => `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border,#2a354d)"><div><strong>${esc(t.icon || "⭐")} ${esc(t.title)}</strong> <span class="badge badge-ok">+${t.minutes} Min.</span> <span class="muted">${t.group_id ? esc(gMap.get(t.group_id) || t.group_id) : "Alle Gruppen"} · max. ${t.max_per_day || 1}×/Tag</span></div><button type="button" class="btn btn-sm btn-danger-ghost" data-chore-del="${esc(t.id)}" title="Löschen">&times;</button></div>`).join("");
            tasksEl.querySelectorAll("[data-chore-del]").forEach((btn) => {
              btn.addEventListener("click", async () => {
                try {
                  await apiFetch("/api/chores/" + encodeURIComponent(btn.dataset.choreDel), { method: "DELETE" });
                  notify("Aufgabe gelöscht", "success");
                  loadChores();
                } catch (err) {
                  notify("Fehler: " + err.message, "error");
                }
              });
            });
          }
        }
      } catch (_) {}
    };

    card.querySelector("#btn-chore-presets")?.addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/chores/presets", { method: "POST" });
        notify(`${res.added || 0} Standard-Aufgabe(n) hinzugefügt`, "success");
        loadChores();
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });
    card.querySelector("#btn-chore-add")?.addEventListener("click", async () => {
      const title = (card.querySelector("#chore-title")?.value || "").trim();
      if (!title) return notify("Bitte Titel eingeben", "error");
      try {
        await apiFetch("/api/chores", {
          method: "POST",
          body: {
            icon: card.querySelector("#chore-icon")?.value || "⭐",
            title,
            minutes: parseInt(card.querySelector("#chore-minutes")?.value, 10) || 15,
            group_id: card.querySelector("#chore-group")?.value || "",
            max_per_day: parseInt(card.querySelector("#chore-maxday")?.value, 10) || 1,
            enabled: true,
          },
        });
        card.querySelector("#chore-title").value = "";
        notify("Aufgabe angelegt", "success");
        loadChores();
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });

    loadChores();
    document.querySelector('[data-view="family"]')?.addEventListener("click", loadChores);
    setInterval(loadChores, 10000);
  }

  function mountFamilySuiteCard() {
    const famHost = document.getElementById("family-view-grid") || document.getElementById("view-family");
    if (!famHost || document.getElementById("family-suite-card")) return;
    const card = document.createElement("article");
    card.className = "card";
    card.id = "family-suite-card";
    card.innerHTML = [
      '<div class="card-header"><h3>Familie, Berichte &amp; Sicherheit</h3><span class="badge badge-muted" id="fam-holiday-badge">Normalbetrieb</span></div>',

      // Point 2: Weekend / Holiday mode
      '<div style="margin-bottom:14px">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:6px">Wochenend- / Ferien-Modus (pausiert Tageskontingente)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">',
      '    <button type="button" class="btn btn-sm btn-secondary" data-hol-hours="24" data-hol-label="Wochenend-Modus">+24 Std.</button>',
      '    <button type="button" class="btn btn-sm btn-secondary" data-hol-hours="48" data-hol-label="Wochenend-Modus">+48 Std.</button>',
      '    <button type="button" class="btn btn-sm btn-secondary" data-hol-hours="168" data-hol-label="Ferien-Modus">+7 Tage</button>',
      '    <button type="button" class="btn btn-sm btn-danger" data-hol-hours="0" data-hol-label="">Beenden</button>',
      '    <span id="fam-holiday-info" class="muted" style="font-size:12px"></span>',
      '  </div>',
      '</div>',

      // Point 1: Voucher templates & batch issuance
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px;margin-bottom:14px">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:6px">Aufgaben- &amp; Belohnungs-Vorlagen (Batch-Gutscheine)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px">',
      '    <input type="text" id="fam-tpl-name" placeholder="z. B. Zimmer aufgeräumt" style="flex:1 1 160px">',
      '    <select id="fam-tpl-svc"><option value="youtube_main">YouTube (normal)</option><option value="youtube">YouTube (komplett)</option><option value="youtube_kids">YouTube Kids</option><option value="roblox">Roblox</option><option value="minecraft">Minecraft</option><option value="tiktok">TikTok</option><option value="netflix">Netflix</option></select>',
      '    <select id="fam-tpl-min"><option value="15">15m</option><option value="30" selected>30m</option><option value="45">45m</option><option value="60">60m</option></select>',
      '    <input type="number" id="fam-tpl-days" min="0" max="365" value="14" title="Gültig in Tagen (0 = unbegrenzt)" style="width:72px">',
      '    <button type="button" class="btn btn-sm btn-primary" id="btn-fam-tpl-add">Vorlage anlegen</button>',
      '  </div>',
      '  <div id="fam-tpl-list" class="muted" style="font-size:12px">Lade Vorlagen…</div>',
      '</div>',

      // Point 3: Weekly family report
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px;margin-bottom:14px">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">',
      '    <span style="font-weight:600;font-size:13px">Wöchentlicher Familien-Rückblick (Opt-in)</span>',
      '    <div style="display:flex;gap:6px"><button type="button" class="btn btn-sm btn-secondary" id="btn-fam-rep-load">Vorschau</button><button type="button" class="btn btn-sm btn-primary" id="btn-fam-rep-send">Jetzt senden</button></div>',
      '  </div>',
      '  <div id="fam-rep-out" class="muted" style="font-size:12px">Klicke auf „Vorschau“, um die aktuelle Übersicht zu sehen.</div>',
      '</div>',

      // Point 7: Per-device Top Sites (7 / 30 days)
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px;margin-bottom:14px">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:6px">Top-Seiten pro Gerät (7 / 30 Tage)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">',
      '    <select id="fam-top-client-sel" style="flex:1 1 180px"><option value="">Gerät wählen…</option><option value="__manual__">✏️ Manuell eingeben…</option></select>',
      '    <input type="text" id="fam-top-client" class="hidden" placeholder="IP, MAC oder Gerätename" style="flex:1 1 180px">',
      '    <select id="fam-top-range"><option value="24h">24 Std.</option><option value="7d" selected>7 Tage</option><option value="30d">30 Tage</option></select>',
      '    <button type="button" class="btn btn-sm btn-secondary" id="btn-fam-top-load">Anzeigen</button>',
      '  </div>',
      '  <div id="fam-top-out" class="muted" style="font-size:12px">Gerät eingeben, um Top-Domains der letzten 7 oder 30 Tage anzuzeigen.</div>',
      '</div>',

      // Point 8: Single-Group JSON Export / Import
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px;margin-bottom:14px">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:6px">Gruppen Export / Import (.json)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">',
      '    <select id="fam-exp-group" style="min-width:150px"></select>',
      '    <button type="button" class="btn btn-sm btn-secondary" id="btn-fam-grp-export">Export (.json)</button>',
      '    <label class="btn btn-sm btn-secondary" style="cursor:pointer;margin:0">Import (.json)<input type="file" id="fam-grp-import-file" accept=".json,application/json" style="display:none"></label>',
      '  </div>',
      '</div>',

      // Point 9: DoH / VPN-Bypass Alert Detection
      '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">',
      '    <span style="font-weight:600;font-size:13px">DoH- / VPN-Bypass-Warnungen</span>',
      '    <button type="button" class="btn btn-sm btn-ghost" id="btn-fam-bypass-refresh">Prüfen</button>',
      '  </div>',
      '  <div id="fam-bypass-list" class="muted" style="font-size:12px">Prüfe…</div>',
      '</div>',
    ].join("\n");
    famHost.appendChild(card);

    const loadHoliday = async () => {
      try {
        const d = await apiFetch("/api/holiday-mode");
        const badge = card.querySelector("#fam-holiday-badge");
        const info = card.querySelector("#fam-holiday-info");
        if (d.active) {
          badge.textContent = d.label || "Ferien-Modus aktiv";
          badge.className = "badge badge-ok";
          info.textContent = "Aktiv bis " + new Date(d.until).toLocaleString("de-DE");
        } else {
          badge.textContent = "Normalbetrieb";
          badge.className = "badge badge-muted";
          info.textContent = "";
        }
      } catch (_) {}
    };
    card.querySelectorAll("[data-hol-hours]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await apiFetch("/api/holiday-mode", {
            method: "PUT",
            body: { hours: parseInt(btn.dataset.holHours, 10) || 0, label: btn.dataset.holLabel || "" },
          });
          notify(parseInt(btn.dataset.holHours, 10) > 0 ? "Wochenend-/Ferien-Modus aktiviert" : "Normalbetrieb wieder aktiv", "success");
          loadHoliday();
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
    });

    const loadTemplates = async () => {
      try {
        const d = await apiFetch("/api/vouchers/templates");
        const list = Array.isArray(d.templates) ? d.templates : [];
        const el = card.querySelector("#fam-tpl-list");
        if (!list.length) {
          el.textContent = "Noch keine Vorlagen angelegt.";
          return;
        }
        el.innerHTML = list.map((t) => {
          const exp = t.expires_in_days > 0 ? ` · ${t.expires_in_days}d gültig` : "";
          return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:4px 0"><span><strong>${esc(t.name)}</strong> (+${t.minutes}m ${esc(t.service_id || t.domain || "Bonus")}${exp})</span><span style="display:flex;gap:6px"><button type="button" class="btn btn-sm btn-primary" data-issue-tpl="${esc(t.id)}" data-issue-cnt="1">+1 Code</button><button type="button" class="btn btn-sm btn-secondary" data-issue-tpl="${esc(t.id)}" data-issue-cnt="3">+3 Codes</button><button type="button" class="btn btn-sm btn-ghost" data-del-tpl="${esc(t.id)}">Löschen</button></span></div>`;
        }).join("");
        el.querySelectorAll("[data-issue-tpl]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              const res = await apiFetch("/api/vouchers/templates/" + encodeURIComponent(btn.dataset.issueTpl) + "/issue", {
                method: "POST",
                body: { count: parseInt(btn.dataset.issueCnt, 10) || 1 },
              });
              const codes = (res.issued || []).map((v) => v.code).join(", ");
              notify("Erzeugte Codes: " + codes, "success");
              window.dispatchEvent(new CustomEvent("localdns:vouchers-changed"));
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
        el.querySelectorAll("[data-del-tpl]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await apiFetch("/api/vouchers/templates/" + encodeURIComponent(btn.dataset.delTpl), { method: "DELETE" });
              loadTemplates();
            } catch (err) {
              notify("Fehler: " + err.message, "error");
            }
          });
        });
      } catch (_) {}
    };
    card.querySelector("#btn-fam-tpl-add")?.addEventListener("click", async () => {
      const name = (card.querySelector("#fam-tpl-name")?.value || "").trim();
      if (!name) return notify("Bitte Vorlagen-Name eingeben", "error");
      try {
        await apiFetch("/api/vouchers/templates", {
          method: "POST",
          body: {
            name,
            kind: "service_allow",
            service_id: card.querySelector("#fam-tpl-svc")?.value || "youtube_main",
            minutes: parseInt(card.querySelector("#fam-tpl-min")?.value, 10) || 30,
            expires_in_days: parseInt(card.querySelector("#fam-tpl-days")?.value, 10) || 0,
          },
        });
        card.querySelector("#fam-tpl-name").value = "";
        notify("Vorlage gespeichert", "success");
        loadTemplates();
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });

    card.querySelector("#btn-fam-rep-load")?.addEventListener("click", async () => {
      try {
        const rep = await apiFetch("/api/reports/family");
        const lines = [esc(rep.summary || "")];
        if (Array.isArray(rep.top_blocked) && rep.top_blocked.length) {
          lines.push("Top blockiert: " + rep.top_blocked.map((x) => "<code>" + esc(x) + "</code>").join(" "));
        }
        if (Array.isArray(rep.group_summaries) && rep.group_summaries.length) {
          lines.push("Budgets: " + rep.group_summaries.map(esc).join(" · "));
        }
        card.querySelector("#fam-rep-out").innerHTML = lines.join("<br>");
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });
    card.querySelector("#btn-fam-rep-send")?.addEventListener("click", async () => {
      try {
        await apiFetch("/api/reports/family/send", { method: "POST" });
        notify("Familien-Rückblick gesendet", "success");
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });

    const topSel = card.querySelector("#fam-top-client-sel");
    const topInp = card.querySelector("#fam-top-client");
    const loadTopDevices = async () => {
      if (!topSel) return;
      try {
        const d = await apiFetch("/api/devices");
        const seen = new Map();
        const addEntry = (val, label) => {
          const v = String(val || "").trim();
          if (!v || seen.has(v.toLowerCase())) return;
          seen.set(v.toLowerCase(), { value: v, label: label || v });
        };
        for (const dev of (d.devices || [])) {
          const val = dev.last_ip || dev.mac;
          const lbl = dev.name ? `${dev.name}${dev.last_ip ? " (" + dev.last_ip + ")" : ""}` : val;
          addEntry(val, lbl);
        }
        for (const c of (d.discovered || [])) {
          const val = c.ip || c.mac;
          const lbl = c.hostname ? `${c.hostname}${c.ip ? " (" + c.ip + ")" : ""}` : val;
          addEntry(val, lbl);
        }
        const items = Array.from(seen.values()).sort((a, b) => a.label.localeCompare(b.label, "de"));
        const prev = topSel.value;
        topSel.innerHTML =
          '<option value="">Gerät wählen…</option>' +
          items.map((it) => `<option value="${esc(it.value)}">${esc(it.label)}</option>`).join("") +
          '<option value="__manual__">✏️ Manuell eingeben…</option>';
        if (prev) topSel.value = prev;
      } catch (_) {}
    };
    const loadTopStats = async () => {
      const selVal = (topSel?.value || "").trim();
      const client = selVal === "__manual__" ? (topInp?.value || "").trim() : selVal;
      const range = card.querySelector("#fam-top-range")?.value || "7d";
      if (!client) return notify("Bitte ein Gerät auswählen oder manuell eingeben", "error");
      try {
        const st = await apiFetch("/api/clients/stats?client=" + encodeURIComponent(client) + "&range=" + encodeURIComponent(range));
        const total = st.total ?? st.total_queries ?? 0;
        const blocked = st.blocked ?? st.blocked_queries ?? 0;
        const ratio = typeof st.block_ratio === "number" ? st.block_ratio.toFixed(1) : "0.0";
        const topA = (st.top_domains || st.top_allowed || []).slice(0, 6).map((d) => `<code>${esc(d.domain)}</code> (${d.count})`).join(", ");
        const topB = (st.top_blocked || []).slice(0, 6).map((d) => `<code>${esc(d.domain)}</code> (${d.count})`).join(", ");
        card.querySelector("#fam-top-out").innerHTML =
          `Anfragen: <strong>${total}</strong> · Geblockt: <strong>${blocked}</strong> (${ratio}%)` +
          (topA ? `<br>Top-Seiten: ${topA}` : "") +
          (topB ? `<br>Top blockiert: ${topB}` : "");
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    };
    topSel?.addEventListener("change", () => {
      const isManual = topSel.value === "__manual__";
      if (topInp) {
        topInp.classList.toggle("hidden", !isManual);
        if (isManual) topInp.focus();
      }
      if (!isManual && topSel.value) loadTopStats();
    });
    loadTopDevices();

    card.querySelector("#btn-fam-top-load")?.addEventListener("click", loadTopStats);

    const loadExportGroups = async () => {
      try {
        const d = await apiFetch("/api/groups");
        const sel = card.querySelector("#fam-exp-group");
        if (sel) sel.innerHTML = (d.groups || []).map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join("");
      } catch (_) {}
    };
    card.querySelector("#btn-fam-grp-export")?.addEventListener("click", () => {
      const gid = card.querySelector("#fam-exp-group")?.value;
      if (!gid) return;
      const a = document.createElement("a");
      a.href = "/api/groups/" + encodeURIComponent(gid) + "/export";
      a.download = "localdns-group-" + gid + ".json";
      a.click();
    });
    card.querySelector("#fam-grp-import-file")?.addEventListener("change", async (ev) => {
      const f = ev.target.files?.[0];
      if (!f) return;
      try {
        const text = await f.text();
        const obj = JSON.parse(text);
        const res = await apiFetch("/api/groups/import", { method: "POST", body: obj });
        notify("Gruppe importiert: " + (res.group?.name || ""), "success");
        loadExportGroups();
      } catch (err) {
        notify("Import fehlgeschlagen: " + err.message, "error");
      } finally {
        ev.target.value = "";
      }
    });

    const loadBypass = async () => {
      try {
        const d = await apiFetch("/api/security/bypass-alerts");
        const alerts = Array.isArray(d.alerts) ? d.alerts : [];
        const el = card.querySelector("#fam-bypass-list");
        if (!alerts.length) {
          el.innerHTML = '<span style="color:#22c55e">Keine auffälligen DoH-/VPN-Umgehungsversuche erkannt.</span>';
          return;
        }
        el.innerHTML = alerts.map((a) => {
          const badgeCls = a.severity === "high" ? "badge-danger" : "badge-warn";
          const who = a.client_name ? `${esc(a.client_name)} (${esc(a.client_ip)})` : esc(a.client_ip);
          return `<div style="padding:4px 0"><span class="badge ${badgeCls}">${a.hits}×</span> <strong>${who}</strong> — ${(a.domains || []).map((x) => "<code>" + esc(x) + "</code>").join(" ")}</div>`;
        }).join("");
      } catch (_) {}
    };
    card.querySelector("#btn-fam-bypass-refresh")?.addEventListener("click", loadBypass);

    loadHoliday();
    loadTemplates();
    loadExportGroups();
    loadBypass();
    mountToolsExtCards();
  }

  function mountToolsExtCards() {
    const diagView = document.getElementById("view-diagnostics");
    if (diagView && !document.getElementById("tools-ext-card")) {
      const card = document.createElement("article");
      card.className = "card";
      card.id = "tools-ext-card";
      card.style.marginTop = "16px";
      card.innerHTML = [
        '<div class="card-header"><h3>Diagnose, Aufnahme-Modus &amp; Heatmap</h3></div>',

        // Point 1: App Recorder
        '<div style="margin-bottom:16px">',
        '  <div style="font-weight:600;font-size:13px;margin-bottom:6px">Aufnahme-Modus (App-Whitelisting-Assistent)</div>',
        '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px">',
        '    <input type="text" id="rec-client" placeholder="IP, MAC oder Gerätename (leer = alle)" style="flex:1 1 180px">',
        '    <select id="rec-secs"><option value="60" selected>Letzte 60 Sek.</option><option value="120">Letzte 2 Min.</option><option value="300">Letzte 5 Min.</option></select>',
        '    <button type="button" class="btn btn-sm btn-primary" id="btn-rec-scan">Auswerten</button>',
        '  </div>',
        '  <div id="rec-out" class="muted" style="font-size:12px">Starte die App auf dem Gerät und klicke dann auf „Auswerten“.</div>',
        '  <div id="rec-actions" class="hidden" style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">',
        '    <button type="button" class="btn btn-sm btn-secondary" id="btn-rec-allow-global">Ausgewählte global erlauben</button>',
        '    <select id="rec-group-sel"></select>',
        '    <button type="button" class="btn btn-sm btn-primary" id="btn-rec-allow-group">Für Gruppe erlauben</button>',
        '  </div>',
        '</div>',

        // Point 2: Rule Priority Debugger
        '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px;margin-bottom:16px">',
        '  <div style="font-weight:600;font-size:13px;margin-bottom:6px">Regel-Debugger („Warum geblockt / erlaubt?“)</div>',
        '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px">',
        '    <input type="text" id="dbg-domain" placeholder="z. B. youtube.com" style="flex:1 1 180px">',
        '    <input type="text" id="dbg-client" placeholder="Client-IP (optional)" style="flex:0 1 150px">',
        '    <button type="button" class="btn btn-sm btn-secondary" id="btn-dbg-run">Prüfen</button>',
        '  </div>',
        '  <div id="dbg-out" class="muted" style="font-size:12px">Domain eingeben, um jede Prüf-Ebene in exakter Reihenfolge zu sehen.</div>',
        '</div>',

        // Point 3: 24h x 7d Heatmap
        '<div style="border-top:1px solid var(--border,#2a354d);padding-top:12px">',
        '  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">',
        '    <span style="font-weight:600;font-size:13px">Aktivitäts-Heatmap (24 Std. × 7 Tage)</span>',
        '    <div style="display:flex;gap:6px"><input type="text" id="hm-client" placeholder="Gerät/IP (leer = alle)" style="width:160px"><button type="button" class="btn btn-sm btn-ghost" id="btn-hm-load">Aktualisieren</button></div>',
        '  </div>',
        '  <div id="hm-grid" style="overflow-x:auto"></div>',
        '</div>',
      ].join("\n");
      diagView.appendChild(card);

      const loadRecGroups = async () => {
        try {
          const d = await apiFetch("/api/groups");
          const sel = card.querySelector("#rec-group-sel");
          if (sel) sel.innerHTML = (d.groups || []).map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join("");
        } catch (_) {}
      };
      card.querySelector("#btn-rec-scan")?.addEventListener("click", async () => {
        const client = (card.querySelector("#rec-client")?.value || "").trim();
        const secs = card.querySelector("#rec-secs")?.value || "60";
        try {
          const d = await apiFetch("/api/recorder/blocked?client=" + encodeURIComponent(client) + "&seconds=" + encodeURIComponent(secs));
          const list = Array.isArray(d.domains) ? d.domains : [];
          const out = card.querySelector("#rec-out");
          const acts = card.querySelector("#rec-actions");
          if (!list.length) {
            out.textContent = "In diesem Zeitraum wurden keine blockierten Domains gefunden.";
            acts.classList.add("hidden");
            return;
          }
          out.innerHTML = list.map((it) => `<label style="display:flex;align-items:center;gap:8px;padding:3px 0"><input type="checkbox" class="rec-dom-chk" value="${esc(it.domain)}" checked> <code>${esc(it.domain)}</code> <span class="badge badge-muted">${it.count}×</span> <span class="muted">${esc(it.reason || "")}</span></label>`).join("");
          acts.classList.remove("hidden");
          loadRecGroups();
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
      const applyRec = async (scope) => {
        const domains = Array.from(card.querySelectorAll(".rec-dom-chk:checked")).map((c) => c.value);
        if (!domains.length) return notify("Keine Domains ausgewählt", "error");
        const group_id = scope === "group" ? (card.querySelector("#rec-group-sel")?.value || "") : "";
        try {
          const res = await apiFetch("/api/recorder/whitelist", { method: "POST", body: { domains, scope, group_id } });
          notify(`${res.added || 0} Domain(s) freigegeben`, "success");
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      };
      card.querySelector("#btn-rec-allow-global")?.addEventListener("click", () => applyRec("global"));
      card.querySelector("#btn-rec-allow-group")?.addEventListener("click", () => applyRec("group"));

      card.querySelector("#btn-dbg-run")?.addEventListener("click", async () => {
        const dom = (card.querySelector("#dbg-domain")?.value || "").trim();
        const cli = (card.querySelector("#dbg-client")?.value || "").trim();
        if (!dom) return notify("Bitte eine Domain eingeben", "error");
        try {
          const d = await apiFetch("/api/debug/rule?domain=" + encodeURIComponent(dom) + "&client=" + encodeURIComponent(cli));
          const badgeCls = d.final_status === "blocked" ? "badge-danger" : "badge-ok";
          const rows = (d.steps || []).map((s) => {
            const ic = s.status === "hit" ? "●" : (s.status === "skip" ? "○" : "✓");
            const col = s.status === "hit" ? "#f59e0b" : (s.status === "skip" ? "#64748b" : "#22c55e");
            return `<div style="padding:2px 0"><span style="color:${col};font-weight:700">${ic}</span> <strong>${esc(s.layer)}:</strong> ${esc(s.detail)}</div>`;
          }).join("");
          card.querySelector("#dbg-out").innerHTML = `<div style="margin-bottom:6px">Ergebnis: <span class="badge ${badgeCls}">${esc(d.final_status)}</span> — <strong>${esc(d.winning_rule)}</strong></div>${rows}`;
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });

      const loadHeatmap = async () => {
        const cli = (card.querySelector("#hm-client")?.value || "").trim();
        try {
          const d = await apiFetch("/api/stats/heatmap?client=" + encodeURIComponent(cli));
          const days = d.days || ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"];
          const max = Math.max(1, d.max_total || 1);
          const rows = (d.total || []).map((hours, di) => {
            const cells = hours.map((cnt, hi) => {
              const blk = ((d.blocked || [])[di] || [])[hi] || 0;
              const alpha = cnt === 0 ? 0.08 : Math.min(0.95, 0.2 + (cnt / max) * 0.75);
              const rgb = blk > cnt / 2 ? "244,63,94" : "56,189,248";
              return `<div title="${days[di]} ${String(hi).padStart(2, "0")}:00 — ${cnt} Anfragen (${blk} geblockt)" style="width:14px;height:14px;border-radius:3px;background:rgba(${rgb},${alpha.toFixed(2)})"></div>`;
            }).join("");
            return `<div style="display:flex;align-items:center;gap:3px;margin-bottom:3px"><span style="width:24px;font-size:11px" class="muted">${days[di]}</span>${cells}</div>`;
          }).join("");
          card.querySelector("#hm-grid").innerHTML = rows + `<div class="muted" style="font-size:11px;margin-top:4px">${d.total_queries || 0} Anfragen (${d.blocked_queries || 0} geblockt) · Blau = erlaubt, Rot = überwiegend geblockt</div>`;
        } catch (_) {}
      };
      card.querySelector("#btn-hm-load")?.addEventListener("click", loadHeatmap);
      loadHeatmap();
    }

    // Point 5: Users & Roles card in Settings
    const settingsView = document.getElementById("view-settings");
    if (settingsView && !document.getElementById("users-roles-card")) {
      const uCard = document.createElement("article");
      uCard.className = "card";
      uCard.id = "users-roles-card";
      uCard.style.marginTop = "16px";
      uCard.innerHTML = [
        '<div class="card-header"><h3>Benutzer &amp; Rollen</h3></div>',
        '<p class="muted card-desc">Zusätzliche Konten mit eingeschränkten Rechten: <strong>Eltern</strong> (Gruppen, Auszeiten, Gutscheine, Anfragen), <strong>Lesen</strong> (nur Ansicht) oder <strong>Admin</strong>.</p>',
        '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">',
        '  <input type="text" id="usr-name" placeholder="Benutzername" style="flex:1 1 140px">',
        '  <select id="usr-role"><option value="parent">Eltern</option><option value="viewer">Lesen</option><option value="admin">Admin</option></select>',
        '  <input type="password" id="usr-pass" placeholder="Passwort (min. 8 Zeichen)" style="flex:1 1 160px">',
        '  <button type="button" class="btn btn-sm btn-primary" id="btn-usr-add">Speichern</button>',
        '</div>',
        '<div id="usr-list" class="muted" style="font-size:12px">Lade Benutzer…</div>',
      ].join("\n");
      settingsView.appendChild(uCard);

      const loadUsers = async () => {
        try {
          const d = await apiFetch("/api/auth/users");
          const users = Array.isArray(d.users) ? d.users : [];
          const el = uCard.querySelector("#usr-list");
          if (!users.length) {
            el.textContent = "Keine zusätzlichen Benutzer angelegt (nur Haupt-Admin: " + (d.primary_username || "admin") + ").";
            return;
          }
          el.innerHTML = users.map((u) => {
            const lbl = u.role === "parent" ? "Eltern" : (u.role === "viewer" ? "Lesen" : "Admin");
            return `<div style="display:flex;justify-content:space-between;align-items:center;padding:4px 0"><span><strong>${esc(u.username)}</strong> <span class="badge badge-muted">${lbl}</span></span><button type="button" class="btn btn-sm btn-ghost" data-del-usr="${esc(u.username)}">Löschen</button></div>`;
          }).join("");
          el.querySelectorAll("[data-del-usr]").forEach((btn) => {
            btn.addEventListener("click", async () => {
              if (!confirm("Benutzer wirklich löschen?")) return;
              try {
                await apiFetch("/api/auth/users/" + encodeURIComponent(btn.dataset.delUsr), { method: "DELETE" });
                loadUsers();
              } catch (err) {
                notify("Fehler: " + err.message, "error");
              }
            });
          });
        } catch (_) {}
      };
      uCard.querySelector("#btn-usr-add")?.addEventListener("click", async () => {
        const username = (uCard.querySelector("#usr-name")?.value || "").trim();
        const role = uCard.querySelector("#usr-role")?.value || "parent";
        const password = uCard.querySelector("#usr-pass")?.value || "";
        try {
          await apiFetch("/api/auth/users", { method: "POST", body: { username, role, password } });
          uCard.querySelector("#usr-name").value = "";
          uCard.querySelector("#usr-pass").value = "";
          notify("Benutzer gespeichert", "success");
          loadUsers();
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
      loadUsers();
    }
  }

  // Point 3: Automatically redirect 'parent' role users to /parent unless ?full=1 is set.
  async function checkParentAutoRedirect() {
    try {
      if (window.location.pathname !== "/" || new URLSearchParams(window.location.search).has("full")) return;
      const st = await apiFetch("/api/auth/status");
      if (st && st.enabled && st.authenticated && st.role === "parent") {
        window.location.replace("/parent");
      }
    } catch (_) {}
  }

  // Point 7: Internal Health-Watchdog traffic light pill in the top header.
  function mountHealthWatchdogPill() {
    const topRight = document.querySelector(".topbar-right");
    if (!topRight || document.getElementById("health-watchdog-pill")) return;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = "health-watchdog-pill";
    btn.className = "btn btn-sm btn-ghost";
    btn.style.display = "inline-flex";
    btn.style.alignItems = "center";
    btn.style.gap = "6px";
    btn.innerHTML = '<span id="wd-dot" style="width:9px;height:9px;border-radius:50%;background:#22c55e;display:inline-block"></span><span id="wd-label">Health</span>';
    topRight.insertBefore(btn, topRight.firstChild);

    let lastData = null;
    const refresh = async () => {
      try {
        const d = await apiFetch("/api/health/watchdog");
        lastData = d;
        const dot = btn.querySelector("#wd-dot");
        const lbl = btn.querySelector("#wd-label");
        if (d.status === "error") {
          dot.style.background = "#f43f5e";
          lbl.textContent = `Warnung (${d.ok_count}/${d.total_count})`;
        } else if (d.status === "warn") {
          dot.style.background = "#f59e0b";
          lbl.textContent = `Hinweis (${d.ok_count}/${d.total_count})`;
        } else {
          dot.style.background = "#22c55e";
          lbl.textContent = `OK (${d.ok_count}/${d.total_count})`;
        }
        btn.title = (d.checks || []).map((c) => `${c.name}: ${c.detail}`).join("\n");
      } catch (_) {}
    };

    btn.addEventListener("click", async () => {
      await refresh();
      if (!lastData) return;
      const lines = (lastData.checks || []).map((c) => {
        const ic = c.status === "ok" ? "✅" : (c.status === "error" ? "❌" : "⚠️");
        return `${ic} ${c.name}: ${c.detail}`;
      });
      alert("LocalDNS Health-Watchdog\n\n" + lines.join("\n"));
    });

    refresh();
    setInterval(refresh, 5 * 60 * 1000);
  }

  function mountBlockpageCACard() {
    const bpFields = document.getElementById("settings-blockpage-fields");
    if (!bpFields || document.getElementById("blockpage-ca-box")) return;
    const box = document.createElement("div");
    box.id = "blockpage-ca-box";
    box.style.marginTop = "12px";
    box.style.padding = "12px";
    box.style.borderRadius = "8px";
    box.style.border = "1px solid var(--border, #2a354d)";
    box.style.background = "rgba(15, 23, 42, 0.35)";
    box.innerHTML = [
      '<label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600">',
      '  <input type="checkbox" id="settings-blockpage-https-ca">',
      '  <span>HTTPS-Sperrseite aktivieren (Lokale Blockpage-CA)</span>',
      '</label>',
      '<p class="muted" style="margin:6px 0 8px;font-size:12px">',
      '  Signiert für gesperrte HTTPS-Domains dynamisch Zertifikate mit deiner lokalen Root-CA, damit die Sperrseite auch bei <code>https://</code> ohne Browser-Warnung erscheint (sobald die <code>.crt</code>-Datei einmalig auf dem Gerät installiert ist). Eigene LocalDNS-Domains bleiben unberührt.',
      '</p>',
      '<div id="blockpage-ca-status" class="muted" style="font-size:12px;margin-bottom:8px">Lade CA-Status…</div>',
      '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">',
      '  <a class="btn btn-secondary btn-sm" id="btn-bp-ca-download" href="/blockpage-ca.crt" download="localdns-blockpage-ca.crt">CA-Zertifikat herunterladen (.crt)</a>',
      '  <button type="button" class="btn btn-secondary btn-sm" id="btn-bp-ca-regen">CA neu erzeugen</button>',
      '</div>',
      '<details style="margin-top:8px;font-size:12px" class="muted">',
      '  <summary style="cursor:pointer">Kurzanleitung: Zertifikat auf Geräten installieren</summary>',
      '  <ul style="margin:6px 0 0 18px;padding:0;line-height:1.5">',
      '    <li><strong>Windows:</strong> <code>.crt</code> öffnen → <em>Lokaler Computer</em> → <em>Vertrauenswürdige Stammzertifizierungsstellen</em>.</li>',
      '    <li><strong>iPhone / iPad:</strong> Datei laden → Profil installieren → <em>Einstellungen → Allgemein → Info → Zertifikatsvertrauenseinstellungen</em> aktivieren.</li>',
      '    <li><strong>Android:</strong> <em>Einstellungen → Sicherheit → Zertifikat installieren (CA-Zertifikat)</em>.</li>',
      '  </ul>',
      '</details>',
      '<div style="margin-top:12px;padding-top:12px;border-top:1px solid var(--border, #2a354d)">',
      '  <div style="font-weight:600;font-size:13px;margin-bottom:8px">Portal-Design (/blocked)</div>',
      '  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">',
      '    <label style="flex:1 1 200px;font-size:12px" class="muted">Portal-Titel<input type="text" id="settings-blockpage-title" placeholder="LocalDNS — Geräte-Portal" maxlength="80" style="width:100%;margin-top:4px"></label>',
      '    <label style="flex:0 0 140px;font-size:12px" class="muted">Standard-Design<select id="settings-blockpage-theme" style="width:100%;margin-top:4px"><option value="dark">Dunkel</option><option value="light">Hell</option></select></label>',
      '    <label style="flex:0 0 150px;font-size:12px" class="muted">Eltern-PIN (4–8 Ziff.)<input type="password" inputmode="numeric" id="settings-blockpage-pin" placeholder="leer = unverändert" maxlength="8" style="width:100%;margin-top:4px"></label>',
      '    <button type="button" class="btn btn-secondary btn-sm" id="btn-bp-branding-save">Portal-Design speichern</button>',
      '    <button type="button" class="btn btn-danger btn-sm hidden" id="btn-bp-pin-clear">PIN löschen</button>',
      '  </div>',
      '</div>',
    ].join("\n");
    bpFields.appendChild(box);

    const chk = box.querySelector("#settings-blockpage-https-ca");
    const statusEl = box.querySelector("#blockpage-ca-status");
    const regenBtn = box.querySelector("#btn-bp-ca-regen");
    const titleInp = box.querySelector("#settings-blockpage-title");
    const themeSel = box.querySelector("#settings-blockpage-theme");
    const pinInp = box.querySelector("#settings-blockpage-pin");
    const brandingBtn = box.querySelector("#btn-bp-branding-save");
    const pinClearBtn = box.querySelector("#btn-bp-pin-clear");

    const loadStatus = async () => {
      try {
        const d = await apiFetch("/api/blockpage/ca");
        chk.checked = Boolean(d.enabled);
        if (titleInp && document.activeElement !== titleInp) titleInp.value = d.title || "";
        if (themeSel && document.activeElement !== themeSel) themeSel.value = d.theme === "light" ? "light" : "dark";
        if (pinClearBtn) pinClearBtn.classList.toggle("hidden", !d.has_parent_pin);
        const ca = d.ca || {};
        const lines = [];
        if (d.block_mode !== "page") {
          lines.push('<span style="color:#f59e0b">Hinweis: Oben noch <strong>Blockierungs-Modus: Sperrseite (page)</strong> auswählen, damit die Umleitung aktiv wird.</span>');
        }
        if (ca.exists) {
          lines.push(`CA aktiv: <strong>${esc(ca.subject || "LocalDNS Blockpage Root CA")}</strong> (gültig bis ${esc(ca.not_after || "-")})`);
          if (ca.fingerprint_sha256) {
            lines.push(`SHA-256: <code style="font-size:11px;word-break:break-all">${esc(ca.fingerprint_sha256)}</code>`);
          }
        } else {
          lines.push("Noch keine CA erzeugt — wird beim Aktivieren oder Download automatisch erstellt.");
        }
        if (d.https_error) {
          lines.push(`<span style="color:#f43f5e">${esc(d.https_error)}</span>`);
        } else if (d.https_running) {
          lines.push('<span style="color:#22c55e">HTTPS-Listener läuft</span>');
        }
        statusEl.innerHTML = lines.join("<br>");
      } catch (err) {
        statusEl.textContent = "CA-Status konnte nicht geladen werden: " + err.message;
      }
    };

    chk.addEventListener("change", async () => {
      try {
        await apiFetch("/api/blockpage/ca", { method: "PUT", body: { enabled: chk.checked } });
        notify(chk.checked ? "HTTPS-Sperrseite (Blockpage-CA) aktiviert" : "HTTPS-Sperrseite (Blockpage-CA) deaktiviert", "success");
        loadStatus();
      } catch (err) {
        notify("Fehler: " + err.message, "error");
        loadStatus();
      }
    });

    regenBtn.addEventListener("click", async () => {
      if (!confirm("Blockpage-CA wirklich neu erzeugen? Bereits auf Geräten installierte alte CA-Zertifikate werden dadurch ungültig.")) return;
      try {
        await apiFetch("/api/blockpage/ca/regenerate", { method: "POST" });
        notify("Neue Blockpage-CA erzeugt — bitte .crt auf den Geräten aktualisieren", "success");
        loadStatus();
      } catch (err) {
        notify("Fehler: " + err.message, "error");
      }
    });

    if (brandingBtn) {
      brandingBtn.addEventListener("click", async () => {
        try {
          const payload = {
            title: (titleInp?.value || "").trim(),
            theme: themeSel?.value === "light" ? "light" : "dark",
          };
          const pinVal = (pinInp?.value || "").trim();
          if (pinVal) payload.parent_pin = pinVal;
          await apiFetch("/api/blockpage/branding", { method: "PUT", body: payload });
          if (pinInp) pinInp.value = "";
          notify("Portal-Design gespeichert", "success");
          loadStatus();
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
    }
    if (pinClearBtn) {
      pinClearBtn.addEventListener("click", async () => {
        if (!confirm("Eltern-PIN wirklich löschen?")) return;
        try {
          await apiFetch("/api/blockpage/branding", {
            method: "PUT",
            body: { title: (titleInp?.value || "").trim(), theme: themeSel?.value === "light" ? "light" : "dark", clear_pin: true },
          });
          notify("Eltern-PIN entfernt", "success");
          loadStatus();
        } catch (err) {
          notify("Fehler: " + err.message, "error");
        }
      });
    }

    loadStatus();
    initProUpgradeModal();
    initOnboardingWizard();
  }

  function mountClusterHAAssistantCard() {
    const host = document.getElementById("view-cluster");
    if (!host || document.getElementById("cluster-ha-assistant-card")) return;

    const saved = (() => {
      try { return JSON.parse(localStorage.getItem("localdns.ha_wizard") || "{}"); } catch (_) { return {}; }
    })();
    const curHost = window.location.hostname || "";
    const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(curHost);
    const curPort = window.location.port || (window.location.protocol === "https:" ? "443" : "80");

    const defA = saved.siteAIP || (isIPv4 ? curHost : "192.168.1.3");
    const defPortA = saved.siteAPort || curPort || "8080";
    const defCIDRA = saved.siteACIDR || "192.168.1.0/24";
    const defB = saved.siteBIP || "10.20.0.3";
    const defPortB = saved.siteBPort || "8080";
    const defCIDRB = saved.siteBCIDR || "10.20.0.0/24";
    const defFallback = saved.fallbackDNS !== undefined ? saved.fallbackDNS : "1.1.1.1";
    const defInterval = saved.interval || "10s";
    const defMode = saved.mode || "failover";

    const card = document.createElement("article");
    card.className = "card";
    card.id = "cluster-ha-assistant-card";
    card.style.marginTop = "14px";
    card.innerHTML = [
      '<div class="card-header" style="flex-wrap:wrap;gap:10px">',
      '  <div>',
      '    <h2>🛡️ Multi-Site Ausfallschutz &amp; Loadbalancer-Assistent</h2>',
      '    <p class="muted" style="margin:3px 0 0;font-size:12.5px">Fertige MikroTik-RouterOS-v7- &amp; OPNsense-Regeln mit echtem DNS-Healthcheck (<code>/health/dns</code>).</p>',
      '  </div>',
      '  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">',
      '    <span class="badge badge-muted" id="ha-probe-badge">Healthcheck nicht getestet</span>',
      '    <button type="button" class="btn btn-sm btn-secondary" id="btn-ha-probe">/health/dns testen</button>',
      '  </div>',
      '</div>',
      '<div class="form-grid" style="grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px;margin-bottom:12px">',
      `  <div class="field"><label>Standort A IP (Zuhause / MikroTik)</label><input type="text" id="ha-site-a-ip" value="${esc(defA)}"></div>`,
      `  <div class="field"><label>Standort A Web-Port</label><input type="text" id="ha-site-a-port" value="${esc(defPortA)}"></div>`,
      `  <div class="field"><label>Standort A LAN-Subnetz</label><input type="text" id="ha-site-a-cidr" value="${esc(defCIDRA)}"></div>`,
      `  <div class="field"><label>Standort B IP (OPNsense / VPN)</label><input type="text" id="ha-site-b-ip" value="${esc(defB)}"></div>`,
      `  <div class="field"><label>Standort B Web-Port</label><input type="text" id="ha-site-b-port" value="${esc(defPortB)}"></div>`,
      `  <div class="field"><label>Standort B LAN-Subnetz</label><input type="text" id="ha-site-b-cidr" value="${esc(defCIDRB)}"></div>`,
      `  <div class="field"><label>Notfall-DNS (optional, Stufe 3)</label><input type="text" id="ha-fallback-dns" value="${esc(defFallback)}" placeholder="z. B. 1.1.1.1"></div>`,
      '  <div class="field"><label>Prüf-Intervall</label><select id="ha-interval"><option value="5s">5 Sek.</option><option value="10s">10 Sek.</option><option value="30s">30 Sek.</option></select></div>',
      '  <div class="field"><label>MikroTik-Modus</label><select id="ha-mode"><option value="failover">Failover (100% lokal → B)</option><option value="loadbalance">50/50 Loadbalance + Failover</option></select></div>',
      '</div>',
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px">',
      '  <div class="pill-group" id="ha-router-tabs">',
      '    <button type="button" class="pill active" data-ha-tab="mikrotik">MikroTik RouterOS v7 (Zuhause)</button>',
      '    <button type="button" class="pill" data-ha-tab="opnsense">OPNsense (Standort B)</button>',
      '  </div>',
      '  <button type="button" class="btn btn-sm btn-primary" id="btn-ha-copy">📋 Kopieren</button>',
      '</div>',
      '<pre class="mono" id="ha-output" style="margin:0;padding:12px 14px;border-radius:10px;background:rgba(0,0,0,0.28);border:1px solid var(--border,#2a354d);overflow-x:auto;font-size:12px;line-height:1.55;white-space:pre"></pre>',
    ].join("\n");
    host.appendChild(card);

    card.querySelector("#ha-interval").value = defInterval;
    card.querySelector("#ha-mode").value = defMode;

    let activeTab = "mikrotik";
    const getCfg = () => ({
      siteAIP: (card.querySelector("#ha-site-a-ip").value || "192.168.1.3").trim(),
      siteAPort: (card.querySelector("#ha-site-a-port").value || "8080").trim(),
      siteACIDR: (card.querySelector("#ha-site-a-cidr").value || "192.168.1.0/24").trim(),
      siteBIP: (card.querySelector("#ha-site-b-ip").value || "10.20.0.3").trim(),
      siteBPort: (card.querySelector("#ha-site-b-port").value || "8080").trim(),
      siteBCIDR: (card.querySelector("#ha-site-b-cidr").value || "10.20.0.0/24").trim(),
      fallbackDNS: (card.querySelector("#ha-fallback-dns").value || "").trim(),
      interval: card.querySelector("#ha-interval").value || "10s",
      mode: card.querySelector("#ha-mode").value || "failover",
    });

    const buildMikroTikScript = (c) => {
      const natLines = c.mode === "loadbalance"
        ? [
          `# Active-Active 50/50 Loadbalancing (UDP + TCP Port 53)`,
          `/ip/firewall/nat/add chain=dstnat src-address=${c.siteACIDR} src-address-list=!localdns-servers dst-address-type=!local protocol=udp dst-port=53 nth=2,1 action=dst-nat to-addresses=${c.siteAIP} to-ports=53 comment="localdns-ha-a-udp"`,
          `/ip/firewall/nat/add chain=dstnat src-address=${c.siteACIDR} src-address-list=!localdns-servers dst-address-type=!local protocol=udp dst-port=53 action=dst-nat to-addresses=${c.siteBIP} to-ports=53 comment="localdns-ha-b-udp"`,
          `/ip/firewall/nat/add chain=dstnat src-address=${c.siteACIDR} src-address-list=!localdns-servers dst-address-type=!local protocol=tcp dst-port=53 nth=2,1 action=dst-nat to-addresses=${c.siteAIP} to-ports=53 comment="localdns-ha-a-tcp"`,
          `/ip/firewall/nat/add chain=dstnat src-address=${c.siteACIDR} src-address-list=!localdns-servers dst-address-type=!local protocol=tcp dst-port=53 action=dst-nat to-addresses=${c.siteBIP} to-ports=53 comment="localdns-ha-b-tcp"`,
        ]
        : [
          `# Ausfallschutz: 100% lokal (Standort A) -> bei Ausfall automatisch Standort B (VPN)`,
          `/ip/firewall/nat/add chain=dstnat src-address=${c.siteACIDR} src-address-list=!localdns-servers dst-address-type=!local protocol=udp dst-port=53 action=dst-nat to-addresses=${c.siteAIP} to-ports=53 comment="localdns-ha-a-udp"`,
          `/ip/firewall/nat/add chain=dstnat src-address=${c.siteACIDR} src-address-list=!localdns-servers dst-address-type=!local protocol=tcp dst-port=53 action=dst-nat to-addresses=${c.siteAIP} to-ports=53 comment="localdns-ha-a-tcp"`,
        ];
      const lines = [
        `# === LocalDNS Multi-Site HA (MikroTik RouterOS v7) ===`,
        `# 1. Schleifenschutz (LocalDNS-Server von Umleitung ausnehmen)`,
        `/ip/firewall/address-list/add list=localdns-servers address=${c.siteAIP} comment="LocalDNS Standort A"`,
        `/ip/firewall/address-list/add list=localdns-servers address=${c.siteBIP} comment="LocalDNS Standort B"`,
        ``,
        `# 2. DHCP Dual-DNS (Basis-Redundanz fuer alle LAN-Clients)`,
        `/ip/dhcp-server/network/set [find where address="${c.siteACIDR}"] dns-server=${c.siteAIP},${c.siteBIP}`,
        ``,
        `# 3. Transparente Port-53-Steuerung`,
        ...natLines,
        ``,
        `# 4. Echter DNS-Healthcheck per Netwatch (/health/dns -> 200 OK vs. 503)`,
        `/tool/netwatch/add name="localdns-a" host=${c.siteAIP} type=http-get http-codes=200 url="http://${c.siteAIP}:${c.siteAPort}/health/dns" interval=${c.interval} timeout=2s \\`,
        `  down-script="/ip/firewall/nat/set [find comment~\"localdns-ha-a-\"] to-addresses=${c.siteBIP}; :log warning \"[LocalDNS-HA] Standort A down -> Failover auf Standort B (${c.siteBIP})\"" \\`,
        `  up-script="/ip/firewall/nat/set [find comment~\"localdns-ha-a-\"] to-addresses=${c.siteAIP}; :log info \"[LocalDNS-HA] Standort A wieder online -> Zurueck auf ${c.siteAIP}\""`,
      ];
      if (c.fallbackDNS) {
        lines.push(
          ``,
          `# 5. Stufe-3 Notfall-Fallback (nur aktiv, wenn Standort B ueber VPN auch nicht erreichbar ist)`,
          `/tool/netwatch/add name="localdns-b" host=${c.siteBIP} type=http-get http-codes=200 url="http://${c.siteBIP}:${c.siteBPort}/health/dns" interval=${c.interval} timeout=2s \\`,
          `  down-script=":if ([/tool/netwatch/get [find name=\"localdns-a\"] status]=\"down\") do={ /ip/firewall/nat/set [find comment~\"localdns-ha-\"] to-addresses=${c.fallbackDNS}; :log error \"[LocalDNS-HA] A+B down -> Notfall-DNS ${c.fallbackDNS}\" } else={ /ip/firewall/nat/set [find comment~\"localdns-ha-b-\"] to-addresses=${c.siteAIP} }" \\`,
          `  up-script="/ip/firewall/nat/set [find comment~\"localdns-ha-b-\"] to-addresses=${c.siteBIP}; :if ([/tool/netwatch/get [find name=\"localdns-a\"] status]=\"down\") do={ /ip/firewall/nat/set [find comment~\"localdns-ha-a-\"] to-addresses=${c.siteBIP} }"`
        );
      }
      lines.push(``, `# Tipp: Optional Masquerade auf VPN-Interface pruefen, falls Standort B Rueckroute braucht.`);
      return lines.join("\n");
    };

    const buildOPNsenseGuide = (c) => [
      `=== LocalDNS Multi-Site HA (OPNsense Standort B) ===`,
      ``,
      `TEIL A — Heimnetz Port 53 (UDP + TCP, volle Geräte-Erkennung):`,
      `  1. Services -> ISC DHCPv4 / Kea DHCP -> Subnet ${c.siteBCIDR}`,
      `     - DNS-Server 1: ${c.siteBIP}   (lokaler LocalDNS Standort B)`,
      `     - DNS-Server 2: ${c.siteAIP}   (Standort A über WireGuard/IPsec VPN)`,
      `     ${c.fallbackDNS ? `- Optional DNS-Server 3: ${c.fallbackDNS} (nur als letzte Notreserve)` : ""}`,
      `     (So bleiben die echten Client-IPs für Gruppen & Zeitbudgets erhalten!)`,
      ``,
      `  2. Optional: Live-Überwachung per OPNsense Monit (Services -> Monit):`,
      `     - Service Test: failed port ${c.siteBPort} protocol http request "/health/dns" status = 200`,
      `     - Host: ${c.siteBIP} (prüft echte DNS-Auflösung, nicht nur Ping!)`,
      ``,
      `  Hinweis: OPNsense HAProxy ist ein reiner TCP/HTTP-Proxy (kein UDP Port 53).`,
      ``,
      `TEIL B — DoT (:853) & DoH (:443) TCP-Failover mit OPNsense HAProxy:`,
      `  1. Health Monitor anlegen (Services -> HAProxy -> Settings -> Rules & Checks -> Health Monitors):`,
      `     - Name:       localdns_health_dns`,
      `     - Check type: HTTP`,
      `     - HTTP method: HEAD`,
      `     - Request URI: /health/dns`,
      `     - Check Port:  ${c.siteBPort}`,
      ``,
      `  2. Real Servers (Services -> HAProxy -> Settings -> Real Servers):`,
      `     - localdns_b: FQDN/IP = ${c.siteBIP} | Port = 443 (bzw. 853 für DoT) | Backup: AUS`,
      `     - localdns_a: FQDN/IP = ${c.siteAIP} | Port = 443 (bzw. 853 für DoT) | Backup: EIN`,
      ``,
      `  3. Backend Pool:`,
      `     - Mode: Layer 4 (TCP) für DoT (:853) / DoH-Passthrough (:443)`,
      `     - Servers: localdns_b, localdns_a`,
      `     - Health Checking: localdns_health_dns (Intervall: ${c.interval})`,
      ``,
      `  4. Public Service (Port 443 & 853, TCP Passthrough):`,
      `     - Default Backend Pool = dein LocalDNS-Pool`,
      `     -> Fällt Standort B aus, leitet OPNsense sofort auf Standort A über VPN um!`,
    ].filter((l) => l !== undefined).join("\n");

    const renderOutput = () => {
      const cfg = getCfg();
      try { localStorage.setItem("localdns.ha_wizard", JSON.stringify(cfg)); } catch (_) {}
      const out = card.querySelector("#ha-output");
      if (!out) return;
      out.textContent = activeTab === "mikrotik" ? buildMikroTikScript(cfg) : buildOPNsenseGuide(cfg);
    };

    card.querySelectorAll("input,select").forEach((el) => el.addEventListener("input", renderOutput));
    card.querySelectorAll("[data-ha-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeTab = btn.dataset.haTab || "mikrotik";
        card.querySelectorAll("[data-ha-tab]").forEach((b) => b.classList.toggle("active", b === btn));
        renderOutput();
      });
    });
    card.querySelector("#btn-ha-copy")?.addEventListener("click", async () => {
      const txt = card.querySelector("#ha-output")?.textContent || "";
      try {
        await navigator.clipboard.writeText(txt);
        notify("Konfiguration kopiert", "success");
      } catch (_) {
        notify("Kopieren fehlgeschlagen — bitte manuell markieren", "error");
      }
    });
    card.querySelector("#btn-ha-probe")?.addEventListener("click", async () => {
      const badge = card.querySelector("#ha-probe-badge");
      if (badge) { badge.className = "badge badge-muted"; badge.textContent = "Prüfe…"; }
      try {
        const resp = await fetch("/health/dns?fresh=1", { cache: "no-store" });
        const d = await resp.json().catch(() => ({}));
        if (!resp.ok || !d.ok) throw new Error(d.error || ("HTTP " + resp.status));
        if (badge) {
          badge.className = "badge badge-ok";
          badge.textContent = `200 OK · ${Number(d.latency_ms || 0).toFixed(1)} ms`;
        }
        notify(`DNS Healthcheck OK (${Number(d.latency_ms || 0).toFixed(1)} ms)`, "success");
      } catch (err) {
        if (badge) { badge.className = "badge badge-danger"; badge.textContent = "Fehler: " + err.message; }
        notify("DNS Healthcheck fehlgeschlagen: " + err.message, "error");
      }
    });

    // Optionally prefill Standort B IP from configured cluster peers if not customized yet.
    if (!saved.siteBIP) {
      apiFetch("/api/cluster").then((d) => {
        const peer = (d.peers || d.config?.peers || [])[0];
        const rawUrl = peer && (peer.url || peer.address);
        if (rawUrl) {
          try {
            const u = new URL(rawUrl.includes("://") ? rawUrl : "http://" + rawUrl);
            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname)) {
              card.querySelector("#ha-site-b-ip").value = u.hostname;
              if (u.port) card.querySelector("#ha-site-b-port").value = u.port;
              renderOutput();
            }
          } catch (_) {}
        }
      }).catch(() => {});
    }

    renderOutput();
  }

  function initProUpgradeModal() {
    const modal = document.getElementById("pro-upgrade-modal");
    if (!modal) return;
    const reasonEl = document.getElementById("pro-modal-reason");
    const checkoutEl = document.getElementById("pro-modal-checkout-link");
    const keyInp = document.getElementById("pro-modal-key-input");
    const msgEl = document.getElementById("pro-modal-msg");

    window.openProUpgradeModal = async (reason) => {
      if (reasonEl) reasonEl.textContent = reason || "Diese Funktion erfordert einen LocalDNS Pro- oder Owner-Lizenzkey.";
      if (msgEl) msgEl.textContent = "";
      modal.classList.remove("hidden");
      try {
        const res = await fetch("/api/license", { headers: CSRF });
        const d = await res.json().catch(() => ({}));
        const url = (d.checkout_url || "").trim();
        if (checkoutEl) {
          if (url) {
            checkoutEl.href = url;
            checkoutEl.classList.remove("hidden");
          } else {
            checkoutEl.classList.add("hidden");
          }
        }
      } catch (_) {}
    };

    document.getElementById("btn-pro-modal-close")?.addEventListener("click", () => modal.classList.add("hidden"));
    modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.add("hidden"); });
    document.getElementById("btn-pro-modal-settings")?.addEventListener("click", () => {
      modal.classList.add("hidden");
      switchToView("settings");
    });
    document.getElementById("btn-pro-modal-activate")?.addEventListener("click", async () => {
      const k = (keyInp?.value || "").trim();
      if (!k) { if (msgEl) msgEl.textContent = "Bitte einen gültigen LDNS1.* Key einfügen."; return; }
      if (msgEl) msgEl.textContent = "Prüfe Lizenzkey…";
      try {
        const resp = await fetch("/api/license", {
          method: "PUT",
          headers: Object.assign({ "Content-Type": "application/json" }, CSRF),
          body: JSON.stringify({ license_key: k }),
        });
        const d = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(d.error || "Ungültiger Lizenzkey");
        notify("Lizenz aktiviert: " + (d.status?.tier || "pro").toUpperCase(), "success");
        modal.classList.add("hidden");
        setTimeout(() => location.reload(), 600);
      } catch (err) {
        if (msgEl) msgEl.innerHTML = `<span style="color:#f43f5e">${esc(err.message)}</span>`;
      }
    });
  }

  function initOnboardingWizard() {
    const modal = document.getElementById("onboarding-wizard-modal");
    if (!modal) return;
    const stepLabels = { 1: "Sicherheit", 2: "Router", 3: "Blocklisten", 4: "Familie & Kinder" };
    let curStep = 1;
    let routerType = "fritzbox";

    const renderStep = () => {
      const lbl = document.getElementById("ob-step-label");
      if (lbl) lbl.textContent = `Schritt ${curStep} von 4 · ${stepLabels[curStep] || ""}`;
      modal.querySelectorAll("[data-ob-pill]").forEach((p) => p.classList.toggle("active", parseInt(p.dataset.obPill, 10) === curStep));
      modal.querySelectorAll("[data-ob-step]").forEach((s) => s.classList.toggle("hidden", parseInt(s.dataset.obStep, 10) !== curStep));
      document.getElementById("btn-ob-back")?.classList.toggle("hidden", curStep <= 1);
      document.getElementById("btn-ob-next")?.classList.toggle("hidden", curStep >= 4);
      document.getElementById("btn-ob-finish")?.classList.toggle("hidden", curStep < 4);
      document.getElementById("ob-error")?.classList.add("hidden");
    };

    const setRouter = (rt) => {
      routerType = rt;
      modal.querySelectorAll("[data-ob-router]").forEach((b) => b.classList.toggle("active", b.dataset.obRouter === rt));
      document.getElementById("ob-router-fritzbox")?.classList.toggle("hidden", rt !== "fritzbox");
      document.getElementById("ob-router-mikrotik")?.classList.toggle("hidden", rt !== "mikrotik");
      document.getElementById("ob-router-none")?.classList.toggle("hidden", rt !== "none");
    };

    window.openOnboardingWizard = () => {
      curStep = 1;
      setRouter(routerType);
      renderStep();
      modal.classList.remove("hidden");
    };

    modal.querySelectorAll("[data-ob-router]").forEach((b) => b.addEventListener("click", () => setRouter(b.dataset.obRouter)));
    document.getElementById("btn-ob-back")?.addEventListener("click", () => { if (curStep > 1) { curStep--; renderStep(); } });
    document.getElementById("btn-ob-next")?.addEventListener("click", () => { if (curStep < 4) { curStep++; renderStep(); } });
    document.getElementById("btn-ob-skip")?.addEventListener("click", async () => {
      try {
        await apiFetch("/api/onboarding/apply", { method: "POST", body: { skip: true } });
      } catch (_) {}
      modal.classList.add("hidden");
    });
    document.getElementById("btn-ob-finish")?.addEventListener("click", async () => {
      const errEl = document.getElementById("ob-error");
      const preset = modal.querySelector('input[name="ob-preset"]:checked')?.value || "recommended";
      const payload = {
        admin_password: (document.getElementById("ob-admin-pw")?.value || "").trim(),
        parent_username: (document.getElementById("ob-parent-user")?.value || "").trim(),
        parent_password: (document.getElementById("ob-parent-pw")?.value || "").trim(),
        router_type: routerType,
        fritzbox_host: (document.getElementById("ob-fb-host")?.value || "").trim(),
        fritzbox_username: (document.getElementById("ob-fb-user")?.value || "").trim(),
        fritzbox_password: document.getElementById("ob-fb-pw")?.value || "",
        fritzbox_hard_timeout: Boolean(document.getElementById("ob-fb-hardto")?.checked),
        mikrotik_url: (document.getElementById("ob-mt-url")?.value || "").trim(),
        mikrotik_username: (document.getElementById("ob-mt-user")?.value || "").trim(),
        mikrotik_password: document.getElementById("ob-mt-pw")?.value || "",
        blocklist_preset: preset,
        create_kids_group: Boolean(document.getElementById("ob-kids-create")?.checked),
        kids_group_name: (document.getElementById("ob-kids-name")?.value || "Kinder").trim(),
        kids_bedtime_start: document.getElementById("ob-kids-start")?.value || "",
        kids_bedtime_end: document.getElementById("ob-kids-end")?.value || "",
        kids_daily_budget: parseInt(document.getElementById("ob-kids-budget")?.value || "0", 10) || 0,
        seed_chores: Boolean(document.getElementById("ob-seed-chores")?.checked),
      };
      try {
        await apiFetch("/api/onboarding/apply", { method: "POST", body: payload });
        notify("Einrichtung abgeschlossen — LocalDNS ist startklar!", "success");
        modal.classList.add("hidden");
        setTimeout(() => location.reload(), 600);
      } catch (err) {
        if (errEl) { errEl.textContent = err.message; errEl.classList.remove("hidden"); }
      }
    });

    // Add a launcher button inside Settings view.
    const settingsView = document.getElementById("view-settings");
    if (settingsView && !document.getElementById("btn-launch-onboarding")) {
      const box = document.createElement("article");
      box.className = "card";
      box.style.marginTop = "14px";
      box.innerHTML = '<div class="card-header"><div><h3>🧙 Einrichtungs-Assistent</h3><p class="muted" style="margin:3px 0 0;font-size:12.5px">Geführte 4-Schritt-Einrichtung für Login, Router (FRITZ!Box / MikroTik), Blocklisten-Profil &amp; Kinder-Gruppe erneut starten.</p></div><button type="button" class="btn btn-secondary" id="btn-launch-onboarding">Assistent starten</button></div>';
      settingsView.appendChild(box);
      box.querySelector("#btn-launch-onboarding")?.addEventListener("click", () => window.openOnboardingWizard());
    }

    // Auto-open only on fresh installs where onboarding has not been completed or skipped.
    apiFetch("/api/onboarding/status").then((st) => {
      if (st && st.should_show) window.openOnboardingWizard();
    }).catch(() => {});
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initFeatures);
  } else {
    initFeatures();
  }
})();
