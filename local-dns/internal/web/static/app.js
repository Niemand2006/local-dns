(() => {
  "use strict";

  const state = {
    activeView: "dashboard",
    statsRange: "24h",
    statsScope: "local",
    devicesSubtab: "groups",
    proxySubtab: "routes",
    remoteSubtab: "clients",
    blocklistCategory: "all",
    blocklistSearch: "",
    queryStatus: "all",
    querySearch: "",
    queryRange: "",
    queryGroup: "",
    queryEntries: [],
    queryStream: null,
    queryMeta: { fromDisk: false, truncated: false, retentionDays: 7, diskEnabled: true },
    tempAllows: [],
    proxyLogOutcome: "all",
    proxyLogSearch: "",
    syslogLevel: "all",
    syslogCategory: "all",
    syslogSearch: "",
    blocklists: [],
    services: [],
    groups: [],
    groupActive: {},
    budgetStatus: [],
    serverTime: "",
    devices: [],
    discovered: [],
    proxyRoutes: [],
    proxyMeta: {},
    deployTargets: [],
    deployHasCert: false,
    managedCerts: [],
    certOptions: [],
    remoteClients: [],
    remoteGroups: [],
    activeQR: null,
    activeQRTab: "setup",
    hetznerZones: [],
    hetznerActiveZone: "",
    hetznerRecords: [],
    hetznerTypeFilter: "all",
    hetznerSearch: "",
    hetznerMode: "cloud",
    mikrotikLeases: [],
    mikrotikARP: [],
    mikrotikNeighbors: [],
    mikrotikARPOnlyStatic: false,
    mikrotikOnlyActive: false,
    mikrotikSort: localStorage.getItem("localdns.sort.mikrotik") || "ip-asc",
    discoveredSort: localStorage.getItem("localdns.sort.discovered") || "ip-asc",
    registeredSort: localStorage.getItem("localdns.sort.registered") || "ip-asc",
    mikrotikGroups: [],
    mikrotikDevices: [],
    mikrotikSearch: "",
    clientActivity: {},
    editingGroupId: null,
    localRecords: [],
    editingLocalRecord: null,
    createGroupServices: new Set(),
    pauseUntilMs: 0,
    blockingEnabled: true,
    auth: {
      enabled: false,
      authenticated: true,
      username: "admin",
    },
    refreshTimer: null,
    countdownTimer: null,
  };

  const viewTitles = {
    dashboard: "Dashboard",
    blocklists: "Klick-Blocklisten",
    devices: "Geräte & Gruppen",
    family: "Familie & Portal",
    querylog: "Query-Log (Live)",
    domains: "Whitelist & Sperrliste",
    localrecords: "Lokale DNS-Einträge",
    hetznerdns: "Hetzner DNS (API)",
    mikrotik: "MikroTik (RouterOS v7)",
    fritzbox: "FRITZ!Box (TR-064)",
    certificates: "Zertifikate",
    remote: "Unterwegs & DynDNS",
    cluster: "Cluster (Multi-Site)",
    diagnostics: "Diagnose-Center",
    systemlog: "System-Log",
    updates: "Updates",
    settings: "Einstellungen",
  };

  // --- Utilities ---
  async function api(path, options = {}) {
    const headers = {
      "Content-Type": "application/json",
      "X-Requested-With": "LocalDNS",
      ...(options.headers || {}),
    };
    const opts = {
      ...options,
      headers,
    };
    const res = await fetch(path, opts);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (res.status === 401 && path !== "/api/auth/login") {
      state.auth.enabled = true;
      state.auth.authenticated = false;
      syncAuthUI();
    }
    if (!res.ok) {
      if (res.status === 402 && typeof window.openProUpgradeModal === "function") {
        window.openProUpgradeModal(data.error || "Diese Funktion erfordert einen LocalDNS Pro- oder Owner-Lizenzkey.");
      }
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function syncAuthUI() {
    const overlay = document.getElementById("login-overlay");
    const logoutBtn = document.getElementById("btn-logout");
    const needLogin = Boolean(state.auth.enabled && !state.auth.authenticated);
    if (overlay) {
      overlay.classList.toggle("hidden", !needLogin);
      if (needLogin) {
        const pwdInput = document.getElementById("login-password");
        if (pwdInput) setTimeout(() => pwdInput.focus(), 50);
      }
    }
    if (logoutBtn) {
      logoutBtn.classList.toggle("hidden", !(state.auth.enabled && state.auth.authenticated));
    }

    const badge = document.getElementById("auth-status-badge");
    const enabledBox = document.getElementById("auth-enabled");
    const userInput = document.getElementById("auth-username");
    const curPwdField = document.getElementById("auth-current-password-field");
    if (badge) {
      badge.className = state.auth.enabled ? "badge badge-allowed" : "badge badge-type";
      badge.textContent = state.auth.enabled ? "Aktiv" : "Deaktiviert";
    }
    if (enabledBox && document.activeElement !== enabledBox) {
      enabledBox.checked = Boolean(state.auth.enabled);
    }
    if (userInput && state.auth.username && document.activeElement !== userInput) {
      userInput.value = state.auth.username;
    }
    if (curPwdField) {
      curPwdField.classList.toggle("hidden", !state.auth.enabled);
    }
    updateAuthNewPwdVisibility();
  }

  function updateAuthNewPwdVisibility() {
    const enabledBox = document.getElementById("auth-enabled");
    const newFields = document.getElementById("auth-new-password-fields");
    if (!enabledBox || !newFields) return;
    newFields.classList.toggle("hidden", !enabledBox.checked);
  }

  async function loadAuthStatus() {
    try {
      const data = await api("/api/auth/status");
      state.auth.enabled = Boolean(data.enabled);
      state.auth.authenticated = Boolean(data.authenticated);
      if (data.username) state.auth.username = data.username;
      syncAuthUI();
      return state.auth;
    } catch (err) {
      console.error("Auth-Status konnte nicht geladen werden:", err);
      return state.auth;
    }
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString("de-DE");
  }

  function formatTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatDateTime(iso) {
    if (!iso) return "Noch nicht geladen";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleString("de-DE", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatCountdown(totalSec) {
    const sec = Math.max(0, Math.floor(totalSec));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    const pad = (v) => String(v).padStart(2, "0");
    if (h > 0) return `${h}:${pad(m)}:${pad(s)}`;
    return `${pad(m)}:${pad(s)}`;
  }

  function parseDomainInput(raw) {
    return String(raw || "")
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function toast(message, type = "info") {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s";
      setTimeout(() => el.remove(), 260);
    }, 3600);
  }

  // --- Navigation ---
  function switchView(view) {
    state.activeView = view;
    document.getElementById("page-title").textContent = viewTitles[view] || "LocalDNS";

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === view);
    });
    document.querySelectorAll(".mobile-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mobileView === view);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${view}`);
    });

    if (view === "dashboard") {
      loadStatus();
      loadDeviceDropdown();
    }
    if (view !== "querylog") stopQueryStream();
    if (view === "blocklists") loadBlocklists();
    if (view === "devices") loadDevicesAndGroups();
    if (view === "querylog") {
      populateQueryGroupFilter();
      loadQueries();
      if (document.getElementById("query-live-stream")?.checked) {
        startQueryStream();
      }
    }
    if (view === "domains") {
      loadDomains();
      loadTempAllows();
    }
    if (view === "localrecords") loadLocalRecords();
    if (view === "updates") loadUpdater();
    if (view === "hetznerdns") loadHetznerDNS();
    if (view === "mikrotik") loadMikroTik();
    if (view === "fritzbox") loadFritzBox();
    if (view === "certificates") {
      loadTLS();
      loadManagedCerts();
      loadDeployTargets();
    }
    if (view === "remote") {
      loadRemoteDNS();
      if (state.remoteSubtab === "dyndns") loadDynDNS();
      if (state.remoteSubtab === "guard") loadProxyGuard();
      if (state.remoteSubtab === "ipblock") loadIPBlock();
    }
    if (view === "cluster") loadCluster();
    if (view === "diagnostics") {
      loadUpstreamStats();
      const domEl = document.getElementById("diag-reach-domain");
      if (domEl && !domEl.value) {
        api("/api/remote-dns").then((d) => {
          if (d && d.effective_bd && !domEl.value) domEl.value = d.effective_bd;
        }).catch(() => {});
      }
    }
    if (view === "systemlog") loadSystemLogs();
    if (view === "settings") loadSettings();
  }

  function switchRemoteSubtab(subtab) {
    state.remoteSubtab = subtab;
    document.querySelectorAll("#remote-subtabs .pill").forEach((p) => {
      p.classList.toggle("active", p.dataset.remoteSubtab === subtab);
    });
    document.querySelectorAll("#view-remote .subtab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `remote-subtab-${subtab}`);
    });
    if (subtab === "dyndns") {
      loadDynDNS();
    } else if (subtab === "guard") {
      loadProxyGuard();
    } else if (subtab === "ipblock") {
      loadIPBlock();
    } else {
      loadRemoteDNS();
    }
  }

  function switchDevicesSubtab(subtab) {
    state.devicesSubtab = subtab;
    document.querySelectorAll("#devices-subtabs .pill").forEach((p) => {
      p.classList.toggle("active", p.dataset.subtab === subtab);
    });
    document.querySelectorAll("#view-devices .subtab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `subtab-${subtab}`);
    });
  }

  // --- Global Status & Timed Pause ---
  async function loadStatus() {
    try {
      const data = await api("/api/status");
      const brandVer = document.querySelector(".brand-ver");
      if (brandVer && data.version) {
        brandVer.textContent = data.version;
      }
      updateGlobalHeader(data);

      const stats = data.stats || {};
      const total = stats.total_queries || 0;
      const blocked = stats.blocked_queries || 0;
      const local = stats.local_queries || 0;
      const errCount = stats.error_queries || 0;
      const allowed = Math.max(0, total - blocked - local - errCount);

      document.getElementById("kpi-total").textContent = formatNumber(total);
      document.getElementById("kpi-blocked").textContent = formatNumber(blocked);
      document.getElementById("kpi-ratio").textContent = `${Number(stats.block_ratio || 0).toFixed(1)}%`;
      document.getElementById("kpi-domains").textContent = formatNumber(data.blocked_domains);
      document.getElementById("kpi-lists").textContent = `${data.enabled_lists} / ${data.total_lists}`;
      document.getElementById("kpi-local").textContent = formatNumber(local);
      document.getElementById("kpi-local-records").textContent = formatNumber(data.local_record_count);
      document.getElementById("kpi-uptime").textContent = stats.started_at
        ? `Seit ${formatDateTime(stats.started_at)}`
        : "Aktiv";

      const cache = data.cache || {};
      document.getElementById("kpi-cache-ratio").textContent = cache.enabled
        ? `${Number(cache.hit_ratio || 0).toFixed(1)}%`
        : "Aus";
      document.getElementById("kpi-cache-entries").textContent = formatNumber(cache.entries || 0);

      if (state.statsRange === "24h") {
        renderHourlyChart(stats.hourly || []);
      } else {
        loadStatsHistory();
      }

      if (total > 0) {
        document.getElementById("bar-allowed").style.width = `${(allowed / total) * 100}%`;
        document.getElementById("bar-blocked").style.width = `${(blocked / total) * 100}%`;
        document.getElementById("bar-local").style.width = `${(local / total) * 100}%`;
        document.getElementById("bar-error").style.width = `${(errCount / total) * 100}%`;
      } else {
        document.getElementById("bar-allowed").style.width = "100%";
        document.getElementById("bar-blocked").style.width = "0%";
        document.getElementById("bar-local").style.width = "0%";
        document.getElementById("bar-error").style.width = "0%";
      }

      renderRankList("top-blocked-list", stats.top_blocked || [], "domain", true, "Noch keine blockierten Anfragen.");
      renderRankList("top-domains-list", stats.top_domains || [], "domain", false, "Noch keine DNS-Anfragen.");
      renderRankList("top-clients-list", stats.top_clients || [], "client", false, "Noch keine Clients erfasst.");
    } catch (err) {
      console.error("Status konnte nicht geladen werden:", err);
    }
  }

  function updateGlobalHeader(data) {
    state.blockingEnabled = Boolean(data.blocking_enabled);
    if (data.paused && data.pause_until) {
      const parsed = Date.parse(data.pause_until);
      state.pauseUntilMs = Number.isNaN(parsed) ? 0 : parsed;
    } else {
      state.pauseUntilMs = 0;
    }

    renderBlockingBanner();

    if (data.dns_addr) {
      document.getElementById("sidebar-dns-addr").textContent = data.dns_addr;
    }
    if (typeof data.log_errors === "number") {
      const sb = document.getElementById("nav-syslog-badge");
      if (sb) {
        sb.textContent = String(data.log_errors);
        sb.classList.toggle("hidden", data.log_errors <= 0);
      }
    }
    if (typeof data.cert_count === "number") {
      const cb = document.getElementById("nav-certs-badge");
      if (cb) cb.textContent = String(data.cert_count);
    }
    if (typeof data.mikrotik_enabled === "boolean") {
      const mb = document.getElementById("nav-mikrotik-badge");
      if (mb) mb.textContent = data.mikrotik_enabled ? String(data.mikrotik_leases || 0) : "Aus";
    }
    if (data.block_mode) {
      const modeEl = document.getElementById("sidebar-block-mode");
      if (data.block_mode === "null") {
        modeEl.textContent = "0.0.0.0";
        modeEl.title = "NULL-Blocking: Blockierte Domains werden auf 0.0.0.0 / :: umgeleitet";
      } else {
        modeEl.textContent = data.block_mode.toUpperCase();
        modeEl.title = "NXDOMAIN: Blockierte Domains werden als nicht existent gemeldet";
      }
    }
    if (typeof data.enabled_lists === "number") {
      document.getElementById("nav-lists-badge").textContent = String(data.enabled_lists);
    }
    if (typeof data.device_count === "number") {
      document.getElementById("nav-devices-badge").textContent = String(data.device_count);
    }
    if (typeof data.remote_dns_client_count === "number") {
      const remBadge = document.getElementById("nav-remote-badge");
      if (remBadge) remBadge.textContent = String(data.remote_dns_client_count);
    }
    if (data.cluster_role) {
      updateClusterBadges(data.cluster_role, data.cluster_site_label || data.cluster_node_name || "");
    }
  }

  function updateClusterBadges(role, label) {
    const navBadge = document.getElementById("nav-cluster-badge");
    const topPill = document.getElementById("cluster-role-pill");
    if (navBadge) {
      navBadge.textContent = role === "primary" ? "Primary" : role === "secondary" ? "Secondary" : "Aus";
    }
    if (topPill) {
      if (role === "primary") {
        topPill.className = "badge badge-allowed";
        topPill.textContent = label ? `Primary · ${label}` : "Cluster Primary";
      } else if (role === "secondary") {
        topPill.className = "badge badge-redirect";
        topPill.textContent = label ? `Secondary · ${label}` : "Cluster Secondary";
      } else {
        topPill.className = "badge badge-type hidden";
        topPill.textContent = "";
      }
    }
  }

  function renderBlockingBanner() {
    const toggle = document.getElementById("global-blocking-toggle");
    const pill = document.getElementById("global-status-pill");
    const text = document.getElementById("global-status-text");
    const resumeBtn = document.getElementById("btn-resume-blocking");

    const now = Date.now();
    const isPaused = state.blockingEnabled && state.pauseUntilMs > now;
    const isActive = state.blockingEnabled && !isPaused;

    toggle.checked = isActive;

    if (isPaused) {
      const remSec = Math.ceil((state.pauseUntilMs - now) / 1000);
      pill.className = "status-pill status-paused";
      text.textContent = `Pausiert (${formatCountdown(remSec)})`;
      resumeBtn.classList.remove("hidden");
    } else if (!state.blockingEnabled) {
      pill.className = "status-pill status-disabled";
      text.textContent = "Dauerhaft aus";
      resumeBtn.classList.add("hidden");
    } else {
      pill.className = "status-pill status-active";
      text.textContent = "Schutz aktiv";
      resumeBtn.classList.add("hidden");
    }
  }

  function formatClusterSyncSuffix(cs) {
    if (!cs || cs.role !== "primary") return "";
    const parts = [];
    if (cs.pushed_failed > 0) {
      parts.push(`Cluster: ${cs.pushed_ok} OK, ${cs.pushed_failed} fehlgeschlagen`);
    } else if (cs.pushed_ok > 0) {
      parts.push(`Cluster: ${cs.pushed_ok} Secondary sofort synchronisiert`);
    }
    if (cs.pull_only_online > 0) {
      parts.push(`${cs.pull_only_online} Pull-Secondary folgt beim nächsten Sync`);
    }
    return parts.length ? ` · ${parts.join(" · ")}` : "";
  }

  async function pauseBlocking(seconds) {
    try {
      const res = await api("/api/blocking/pause", {
        method: "POST",
        body: JSON.stringify({ duration_seconds: seconds }),
      });
      document.getElementById("pause-popover").classList.add("hidden");
      updateGlobalHeader(res);
      const csSuffix = formatClusterSyncSuffix(res.cluster_sync);
      if (seconds > 0) {
        const mins = Math.round(seconds / 60);
        toast(`Blocklisten für ${mins} Minute(n) pausiert${csSuffix}`, res.cluster_sync && res.cluster_sync.pushed_failed > 0 ? "warning" : "warning");
      } else {
        toast(`Blocklisten sofort wieder aktiviert${csSuffix}`, res.cluster_sync && res.cluster_sync.pushed_failed > 0 ? "warning" : "success");
      }
      loadStatus();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function niceChartMax(rawMax) {
    if (rawMax <= 4) return 4;
    const exp = Math.pow(10, Math.floor(Math.log10(rawMax)));
    const frac = rawMax / exp;
    let nice;
    if (frac <= 1) nice = 1;
    else if (frac <= 1.2) nice = 1.2;
    else if (frac <= 1.5) nice = 1.5;
    else if (frac <= 2) nice = 2;
    else if (frac <= 2.5) nice = 2.5;
    else if (frac <= 3) nice = 3;
    else if (frac <= 4) nice = 4;
    else if (frac <= 5) nice = 5;
    else if (frac <= 6) nice = 6;
    else if (frac <= 8) nice = 8;
    else nice = 10;
    return Math.max(4, Math.ceil(nice * exp));
  }

  function formatAxisNum(val) {
    if (val >= 1000000) return `${(val / 1000000).toFixed(val % 1000000 === 0 ? 0 : 1).replace(".", ",")}M`;
    if (val >= 10000) return `${Math.round(val / 1000)}k`;
    if (val >= 1000) return `${(val / 1000).toFixed(val % 1000 === 0 ? 0 : 1).replace(".", ",")}k`;
    return String(val);
  }

  function renderStackedBarChart(items, opts = {}) {
    const wrap = document.getElementById("hourly-chart-wrap");
    if (!wrap) return;
    if (!items || !items.length) {
      wrap.innerHTML = `<div class="empty-state">${escapeHtml(opts.emptyText || "Noch keine Verlaufsdaten vorhanden.")}</div>`;
      return;
    }

    const rawMax = Math.max(0, ...items.map((it) => it.total || 0));
    const maxVal = niceChartMax(rawMax);
    const ticks = [1, 0.75, 0.5, 0.25, 0].map((f) => Math.round(maxVal * f));
    const dense = items.length > 24;
    const labelEvery = opts.labelEvery || (items.length > 18 ? 3 : 1);

    const colsHtml = items
      .map((it, i) => {
        const total = Math.max(0, it.total || 0);
        const blocked = Math.min(total, Math.max(0, it.blocked || 0));
        const cached = Math.min(Math.max(0, total - blocked), Math.max(0, it.cached || 0));
        const allowed = Math.max(0, total - blocked - cached);
        const totalPct = total > 0 ? Math.max(2, Math.min(100, (total / maxVal) * 100)) : 0;

        let stackHtml = "";
        if (total > 0) {
          const pAllowed = (allowed / total) * 100;
          const pCached = (cached / total) * 100;
          const pBlocked = (blocked / total) * 100;
          stackHtml = `<div class="barchart-stack" style="height:${totalPct.toFixed(2)}%">
            ${allowed > 0 ? `<div class="barchart-seg barchart-seg-allowed" style="height:${pAllowed.toFixed(2)}%"></div>` : ""}
            ${cached > 0 ? `<div class="barchart-seg barchart-seg-cached" style="height:${pCached.toFixed(2)}%"></div>` : ""}
            ${blocked > 0 ? `<div class="barchart-seg barchart-seg-blocked" style="height:${pBlocked.toFixed(2)}%"></div>` : ""}
          </div>`;
        }
        const curCls = it.isCurrent ? " is-current" : "";
        return `<div class="barchart-col${curCls}" data-bar-idx="${i}">${stackHtml}</div>`;
      })
      .join("");

    const labelsHtml = items
      .map((it, i) => {
        const show = i === 0 || i === items.length - 1 || i % labelEvery === 0;
        const curCls = it.isCurrent ? " is-current" : "";
        return `<div class="barchart-xlabel${curCls}">${show ? escapeHtml(it.axisLabel) : ""}</div>`;
      })
      .join("");

    wrap.innerHTML = `
      <div class="barchart" role="img" aria-label="${escapeHtml(opts.ariaLabel || "DNS-Verlauf")}">
        <div class="barchart-yaxis">${ticks.map((v) => `<span>${escapeHtml(formatAxisNum(v))}</span>`).join("")}</div>
        <div class="barchart-main">
          <div class="barchart-plot${dense ? " dense" : ""}">
            <div class="barchart-grid">${ticks.map(() => `<div class="barchart-grid-line"></div>`).join("")}</div>
            ${colsHtml}
          </div>
          <div class="barchart-xaxis${dense ? " dense" : ""}">${labelsHtml}</div>
        </div>
        <div class="barchart-tooltip" id="barchart-tooltip"></div>
      </div>`;

    const tooltip = document.getElementById("barchart-tooltip");
    const plot = wrap.querySelector(".barchart-plot");
    if (!tooltip || !plot) return;

    const showTip = (col) => {
      const idx = Number(col.dataset.barIdx);
      const it = items[idx];
      if (!it) return;
      const total = Math.max(0, it.total || 0);
      const blocked = Math.min(total, Math.max(0, it.blocked || 0));
      const cached = Math.min(Math.max(0, total - blocked), Math.max(0, it.cached || 0));
      const allowed = Math.max(0, total - blocked - cached);
      const blkPct = total > 0 ? ` (${((blocked / total) * 100).toFixed(1).replace(".", ",")}%)` : "";
      const cachePct = total > 0 ? ` (${((cached / total) * 100).toFixed(1).replace(".", ",")}%)` : "";

      tooltip.innerHTML = `
        <div class="barchart-tt-head">
          <span>${escapeHtml(it.tipTitle)}</span>
          <strong>${formatNumber(total)}</strong>
        </div>
        <div class="barchart-tt-row"><span><i class="barchart-tt-dot" style="background:var(--success)"></i>Erlaubt</span><strong>${formatNumber(allowed)}</strong></div>
        <div class="barchart-tt-row"><span><i class="barchart-tt-dot" style="background:var(--accent)"></i>Cache</span><strong>${formatNumber(cached)}${cachePct}</strong></div>
        <div class="barchart-tt-row"><span><i class="barchart-tt-dot" style="background:var(--danger)"></i>Blockiert</span><strong>${formatNumber(blocked)}${blkPct}</strong></div>`;

      const wrapRect = wrap.getBoundingClientRect();
      const colRect = col.getBoundingClientRect();
      const centerX = colRect.left - wrapRect.left + colRect.width / 2;
      tooltip.classList.add("visible");
      const tipW = tooltip.offsetWidth || 190;
      let left = centerX + 12;
      if (left + tipW > wrapRect.width - 6) {
        left = Math.max(6, centerX - tipW - 12);
      }
      tooltip.style.left = `${Math.round(left)}px`;
    };

    plot.addEventListener("mouseover", (e) => {
      const col = e.target.closest(".barchart-col");
      if (col) showTip(col);
    });
    plot.addEventListener("mouseleave", () => {
      tooltip.classList.remove("visible");
    });
  }

  function renderDailyHistoryChart(daily) {
    const items = (daily || []).map((b, i, arr) => {
      const shortDate = b.date ? b.date.slice(8, 10) + "." + b.date.slice(5, 7) + "." : "";
      const fullDate = b.date ? b.date.slice(8, 10) + "." + b.date.slice(5, 7) + "." + b.date.slice(0, 4) : "";
      return {
        total: b.total || 0,
        blocked: b.blocked || 0,
        cached: b.cached || 0,
        axisLabel: shortDate,
        tipTitle: fullDate || shortDate,
        isCurrent: i === arr.length - 1,
      };
    });
    renderStackedBarChart(items, {
      emptyText: "Noch keine Langzeit-Verlaufsdaten vorhanden.",
      ariaLabel: "Langzeit-DNS-Verlauf",
      labelEvery: items.length > 14 ? 5 : 1,
    });
  }

  async function loadStatsHistory() {
    const days = state.statsRange === "30d" ? 30 : 7;
    const scope = state.statsScope || "local";
    const titleEl = document.getElementById("stats-chart-title");
    const sumEl = document.getElementById("stats-history-summary");
    const csvEl = document.getElementById("btn-stats-csv");
    const scopePills = document.getElementById("stats-scope-pills");
    const sitesEl = document.getElementById("cluster-sites-summary");

    if (state.statsRange === "24h") {
      if (titleEl) titleEl.textContent = "24-Stunden-Verlauf";
      if (sumEl) sumEl.classList.add("hidden");
      if (csvEl) csvEl.classList.add("hidden");
      if (scopePills) scopePills.classList.add("hidden");
      if (sitesEl) sitesEl.classList.add("hidden");
      loadStatus();
      return;
    }

    if (titleEl) {
      titleEl.textContent = `${days}-Tage-Verlauf${scope === "cluster" ? " (Gesamter Cluster)" : ""}`;
    }
    if (csvEl) {
      csvEl.href = `/api/stats/export.csv?days=${days}&scope=${encodeURIComponent(scope)}`;
      csvEl.classList.remove("hidden");
    }

    try {
      const data = await api(`/api/stats/history?days=${days}&scope=${encodeURIComponent(scope)}`);
      const h = data.history || {};
      const sites = data.sites || [];

      if (sumEl) {
        sumEl.classList.remove("hidden");
        document.getElementById("hist-sum-total").textContent = formatNumber(h.total || 0);
        document.getElementById("hist-sum-blocked").textContent = formatNumber(h.blocked || 0);
        document.getElementById("hist-sum-ratio").textContent = `${Number(h.block_ratio || 0).toFixed(1)}%`;
        document.getElementById("hist-sum-cached").textContent = formatNumber(h.cached || 0);
      }

      const hasMultiSite = sites.length > 1;
      if (scopePills) scopePills.classList.toggle("hidden", !hasMultiSite);
      if (sitesEl) {
        if (hasMultiSite && scope === "cluster") {
          sitesEl.classList.remove("hidden");
          sitesEl.innerHTML = sites
            .map(
              (s) => `
              <div class="proxy-sum-chip">
                <span>${escapeHtml(s.node_name || s.node_id)}${s.site_label ? ` (${escapeHtml(s.site_label)})` : ""}</span>
                <strong>${formatNumber(s.total)} · <span class="text-danger">${Number(s.block_ratio || 0).toFixed(1)}%</span></strong>
              </div>`
            )
            .join("");
        } else {
          sitesEl.classList.add("hidden");
        }
      }

      renderDailyHistoryChart(h.daily || []);
    } catch (err) {
      toast(`Langzeit-Statistik konnte nicht geladen werden: ${err.message}`, "error");
    }
  }

  function renderHourlyChart(buckets) {
    const items = (buckets || []).map((b, i, arr) => {
      const hr = String(b.hour || "");
      const hourPrefix = hr.slice(0, 2);
      const tipTitle = hourPrefix ? `${hourPrefix}:00 – ${hourPrefix}:59 Uhr` : hr;
      return {
        total: b.total || 0,
        blocked: b.blocked || 0,
        cached: b.cached || 0,
        axisLabel: hr,
        tipTitle,
        isCurrent: i === arr.length - 1,
      };
    });
    renderStackedBarChart(items, {
      emptyText: "Noch keine Verlaufsdaten vorhanden.",
      ariaLabel: "24-Stunden-DNS-Verlauf",
      labelEvery: 3,
    });
  }

  function renderRankList(containerId, items, key, isDanger, emptyText) {
    const el = document.getElementById(containerId);
    if (!items.length) {
      el.innerHTML = `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
      return;
    }
    const max = items[0].count || 1;
    const clickableClient = containerId === "top-clients-list";
    el.innerHTML = items
      .map((item) => {
        const pct = Math.max(4, Math.round((item.count / max) * 100));
        const rawVal = item[key] || "";
        const clickAttrs = clickableClient
          ? ` data-inspect-client="${escapeHtml(rawVal)}" style="cursor:pointer" title="Klicken für Geräte-Details: ${escapeHtml(rawVal)}"`
          : ` title="${escapeHtml(rawVal)}"`;
        return `
          <div class="rank-item"${clickAttrs}>
            <div class="rank-row">
              <span class="rank-name">${escapeHtml(rawVal)}${clickableClient ? ` <span class="muted" style="font-size:11px">&rsaquo;</span>` : ""}</span>
              <span class="rank-count">${formatNumber(item.count)}</span>
            </div>
            <div class="rank-bar-bg">
              <div class="rank-bar-fill ${isDanger ? "danger" : ""}" style="width:${pct}%"></div>
            </div>
          </div>`;
      })
      .join("");
  }

  // --- Client Detail Modal ("Wer funkt wohin?") ---
  let activeInspectClient = "";

  function extractClientSearchKey(raw) {
    const s = String(raw || "").trim();
    const m = s.match(/\(([^()]+)\)\s*$/);
    if (m && m[1]) return m[1].trim();
    return s;
  }

  async function openClientDetail(rawClient) {
    const key = extractClientSearchKey(rawClient);
    if (!key) return;
    activeInspectClient = key;
    document.getElementById("client-detail-title").textContent = `Geräte-Details: ${rawClient}`;
    document.getElementById("client-detail-sub").textContent = "Lade Statistiken...";
    document.getElementById("client-detail-modal").classList.remove("hidden");
    await loadClientDetail();
  }

  function closeClientDetail() {
    document.getElementById("client-detail-modal").classList.add("hidden");
  }

  async function loadClientDetail() {
    if (!activeInspectClient) return;
    const range = document.getElementById("client-detail-range")?.value || "24h";
    try {
      const data = await api(
        `/api/clients/stats?client=${encodeURIComponent(activeInspectClient)}&range=${encodeURIComponent(range)}`
      );
      const nameParts = [];
      if (data.client_name) nameParts.push(data.client_name);
      if (data.client_ip) nameParts.push(data.client_ip);
      if (data.client_mac) nameParts.push(data.client_mac);
      if ((data.groups || []).length) nameParts.push(`Gruppen: ${data.groups.join(", ")}`);
      document.getElementById("client-detail-sub").textContent = nameParts.length
        ? nameParts.join(" · ")
        : activeInspectClient;

      document.getElementById("cd-total").textContent = formatNumber(data.total || 0);
      document.getElementById("cd-blocked").textContent = formatNumber(data.blocked || 0);
      document.getElementById("cd-ratio").textContent = `${Number(data.block_ratio || 0).toFixed(1)}%`;
      document.getElementById("cd-cached").textContent = formatNumber(data.cached || 0);

      renderRankList("cd-top-domains", data.top_domains || [], "domain", false, "Keine Anfragen im Zeitraum.");
      renderRankList("cd-top-blocked", data.top_blocked || [], "domain", true, "Keine geblockten Domains im Zeitraum.");

      const tbody = document.getElementById("cd-recent-tbody");
      const recent = data.recent || [];
      if (!recent.length) {
        tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Keine Anfragen für dieses Gerät im gewählten Zeitraum.</td></tr>`;
      } else {
        const statusLabels = { allowed: "Erlaubt", blocked: "Blockiert", local: "Lokal", error: "Fehler" };
        tbody.innerHTML = recent
          .map((e) => {
            const act = e.status === "blocked"
              ? `<button class="btn btn-sm btn-ghost" data-quick="temp15" data-domain="${escapeHtml(e.domain)}">&#9201; 15m</button> <button class="btn btn-sm btn-success-ghost" data-quick="whitelist" data-domain="${escapeHtml(e.domain)}">Freigeben</button>`
              : e.status === "allowed"
              ? `<button class="btn btn-sm btn-danger-ghost" data-quick="blacklist" data-domain="${escapeHtml(e.domain)}">Blockieren</button>`
              : "";
            return `
              <tr>
                <td class="mono">${escapeHtml(formatTime(e.timestamp))}</td>
                <td class="mono">${escapeHtml(e.domain)}</td>
                <td><span class="badge badge-${escapeHtml(e.status)}">${escapeHtml(statusLabels[e.status] || e.status)}</span></td>
                <td class="muted">${escapeHtml(e.reason || e.answer || "—")}</td>
                <td class="col-right" style="white-space:nowrap">${act}</td>
              </tr>`;
          })
          .join("");
      }
    } catch (err) {
      toast(`Geräte-Details konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  // --- Domain Test ---
  async function loadDeviceDropdown() {
    try {
      const data = await api("/api/devices");
      const sel = document.getElementById("test-domain-device");
      const current = sel.value;
      const devs = data.devices || [];
      sel.innerHTML = `<option value="">Ohne Gerät (Global)</option>` +
        devs.map((d) => `<option value="${escapeHtml(d.mac)}">${escapeHtml(d.name)} (${escapeHtml(d.mac)})</option>`).join("");
      if (devs.some((d) => d.mac === current)) {
        sel.value = current;
      }
    } catch (_) {
      // ignore optional dropdown load error
    }
  }

  async function handleTestDomain(e) {
    e.preventDefault();
    const input = document.getElementById("test-domain-input");
    const devSel = document.getElementById("test-domain-device");
    const box = document.getElementById("test-domain-result");
    const domain = input.value.trim();
    if (!domain) return;

    try {
      const res = await api("/api/test-domain", {
        method: "POST",
        body: JSON.stringify({ domain, mac: devSel.value || "" }),
      });

      box.classList.remove("hidden", "res-blocked", "res-allowed", "res-local");

      if (res.local_records && res.local_records.length > 0) {
        const vals = res.local_records.map((r) => `${r.type} → ${r.value}`).join(", ");
        box.classList.add("res-local");
        box.innerHTML = `<strong>Lokal aufgelöst:</strong> <code>${escapeHtml(res.domain)}</code> (${escapeHtml(vals)})`;
      } else if (res.group_blocked) {
        box.classList.add("res-blocked");
        const devPrefix = res.device_name ? `für <strong>${escapeHtml(res.device_name)}</strong> ` : "";
        box.innerHTML = `<strong>Blockiert (${escapeHtml(res.group_reason)}):</strong> <code>${escapeHtml(res.domain)}</code> wird ${devPrefix}über die Gruppen-Regel gesperrt.`;
      } else if (res.rewrite_target) {
        box.classList.add("res-local");
        box.innerHTML = `<strong>Jugendschutz-Rewrite (${escapeHtml(res.rewrite_reason)}):</strong> <code>${escapeHtml(res.domain)}</code> &rarr; <code>${escapeHtml(res.rewrite_target)}</code>.`;
      } else if (res.group_bypass && res.blocked) {
        box.classList.add("res-allowed");
        box.innerHTML = `<strong>Erlaubt (Gruppen-Ausnahme):</strong> <code>${escapeHtml(res.domain)}</code> steht zwar auf <strong>${escapeHtml(res.source)}</strong>, aber für <strong>${escapeHtml(res.device_name)}</strong> sind globale Blocklisten umgangen.`;
      } else if (res.whitelisted) {
        box.classList.add("res-allowed");
        box.innerHTML = `<strong>Erlaubt (Whitelist):</strong> <code>${escapeHtml(res.domain)}</code> trifft Regel <code>${escapeHtml(res.matched_rule)}</code>.`;
      } else if (res.blocked) {
        const suffix = res.blocking_enabled ? "" : " (Hinweis: Globale Blocklisten sind derzeit pausiert/deaktiviert)";
        box.classList.add("res-blocked");
        box.innerHTML = `<strong>Blockiert:</strong> <code>${escapeHtml(res.domain)}</code> durch <strong>${escapeHtml(res.source)}</strong> (Regel: <code>${escapeHtml(res.matched_rule)}</code>)${escapeHtml(suffix)}`;
      } else {
        box.classList.add("res-allowed");
        box.innerHTML = `<strong>Erlaubt:</strong> <code>${escapeHtml(res.domain)}</code> wird an den Upstream weitergeleitet.`;
      }
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // --- Blocklists ---
  async function loadBlocklists() {
    try {
      const data = await api("/api/blocklists");
      state.blocklists = data.blocklists || [];
      const enabledCount = state.blocklists.filter((b) => b.enabled).length;
      document.getElementById("nav-lists-badge").textContent = String(enabledCount);
      renderBlocklists();
    } catch (err) {
      toast(`Blocklisten konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  function renderBlocklists() {
    const grid = document.getElementById("blocklist-grid");
    const needle = (state.blocklistSearch || "").trim().toLowerCase();
    const filtered = state.blocklists.filter((bl) => {
      if (state.blocklistCategory !== "all" && bl.category !== state.blocklistCategory) return false;
      if (!needle) return true;
      return (
        (bl.name || "").toLowerCase().includes(needle) ||
        (bl.description || "").toLowerCase().includes(needle) ||
        (bl.category || "").toLowerCase().includes(needle) ||
        (bl.url || "").toLowerCase().includes(needle)
      );
    });

    if (!filtered.length) {
      grid.innerHTML = `<div class="card empty-state">Keine passenden Blocklisten gefunden.</div>`;
      return;
    }

    grid.innerHTML = filtered
      .map((bl) => {
        const errorHtml = bl.last_error
          ? `<div class="bl-error">Fehler: ${escapeHtml(bl.last_error)}</div>`
          : "";
        const deleteBtn = bl.builtin
          ? ""
          : `<button class="btn btn-sm btn-danger-ghost" data-action="delete" data-id="${escapeHtml(bl.id)}" title="Liste entfernen">Löschen</button>`;

        return `
          <article class="bl-card ${bl.enabled ? "enabled" : ""}" data-id="${escapeHtml(bl.id)}">
            <div class="bl-head">
              <div>
                <div class="bl-title">${escapeHtml(bl.name)}</div>
                <span class="bl-cat">${escapeHtml(bl.category || "Custom")}</span>
              </div>
              <label class="card-toggle" title="Blocklist per Klick aktivieren/deaktivieren">
                <input type="checkbox" data-action="toggle" data-id="${escapeHtml(bl.id)}" ${bl.enabled ? "checked" : ""}>
                <span class="switch"></span>
              </label>
            </div>
            <p class="bl-desc">${escapeHtml(bl.description || "Benutzerdefinierte Blocklist.")}</p>
            <div class="bl-url" title="${escapeHtml(bl.url)}">${escapeHtml(bl.url)}</div>
            ${errorHtml}
            <div class="bl-footer">
              <div class="bl-stats">
                <strong>${formatNumber(bl.domain_count)} Domains</strong>
                <span>Stand: ${escapeHtml(formatDateTime(bl.last_updated))}</span>
              </div>
              <div class="bl-actions">
                <button class="btn btn-sm btn-ghost" data-action="refresh" data-id="${escapeHtml(bl.id)}">Aktualisieren</button>
                ${deleteBtn}
              </div>
            </div>
          </article>`;
      })
      .join("");
  }

  async function handleBlocklistGridAction(e) {
    const target = e.target.closest("[data-action]");
    if (!target) return;

    const action = target.dataset.action;
    const id = target.dataset.id;

    if (action === "toggle" && e.type === "change") {
      const enabled = target.checked;
      target.disabled = true;
      try {
        const res = await api(`/api/blocklists/${encodeURIComponent(id)}/toggle`, {
          method: "POST",
          body: JSON.stringify({ enabled }),
        });
        toast(
          enabled
            ? `Blocklist "${res.blocklist.name}" aktiviert (${formatNumber(res.blocked_domains)} Domains aktiv)`
            : `Blocklist "${res.blocklist.name}" deaktiviert`,
          "success"
        );
      } catch (err) {
        toast(`Fehler beim Umschalten: ${err.message}`, "error");
      } finally {
        target.disabled = false;
        await loadBlocklists();
        loadStatus();
      }
      return;
    }

    if (e.type !== "click") return;

    if (action === "refresh") {
      target.disabled = true;
      target.textContent = "Lädt...";
      try {
        const res = await api(`/api/blocklists/${encodeURIComponent(id)}/refresh`, { method: "POST" });
        toast(`"${res.blocklist.name}" aktualisiert (${formatNumber(res.blocklist.domain_count)} Domains)`, "success");
      } catch (err) {
        toast(`Aktualisierung fehlgeschlagen: ${err.message}`, "error");
      } finally {
        await loadBlocklists();
        loadStatus();
      }
    }

    if (action === "delete") {
      if (!confirm("Diese benutzerdefinierte Blocklist wirklich entfernen?")) return;
      try {
        await api(`/api/blocklists/${encodeURIComponent(id)}`, { method: "DELETE" });
        toast("Blocklist entfernt", "success");
        await loadBlocklists();
        loadStatus();
      } catch (err) {
        toast(`Löschen fehlgeschlagen: ${err.message}`, "error");
      }
    }
  }

  async function handleRefreshAllBlocklists() {
    const btn = document.getElementById("btn-refresh-all");
    btn.disabled = true;
    const orig = btn.textContent;
    btn.textContent = "Aktualisiere...";
    try {
      const res = await api("/api/blocklists/refresh-all", { method: "POST" });
      const results = res.results || [];
      const errors = results.filter((r) => r.error);
      if (errors.length > 0) {
        toast(`${results.length - errors.length}/${results.length} Listen aktualisiert (${errors.length} Fehler)`, "warning");
      } else {
        toast(`${results.length} aktive Blocklist(en) aktualisiert (${formatNumber(res.blocked_domains)} Domains)`, "success");
      }
      await loadBlocklists();
      loadStatus();
    } catch (err) {
      toast(`Fehler: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  async function handleAddBlocklist(e) {
    e.preventDefault();
    const payload = {
      name: document.getElementById("bl-name").value.trim(),
      category: document.getElementById("bl-category").value,
      url: document.getElementById("bl-url").value.trim(),
      description: document.getElementById("bl-desc").value.trim(),
      enabled: document.getElementById("bl-enabled").checked,
    };

    const btn = e.target.querySelector("button[type='submit']");
    btn.disabled = true;
    try {
      const res = await api("/api/blocklists", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      e.target.reset();
      document.getElementById("bl-enabled").checked = true;
      if (res.warning) {
        toast(`Liste gespeichert, aber Download fehlgeschlagen: ${res.warning}`, "warning");
      } else {
        toast(`Blocklist "${res.blocklist.name}" hinzugefügt`, "success");
      }
      await loadBlocklists();
      loadStatus();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  // --- Devices & Groups ---
  async function loadDevicesAndGroups() {
    try {
      const [grpData, devData] = await Promise.all([api("/api/groups"), api("/api/devices")]);
      state.services = grpData.services || [];
      state.groups = grpData.groups || [];
      state.groupActive = grpData.group_active || {};
      state.budgetStatus = grpData.budget_status || [];
      state.serverTime = grpData.server_time || "";
      state.devices = devData.devices || [];
      state.discovered = devData.discovered || [];
      state.clientActivity = devData.client_activity || {};

      document.getElementById("nav-devices-badge").textContent = String(state.devices.length);

      renderCreateGroupServices();
      renderGroups();
      renderDeviceGroupCheckboxes();
      renderDiscoveredDevices();
      renderRegisteredDevices();
    } catch (err) {
      toast(`Geräte & Gruppen konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  function renderCreateGroupServices() {
    const el = document.getElementById("create-group-services");
    el.innerHTML = state.services
      .map((svc) => {
        const active = state.createGroupServices.has(svc.id);
        return `
          <button type="button" class="service-chip ${active ? "blocked" : ""}" data-create-svc="${escapeHtml(svc.id)}" title="${escapeHtml(svc.category)} (${svc.domains.length} Domains)">
            <span class="service-chip-dot"></span>
            <span>${escapeHtml(svc.name)}</span>
          </button>`;
      })
      .join("");
  }

  function renderGroups() {
    const grid = document.getElementById("groups-grid");
    if (!state.groups.length) {
      grid.innerHTML = `<div class="card empty-state">Noch keine Gruppen angelegt. Erstelle unten deine erste Gruppe!</div>`;
      return;
    }

    grid.innerHTML = state.groups
      .map((grp) => {
        const blockedSet = new Set(grp.blocked_services || []);
        const members = state.devices.filter((d) => (d.group_ids || []).includes(grp.id));
        const memberMACs = new Set(members.map((d) => d.mac));
        const customText = (grp.custom_blocked || []).join(", ");
        const customAllowedText = (grp.custom_allowed || []).join(", ");
        const isEditing = state.editingGroupId === grp.id;

        // Available registered devices not yet in this group
        const availRegistered = state.devices
          .filter((d) => !memberMACs.has(d.mac))
          .sort((a, b) => (a.name || "").localeCompare(b.name || "", "de"));
        // Available unregistered MikroTik/ARP/DNS discovered clients with a MAC (named hosts first)
        const registeredMACs = new Set(state.devices.map((d) => d.mac));
        const discoveredByMAC = new Map(state.discovered.filter((c) => c.mac).map((c) => [c.mac, c]));
        const availDiscovered = state.discovered
          .filter((c) => c.mac && !registeredMACs.has(c.mac) && !memberMACs.has(c.mac))
          .sort((a, b) => {
            const an = (a.hostname || "").trim();
            const bn = (b.hostname || "").trim();
            if (Boolean(an) !== Boolean(bn)) return an ? -1 : 1;
            if (an && bn && an.toLowerCase() !== bn.toLowerCase()) {
              return an.localeCompare(bn, "de");
            }
            return compareIPs(a.ip, b.ip);
          });

        const membersHtml = members.length
          ? `<div class="member-chip-list">${members
              .map(
                (m) => `
              <span class="member-chip" title="${escapeHtml(m.last_ip ? `${m.name} (${m.last_ip})` : m.name)}">
                <span>${escapeHtml(m.name)}</span>
                <span class="member-chip-mac">${escapeHtml(m.mac)}</span>
                <button type="button" class="member-remove-btn" data-grp-remove-mac="${escapeHtml(m.mac)}" data-grp-id="${escapeHtml(grp.id)}" title="${escapeHtml(m.name)} aus Gruppe entfernen">&times;</button>
              </span>`
              )
              .join("")}</div>`
          : `<div class="muted">Noch keine Geräte in dieser Gruppe.</div>`;

        let selectOptions = `<option value="">Gerät auswählen...</option>`;
        if (availRegistered.length) {
          selectOptions += `<optgroup label="Gespeicherte Geräte">${availRegistered
            .map((d) => {
              const disc = discoveredByMAC.get(d.mac);
              const ip = d.last_ip || (disc && disc.ip) || "";
              const hn = disc && disc.hostname && disc.hostname !== d.name ? ` · ${disc.hostname}` : "";
              const label = ip ? `${d.name}${hn} — ${ip} (${d.mac})` : `${d.name}${hn} (${d.mac})`;
              return `<option value="${escapeHtml(d.mac)}" data-ip="${escapeHtml(ip)}" data-name="${escapeHtml(d.name)}">${escapeHtml(label)}</option>`;
            })
            .join("")}</optgroup>`;
        }
        if (availDiscovered.length) {
          selectOptions += `<optgroup label="Im Netzwerk erkannt (MikroTik / ARP)">${availDiscovered
            .map((c) => {
              const hn = (c.hostname || "").trim();
              const label = hn ? `${hn} — ${c.ip} (${c.mac})` : `${c.ip} (${c.mac})`;
              return `<option value="${escapeHtml(c.mac)}" data-ip="${escapeHtml(c.ip)}" data-name="${escapeHtml(hn)}">${escapeHtml(label)}</option>`;
            })
            .join("")}</optgroup>`;
        }
        selectOptions += `<option value="__manual__">+ Neue MAC-Adresse manuell eingeben...</option>`;

        const editBoxHtml = isEditing
          ? `
            <div class="group-edit-box">
              <div class="field">
                <label>Gruppenname</label>
                <input type="text" data-grp-edit-name="${escapeHtml(grp.id)}" value="${escapeHtml(grp.name)}" required>
              </div>
              <div class="field">
                <label>Beschreibung</label>
                <input type="text" data-grp-edit-desc="${escapeHtml(grp.id)}" value="${escapeHtml(grp.description || "")}" placeholder="Optionale Beschreibung">
              </div>
              <div class="field-actions">
                <button type="button" class="btn btn-sm btn-ghost" data-grp-edit-cancel="${escapeHtml(grp.id)}">Abbrechen</button>
                <button type="button" class="btn btn-sm btn-primary" data-grp-edit-save="${escapeHtml(grp.id)}">Änderungen speichern</button>
              </div>
            </div>`
          : "";

        const chipsHtml = state.services
          .map((svc) => {
            const isBlocked = blockedSet.has(svc.id);
            return `
              <button type="button"
                class="service-chip ${isBlocked ? "blocked" : ""}"
                data-grp-toggle-svc="${escapeHtml(svc.id)}"
                data-grp-id="${escapeHtml(grp.id)}"
                title="${isBlocked ? "Klicken zum Freigeben" : "Klicken zum Sperren"} (${escapeHtml(svc.category)})">
                <span class="service-chip-dot"></span>
                <span>${escapeHtml((svc.icon ? svc.icon + " " : "") + svc.name)}</span>
              </button>`;
          })
          .join("");

        const sched = grp.schedule || { enabled: false, days: [1, 2, 3, 4, 5], start_time: "20:00", end_time: "07:00" };
        const schedActiveNow = state.groupActive[grp.id] !== false;
        const selectedDays = new Set(sched.days || []);
        const dayOrder = [
          { d: 1, label: "Mo" },
          { d: 2, label: "Di" },
          { d: 3, label: "Mi" },
          { d: 4, label: "Do" },
          { d: 5, label: "Fr" },
          { d: 6, label: "Sa" },
          { d: 0, label: "So" },
        ];

        const schedBadgeHtml = sched.enabled
          ? schedActiveNow
            ? `<span class="badge badge-blocked">Zeitplan aktiv (${escapeHtml(sched.start_time)}–${escapeHtml(sched.end_time)})</span>`
            : `<span class="badge badge-type">Inaktiv (${escapeHtml(sched.start_time)}–${escapeHtml(sched.end_time)})</span>`
          : `<span class="badge badge-allowed">Immer aktiv (24/7)</span>`;

        const dayPillsHtml = dayOrder
          .map(
            (item) =>
              `<button type="button" class="day-pill ${selectedDays.has(item.d) ? "active" : ""}" data-sched-day="${item.d}" data-grp-id="${escapeHtml(grp.id)}">${item.label}</button>`
          )
          .join("");

        const safeBadges = [];
        if (grp.safe_search) safeBadges.push(`<span class="badge badge-allowed">SafeSearch</span>`);
        if (grp.youtube_restricted === "strict") safeBadges.push(`<span class="badge badge-local">YT Streng</span>`);
        if (grp.youtube_restricted === "moderate") safeBadges.push(`<span class="badge badge-local">YT Moderat</span>`);

        const grpBudgets = (state.budgetStatus || []).filter((b) => b.group_id === grp.id);
        const budgetRowsHtml = grpBudgets.length
          ? `<div class="budget-list">${grpBudgets
              .map((b) => {
                const pct = Math.min(100, Math.max(0, Number(b.percent_used) || 0));
                const fillClass = b.exhausted || pct >= 100 ? "danger" : pct >= 75 ? "warn" : "ok";
                const svcNames = (b.services || []).map((sid) => {
                  const found = state.services.find((s) => s.id === sid);
                  return found ? found.name : sid;
                });
                const scopeParts = [...svcNames, ...(b.custom_domains || [])];
                const scopeLabel = scopeParts.length ? scopeParts.join(", ") : "—";
                const bonusBadge = b.bonus_minutes > 0 ? `<span class="badge badge-allowed">+${b.bonus_minutes}m Bonus</span>` : "";
                const periodLabels = [];
                if (b.daily_minutes > 0) periodLabels.push(`Tag: ${b.active_period === "day" ? b.used_minutes : "—"}/${b.daily_minutes + (b.bonus_minutes || 0)}m`);
                if (b.weekly_minutes > 0) periodLabels.push(`Woche: ${b.week_used_minutes}/${b.week_limit_minutes}m`);
                if (b.monthly_minutes > 0) periodLabels.push(`Monat: ${b.month_used_minutes}/${b.month_limit_minutes}m`);
                const periodBadge = periodLabels.length > 1 || b.weekly_minutes > 0 || b.monthly_minutes > 0
                  ? `<span class="badge badge-type">${escapeHtml(periodLabels.join(" · "))}</span>`
                  : "";
                const statusBadge = !b.enabled
                  ? `<span class="badge badge-type">Pausiert</span>`
                  : b.exhausted
                  ? `<span class="badge badge-blocked">Aufgebraucht</span>`
                  : b.active_session
                  ? `<span class="budget-live-dot" title="Aktive Sitzung wird gezählt"></span><span class="badge badge-allowed">Läuft</span>`
                  : `<span class="badge badge-type">${b.remaining_minutes}m übrig</span>`;
                return `
                  <div class="budget-row ${!b.enabled ? "budget-disabled" : ""} ${b.exhausted ? "budget-exhausted" : ""}">
                    <div class="budget-row-top">
                      <span class="budget-title">${escapeHtml(b.name)}</span>
                      ${statusBadge}
                      ${bonusBadge}
                      ${periodBadge}
                      <span class="muted" style="margin-left:auto;font-variant-numeric:tabular-nums"><strong>${b.used_minutes}</strong> / ${b.limit_minutes} Min.</span>
                    </div>
                    <div class="budget-bar"><div class="budget-bar-fill ${fillClass}" style="width:${pct}%"></div></div>
                    <div class="budget-row-bottom">
                      <span class="muted">${escapeHtml(scopeLabel)}</span>
                      <span class="budget-actions">
                        <button type="button" class="btn btn-sm btn-ghost" data-budget-bonus="${escapeHtml(b.budget_id)}" data-grp-id="${escapeHtml(grp.id)}" data-mins="15" title="15 Bonusminuten für heute geben">+15m Bonus</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-budget-reset="${escapeHtml(b.budget_id)}" data-grp-id="${escapeHtml(grp.id)}" title="Heutigen Zähler auf 0 zurücksetzen">Reset</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-budget-toggle="${escapeHtml(b.budget_id)}" data-grp-id="${escapeHtml(grp.id)}">${b.enabled ? "Aus" : "Ein"}</button>
                        <button type="button" class="btn btn-sm btn-danger-ghost" data-budget-delete="${escapeHtml(b.budget_id)}" data-grp-id="${escapeHtml(grp.id)}" title="Zeitbudget löschen">&times;</button>
                      </span>
                    </div>
                  </div>`;
              })
              .join("")}</div>`
          : `<div class="muted" style="font-size:12px">Noch kein Tageskontingent angelegt (z. B. YouTube/TikTok max. 60 Min./Tag).</div>`;

        const budgetSvcChipsHtml = state.services
          .map(
            (svc) => `
              <button type="button"
                class="service-chip"
                data-budget-svc-pick="${escapeHtml(svc.id)}"
                data-grp-id="${escapeHtml(grp.id)}">
                <span class="service-chip-dot"></span>
                <span>${escapeHtml((svc.icon ? svc.icon + " " : "") + svc.name)}</span>
              </button>`
          )
          .join("");

        return `
          <article class="group-card" data-group-id="${escapeHtml(grp.id)}">
            <div class="group-card-head">
              <div>
                <div class="group-card-title">${escapeHtml(grp.name)}</div>
                <div class="group-card-meta">
                  <span class="badge badge-type">${members.length} Gerät(e)</span>
                  <span class="badge ${blockedSet.size > 0 ? "badge-blocked" : "badge-allowed"}">${blockedSet.size} Dienst(e) gesperrt</span>
                  ${(grp.custom_allowed || []).length > 0 ? `<span class="badge badge-allowed">${grp.custom_allowed.length} Whitelist</span>` : ""}
                  ${schedBadgeHtml}
                  ${safeBadges.join("")}
                  ${grp.bypass_blocklists ? `<span class="badge badge-local">Ohne globale Blocklisten</span>` : ""}
                  ${grp.allow_portal_requests ? `<span class="badge badge-type">Portal-Auswahl</span>` : ""}
                </div>
              </div>
              <div class="group-head-actions">
                <button type="button" class="btn btn-sm btn-ghost" data-grp-edit="${escapeHtml(grp.id)}">${isEditing ? "Schließen" : "Bearbeiten"}</button>
                <button type="button" class="btn btn-sm btn-danger-ghost" data-grp-delete="${escapeHtml(grp.id)}">Löschen</button>
              </div>
            </div>
            ${editBoxHtml}
            ${!isEditing && grp.description ? `<p class="muted" style="margin:0">${escapeHtml(grp.description)}</p>` : ""}

            <div class="group-members-box">
              <div class="group-members-label">Geräte in dieser Gruppe</div>
              ${membersHtml}
              <div class="group-add-device-row">
                <select data-grp-add-select="${escapeHtml(grp.id)}">${selectOptions}</select>
                <button type="button" class="btn btn-sm btn-primary" data-grp-add-btn="${escapeHtml(grp.id)}">+ Hinzufügen</button>
              </div>
              <div class="group-manual-device-row hidden" data-grp-manual-row="${escapeHtml(grp.id)}">
                <input type="text" data-grp-manual-name="${escapeHtml(grp.id)}" placeholder="Gerätename (z. B. iPad)">
                <input type="text" data-grp-manual-mac="${escapeHtml(grp.id)}" placeholder="MAC (AA:BB:CC:DD:EE:FF)">
                <button type="button" class="btn btn-sm btn-primary" data-grp-manual-add="${escapeHtml(grp.id)}">Speichern</button>
              </div>
            </div>

            <div class="group-safesearch-box">
              <label class="checkbox-label">
                <input type="checkbox" data-grp-safesearch="${escapeHtml(grp.id)}" ${grp.safe_search ? "checked" : ""}>
                <span><strong>SafeSearch</strong> (Google, Bing, DuckDuckGo, Brave)</span>
              </label>
              <label class="checkbox-label">
                <span>YouTube Restricted:</span>
                <select data-grp-yt-restrict="${escapeHtml(grp.id)}">
                  <option value="" ${!grp.youtube_restricted ? "selected" : ""}>Aus</option>
                  <option value="moderate" ${grp.youtube_restricted === "moderate" ? "selected" : ""}>Moderat</option>
                  <option value="strict" ${grp.youtube_restricted === "strict" ? "selected" : ""}>Streng</option>
                </select>
              </label>
            </div>

            <div class="group-schedule-box" data-sched-box="${escapeHtml(grp.id)}">
              <div class="schedule-header">
                <label class="checkbox-label">
                  <input type="checkbox" data-sched-enabled="${escapeHtml(grp.id)}" ${sched.enabled ? "checked" : ""}>
                  <span><strong>Zeitplan aktivieren</strong> (Sperren nur in diesem Zeitfenster)</span>
                </label>
                ${state.serverTime ? `<span class="muted">Serverzeit: ${escapeHtml(state.serverTime)}</span>` : ""}
              </div>
              <div class="schedule-controls ${sched.enabled ? "" : "hidden"}" data-sched-controls="${escapeHtml(grp.id)}">
                <div class="day-pills">
                  ${dayPillsHtml}
                  <button type="button" class="chip-btn" data-sched-preset="all" data-grp-id="${escapeHtml(grp.id)}">Alle</button>
                  <button type="button" class="chip-btn" data-sched-preset="weekdays" data-grp-id="${escapeHtml(grp.id)}">Mo–Fr</button>
                  <button type="button" class="chip-btn" data-sched-preset="weekend" data-grp-id="${escapeHtml(grp.id)}">Sa–So</button>
                </div>
                <div class="schedule-time-row">
                  <span class="muted">Von</span>
                  <input type="time" data-sched-start="${escapeHtml(grp.id)}" value="${escapeHtml(sched.start_time || "20:00")}">
                  <span class="muted">bis</span>
                  <input type="time" data-sched-end="${escapeHtml(grp.id)}" value="${escapeHtml(sched.end_time || "07:00")}">
                  <button type="button" class="btn btn-sm btn-primary" data-sched-save="${escapeHtml(grp.id)}">Zeitplan speichern</button>
                </div>
                <span class="muted">Tipp: Über-Mitternacht-Zeiten (z. B. 20:00 bis 07:00) werden automatisch unterstützt. Keine Tage gewählt = jeden Tag.</span>
              </div>
            </div>

            <div>
              <div class="muted" style="margin-bottom:8px">Dienste per Klick deaktivieren (rot = gesperrt):</div>
              <div class="service-chip-grid">${chipsHtml}</div>
            </div>

            <div class="group-budgets-box" data-budgets-box="${escapeHtml(grp.id)}">
              <div class="group-budgets-head">
                <strong>Zeitkontingente (Tag / Woche / Monat)</strong>
                <button type="button" class="btn btn-sm btn-ghost" data-budget-add-toggle="${escapeHtml(grp.id)}">+ Zeitbudget</button>
              </div>
              ${budgetRowsHtml}
              <div class="budget-add-form hidden" data-budget-add-form="${escapeHtml(grp.id)}">
                <div class="budget-add-grid">
                  <div class="field">
                    <label>Name</label>
                    <input type="text" data-budget-name="${escapeHtml(grp.id)}" placeholder="z. B. YouTube &amp; TikTok">
                  </div>
                  <div class="field">
                    <label>Tag (Min., 0 = aus)</label>
                    <input type="number" min="0" max="1440" value="60" data-budget-mins="${escapeHtml(grp.id)}">
                  </div>
                  <div class="field">
                    <label>Woche (Min., optional)</label>
                    <input type="number" min="0" max="10080" value="0" data-budget-week-mins="${escapeHtml(grp.id)}">
                  </div>
                  <div class="field">
                    <label>Monat (Min., optional)</label>
                    <input type="number" min="0" max="44640" value="0" data-budget-month-mins="${escapeHtml(grp.id)}">
                  </div>
                </div>
                <div class="field">
                  <label>Dienste auswählen (aktiv = wird gezählt)</label>
                  <div class="service-chip-grid">${budgetSvcChipsHtml}</div>
                </div>
                <div class="field">
                  <label>Zusätzliche Domains (optional, kommagetrennt)</label>
                  <input type="text" data-budget-domains="${escapeHtml(grp.id)}" placeholder="z. B. poki.com, twitch.tv">
                </div>
                <div class="field-actions">
                  <label class="checkbox-label">
                    <input type="checkbox" data-budget-notify="${escapeHtml(grp.id)}" checked>
                    <span>Push-Info bei Ablauf</span>
                  </label>
                  <button type="button" class="btn btn-sm btn-primary" data-budget-save-new="${escapeHtml(grp.id)}">Zeitbudget anlegen</button>
                </div>
              </div>
            </div>
            <div class="field">
              <label>Zusätzliche gesperrte Domains (optional, kommagetrennt)</label>
              <div class="inline-form">
                <input type="text" data-grp-custom-input="${escapeHtml(grp.id)}" value="${escapeHtml(customText)}" placeholder="z. B. spieleseite.de, chat.example.com">
                <button type="button" class="btn btn-sm btn-ghost" data-grp-save-custom="${escapeHtml(grp.id)}">Speichern</button>
              </div>
            </div>
            <div class="field">
              <label>Gruppen-Whitelist — immer erlaubte Domains (kommagetrennt, hat Vorrang vor Sperren)</label>
              <div class="inline-form">
                <input type="text" data-grp-allowed-input="${escapeHtml(grp.id)}" value="${escapeHtml(customAllowedText)}" placeholder="z. B. schule.de, arbeitsportal.example.com">
                <button type="button" class="btn btn-sm btn-ghost" data-grp-save-allowed="${escapeHtml(grp.id)}">Speichern</button>
              </div>
            </div>
            <div class="group-card-footer" style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between">
              <div style="display:flex;flex-wrap:wrap;gap:14px;align-items:center">
                <label class="checkbox-label">
                  <input type="checkbox" data-grp-bypass="${escapeHtml(grp.id)}" ${grp.bypass_blocklists ? "checked" : ""}>
                  <span>Globale Blocklisten umgehen</span>
                </label>
                <label class="checkbox-label" title="Wenn aktiv, können andere Geräte im LAN diese Geräte auf /blocked auswählen und Freigaben dafür anfragen (z. B. Fernseher).">
                  <input type="checkbox" data-grp-portal-req="${escapeHtml(grp.id)}" ${grp.allow_portal_requests ? "checked" : ""}>
                  <span>Im Geräte-Portal (/blocked) auswählbar</span>
                </label>
              </div>
              <div style="display:flex;gap:6px">
                <button type="button" class="btn btn-sm btn-ghost" data-grp-temp-bypass="${escapeHtml(grp.id)}" data-mins="15" title="Gruppe 15 Minuten komplett freigeben">&#9201; 15m frei</button>
                <button type="button" class="btn btn-sm btn-ghost" data-grp-temp-bypass="${escapeHtml(grp.id)}" data-mins="60" title="Gruppe 1 Stunde komplett freigeben">&#9201; 1h frei</button>
              </div>
            </div>
          </article>`;
      })
      .join("");
  }

  async function saveGroupUpdate(grp, toastMsg) {
    try {
      await api(`/api/groups/${encodeURIComponent(grp.id)}`, {
        method: "PUT",
        body: JSON.stringify({
          name: grp.name,
          description: grp.description || "",
          blocked_services: grp.blocked_services || [],
          custom_blocked: grp.custom_blocked || [],
          custom_allowed: grp.custom_allowed || [],
          bypass_blocklists: Boolean(grp.bypass_blocklists),
          allow_portal_requests: Boolean(grp.allow_portal_requests),
          safe_search: Boolean(grp.safe_search),
          youtube_restricted: grp.youtube_restricted || "",
          schedule: grp.schedule || null,
        }),
      });
      if (toastMsg) toast(toastMsg, "success");
      await loadDevicesAndGroups();
    } catch (err) {
      toast(`Gruppe konnte nicht gespeichert werden: ${err.message}`, "error");
      await loadDevicesAndGroups();
    }
  }

  function readScheduleFromCard(groupsGrid, grpId) {
    const enabledEl = groupsGrid.querySelector(`[data-sched-enabled="${CSS.escape(grpId)}"]`);
    const startEl = groupsGrid.querySelector(`[data-sched-start="${CSS.escape(grpId)}"]`);
    const endEl = groupsGrid.querySelector(`[data-sched-end="${CSS.escape(grpId)}"]`);
    const days = Array.from(groupsGrid.querySelectorAll(`[data-sched-day][data-grp-id="${CSS.escape(grpId)}"].active`)).map(
      (btn) => parseInt(btn.dataset.schedDay, 10)
    );
    return {
      enabled: Boolean(enabledEl && enabledEl.checked),
      days,
      start_time: startEl && startEl.value ? startEl.value : "20:00",
      end_time: endEl && endEl.value ? endEl.value : "07:00",
    };
  }

  function renderDeviceGroupCheckboxes(selectedIDs = []) {
    const container = document.getElementById("device-group-checkboxes");
    const selected = new Set(selectedIDs);
    if (!state.groups.length) {
      container.innerHTML = `<span class="muted">Noch keine Gruppen vorhanden — erstelle zuerst eine Gruppe im Tab "Gruppen & Dienste".</span>`;
      return;
    }
    container.innerHTML = state.groups
      .map(
        (g) => `
        <label class="group-checkbox-item">
          <input type="checkbox" name="dev-group" value="${escapeHtml(g.id)}" ${selected.has(g.id) ? "checked" : ""}>
          <span>${escapeHtml(g.name)}</span>
        </label>`
      )
      .join("");
  }

  function parseIPKey(raw) {
    const s = String(raw || "").trim();
    if (!s) return null;
    // IPv4: compare all 4 octets strictly numerically (e.g. 192.168.1.2 < 192.168.1.10 < 192.168.1.100)
    if (s.includes(".") && !s.includes(":")) {
      const parts = s.split(".");
      if (parts.length === 4) {
        const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
        if (nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
          return { fam: 4, parts: nums };
        }
      }
    }
    // IPv6: expand "::" into all 8 16-bit groups numerically
    if (s.includes(":")) {
      const noZone = s.split("%")[0];
      const halves = noZone.split("::");
      if (halves.length <= 2) {
        const left = halves[0] ? halves[0].split(":") : [];
        const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
        const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
        if (missing >= 0 && left.length + right.length + missing === 8) {
          const full = [...left, ...Array(missing).fill("0"), ...right];
          const nums = full.map((g) => (/^[0-9a-fA-F]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
          if (nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 0xffff)) {
            return { fam: 6, parts: nums };
          }
        }
      }
    }
    return null;
  }

  function compareIPs(a, b, desc = false) {
    const ka = parseIPKey(a);
    const kb = parseIPKey(b);
    // Keep missing/empty IPs always at the bottom regardless of asc/desc direction.
    if (!ka && !kb) return String(a || "").localeCompare(String(b || ""), "de", { numeric: true });
    if (!ka) return 1;
    if (!kb) return -1;
    let cmp = 0;
    if (ka.fam !== kb.fam) {
      cmp = ka.fam - kb.fam;
    } else {
      for (let i = 0; i < ka.parts.length; i++) {
        if (ka.parts[i] !== kb.parts[i]) {
          cmp = ka.parts[i] - kb.parts[i];
          break;
        }
      }
    }
    return desc ? -cmp : cmp;
  }

  function compareActivityDesc(tsA, tsB) {
    const ma = tsA ? Date.parse(tsA) : 0;
    const mb = tsB ? Date.parse(tsB) : 0;
    const va = Number.isFinite(ma) ? ma : 0;
    const vb = Number.isFinite(mb) ? mb : 0;
    if (va !== vb) return vb - va;
    return 0;
  }

  function updateSortIndicators(table, mode) {
    const selMap = { discovered: "discovered-sort", registered: "registered-sort", mikrotik: "mt-sort" };
    const sel = document.getElementById(selMap[table]);
    if (sel && sel.value !== mode) sel.value = mode;
    for (const col of ["ip", "name", "active"]) {
      const el = document.querySelector(`[data-sort-ind="${table}-${col}"]`);
      if (!el) continue;
      if (mode === `${col}-asc`) el.textContent = "↑";
      else if (mode === `${col}-desc`) el.textContent = "↓";
      else el.textContent = "";
    }
  }

  function renderVendorBadge(vendor, randomMac) {
    if (randomMac) {
      return `<span class="badge badge-error" title="Lokal verwaltete MAC-Adresse (Private WLAN-Adresse auf iOS/Android/Windows — Hersteller nicht ermittelbar)">Zufalls-MAC</span>`;
    }
    if (vendor) {
      return `<span class="badge badge-type" title="Hersteller anhand MAC-Präfix (OUI)">${escapeHtml(vendor)}</span>`;
    }
    return "";
  }

  function isRecentlyActive(isoTs, withinSec = 900) {
    if (!isoTs) return false;
    const ms = Date.parse(isoTs);
    if (!Number.isFinite(ms)) return false;
    return (Date.now() - ms) / 1000 <= withinSec;
  }

  function renderActivityBadge(isoTs) {
    if (!isoTs) {
      return `<span class="badge badge-type" style="opacity:0.65" title="Seit Start noch keine DNS-Anfrage erfasst">Inaktiv</span>`;
    }
    const ms = Date.parse(isoTs);
    if (!Number.isFinite(ms)) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    const tip = `Letzte DNS-Anfrage: ${formatDateTime(isoTs)}`;
    if (diffSec < 15) {
      return `<span class="badge badge-allowed" title="${escapeHtml(tip)}">● Aktiv · gerade eben</span>`;
    }
    if (diffSec < 60) {
      return `<span class="badge badge-allowed" title="${escapeHtml(tip)}">● Aktiv · vor ${diffSec} Sek.</span>`;
    }
    if (diffSec < 300) {
      return `<span class="badge badge-allowed" title="${escapeHtml(tip)}">● Aktiv · vor ${Math.floor(diffSec / 60)} Min.</span>`;
    }
    if (diffSec < 3600) {
      return `<span class="badge badge-type" title="${escapeHtml(tip)}">vor ${Math.floor(diffSec / 60)} Min.</span>`;
    }
    if (diffSec < 86400) {
      return `<span class="badge badge-type" title="${escapeHtml(tip)}">vor ${Math.floor(diffSec / 3600)} Std.</span>`;
    }
    const days = Math.floor(diffSec / 86400);
    return `<span class="badge badge-type" style="opacity:0.75" title="${escapeHtml(tip)}">vor ${days} ${days === 1 ? "Tag" : "Tagen"}</span>`;
  }

  function renderHintBadge(hint, hintDomain) {
    if (!hint) return "";
    const tip = hintDomain ? `Aus DNS-Anfrage erkannt: ${hintDomain}` : "Aus DNS-Traffic erkannt";
    return `<span class="badge badge-local" title="${escapeHtml(tip)}">DNS: ${escapeHtml(hint)}</span>`;
  }

  function renderDiscoveredDevices() {
    const tbody = document.getElementById("discovered-devices-tbody");
    updateSortIndicators("discovered", state.discoveredSort);
    if (!state.discovered.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Noch keine LAN-Geräte über ARP erkannt. Klicke auf "Netzwerk scannen (ARP)".</td></tr>`;
      return;
    }

    const mode = state.discoveredSort || "ip-asc";
    const sorted = [...state.discovered].sort((a, b) => {
      if (mode === "ip-asc") return compareIPs(a.ip, b.ip, false);
      if (mode === "ip-desc") return compareIPs(a.ip, b.ip, true);
      if (mode === "active-desc") {
        const c = compareActivityDesc(a.last_dns_activity, b.last_dns_activity);
        return c !== 0 ? c : compareIPs(a.ip, b.ip, false);
      }
      const na = (a.name || a.hostname || "").trim();
      const nb = (b.name || b.hostname || "").trim();
      if (Boolean(na) !== Boolean(nb)) return na ? -1 : 1;
      const nc = na.localeCompare(nb, "de", { numeric: true });
      return nc !== 0 ? nc : compareIPs(a.ip, b.ip, false);
    });

    tbody.innerHTML = sorted
      .map((c) => {
        const statusBadge = c.registered
          ? `<span class="badge badge-allowed">${escapeHtml(c.name || "Registriert")}</span>`
          : `<span class="badge badge-type">Unbekannt</span>`;
        const hintBadge = renderHintBadge(c.device_hint, c.device_hint_domain);
        const activityBadge = renderActivityBadge(c.last_dns_activity);
        const vendorBadge = renderVendorBadge(c.vendor, c.random_mac);
        const macDisplay = c.mac
          ? `<div class="client-cell"><span class="mono">${escapeHtml(c.mac)}</span>${vendorBadge ? `<div class="tag-list" style="margin-top:2px">${vendorBadge}</div>` : ""}</div>`
          : `<span class="muted">keine ARP-MAC</span>`;
        const suggestedName = c.name || c.hostname || c.device_hint || "";
        const ipCell = c.hostname
          ? `<div class="client-cell"><span class="client-name-line" data-inspect-client="${escapeHtml(c.ip)}" style="cursor:pointer" title="Klicken für DNS-Traffic („Wer funkt wohin?“)">${escapeHtml(c.hostname)}</span><span class="client-sub-line mono" data-inspect-client="${escapeHtml(c.ip)}" style="cursor:pointer">${escapeHtml(c.ip)}</span></div>`
          : `<button type="button" class="btn btn-sm btn-ghost" style="padding:1px 6px" data-inspect-client="${escapeHtml(c.ip)}" title="Klicken für DNS-Traffic („Wer funkt wohin?“)"><span class="mono">${escapeHtml(c.ip)}</span></button>`;
        const btnHtml = c.mac
          ? `<button class="btn btn-sm btn-ghost" data-pick-mac="${escapeHtml(c.mac)}" data-pick-ip="${escapeHtml(c.ip)}" data-pick-name="${escapeHtml(suggestedName)}">${c.registered ? "Bearbeiten" : "Übernehmen"}</button>`
          : "";
        return `
          <tr>
            <td data-label="Gerät / IP">${ipCell}</td>
            <td data-label="MAC-Adresse">${macDisplay}</td>
            <td data-label="Status"><div class="tag-list">${statusBadge}${activityBadge}${hintBadge}</div></td>
            <td data-label="Aktion" class="col-right">${btnHtml}</td>
          </tr>`;
      })
      .join("");
  }

  function renderRegisteredDevices() {
    const tbody = document.getElementById("registered-devices-tbody");
    updateSortIndicators("registered", state.registeredSort);
    if (!state.devices.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Noch keine Geräte gespeichert. Übernimm ein erkanntes Gerät oder gib eine MAC-Adresse ein.</td></tr>`;
      return;
    }

    const groupMap = new Map(state.groups.map((g) => [g.id, g]));
    const actMap = state.clientActivity || {};
    const mode = state.registeredSort || "ip-asc";
    const sorted = [...state.devices].sort((a, b) => {
      if (mode === "ip-asc") {
        const c = compareIPs(a.last_ip, b.last_ip, false);
        return c !== 0 ? c : (a.name || "").localeCompare(b.name || "", "de", { numeric: true });
      }
      if (mode === "ip-desc") {
        const c = compareIPs(a.last_ip, b.last_ip, true);
        return c !== 0 ? c : (a.name || "").localeCompare(b.name || "", "de", { numeric: true });
      }
      if (mode === "active-desc") {
        const ta = actMap[(a.mac || "").toLowerCase()] || (a.last_ip ? actMap[a.last_ip] : "") || "";
        const tb = actMap[(b.mac || "").toLowerCase()] || (b.last_ip ? actMap[b.last_ip] : "") || "";
        const c = compareActivityDesc(ta, tb);
        return c !== 0 ? c : compareIPs(a.last_ip, b.last_ip, false);
      }
      const nc = (a.name || "").localeCompare(b.name || "", "de", { numeric: true });
      return nc !== 0 ? nc : compareIPs(a.last_ip, b.last_ip, false);
    });

    tbody.innerHTML = sorted
      .map((d) => {
        const badges = (d.group_ids || []).length
          ? `<div class="tag-list">${d.group_ids
              .map((gid) => {
                const grp = groupMap.get(gid);
                return `<span class="group-badge">${escapeHtml(grp ? grp.name : gid)}</span>`;
              })
              .join("")}</div>`
          : `<span class="muted">Keine Gruppe</span>`;

        const actMap = state.clientActivity || {};
        const actTs = actMap[(d.mac || "").toLowerCase()] || (d.last_ip ? actMap[d.last_ip] : "") || "";
        const actBadge = renderActivityBadge(actTs);

        return `
          <tr>
            <td data-label="Gerät"><button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px;font-weight:600" data-inspect-client="${escapeHtml(d.last_ip || d.mac)}" title="Geräte-Details anzeigen">${escapeHtml(d.name)}</button></td>
            <td data-label="MAC-Adresse" class="mono">${escapeHtml(d.mac)}</td>
            <td data-label="Letzte IP">
              <div class="client-cell">
                <span class="mono">${escapeHtml(d.last_ip || "—")}</span>
                <div class="tag-list" style="margin-top:3px">${actBadge}</div>
              </div>
            </td>
            <td data-label="Gruppen">${badges}</td>
            <td data-label="Notiz" class="muted">${escapeHtml(d.notes || "—")}</td>
            <td data-label="Aktionen" class="col-right">
              <button class="btn btn-sm btn-ghost" data-dev-temp-bypass="${escapeHtml(d.mac)}" data-dev-name="${escapeHtml(d.name)}" title="Gerät 15 Min. freigeben">&#9201; 15m</button>
              <button class="btn btn-sm btn-ghost" data-edit-device="${escapeHtml(d.mac)}">Bearbeiten</button>
              <button class="btn btn-sm btn-danger-ghost" data-del-device="${escapeHtml(d.mac)}">Löschen</button>
            </td>
          </tr>`;
      })
      .join("");
  }

  function fillDeviceForm(mac, ip = "", name = "") {
    const existing = state.devices.find((d) => d.mac === mac);
    document.getElementById("dev-mac").value = mac || "";
    document.getElementById("dev-name").value = existing ? existing.name : name || "";
    document.getElementById("dev-notes").value = existing ? existing.notes || "" : "";
    document.getElementById("dev-last-ip").value = ip || (existing ? existing.last_ip || "" : "");
    renderDeviceGroupCheckboxes(existing ? existing.group_ids || [] : []);

    document.getElementById("device-form-title").textContent = existing
      ? `Gerät bearbeiten (${existing.name})`
      : "Gerät per MAC-Adresse speichern";
    document.getElementById("btn-device-cancel").classList.toggle("hidden", !existing && !mac);
    document.getElementById("dev-name").focus();
  }

  function resetDeviceForm() {
    document.getElementById("device-form").reset();
    document.getElementById("dev-last-ip").value = "";
    document.getElementById("device-form-title").textContent = "Gerät per MAC-Adresse speichern";
    document.getElementById("btn-device-cancel").classList.add("hidden");
    renderDeviceGroupCheckboxes([]);
  }

  // --- Query Log & Live SSE Stream ---
  async function populateQueryGroupFilter() {
    const sel = document.getElementById("query-group");
    if (!sel) return;
    if (!state.groups.length) {
      try {
        const gData = await api("/api/groups");
        state.groups = gData.groups || [];
      } catch (_) {
        // ignore
      }
    }
    const prev = state.queryGroup || "";
    sel.innerHTML = `<option value="">Alle Gruppen</option>` +
      state.groups.map((g) => `<option value="${escapeHtml(g.name)}">${escapeHtml(g.name)}</option>`).join("");
    sel.value = prev;
  }

  function buildQueryParams() {
    const params = new URLSearchParams({
      limit: "250",
      status: state.queryStatus,
      search: state.querySearch,
    });
    if (state.queryRange) params.set("range", state.queryRange);
    if (state.queryGroup) params.set("group", state.queryGroup);
    return params;
  }

  function updateQueryStreamMeta() {
    const el = document.getElementById("query-stream-meta");
    if (!el) return;
    const parts = [];
    if (state.queryStream && state.queryStream.readyState === 1) {
      parts.push("● Live-Stream aktiv");
    } else if (document.getElementById("query-live-stream")?.checked && state.activeView === "querylog") {
      parts.push("○ Verbinde Live-Stream...");
    }
    const m = state.queryMeta || {};
    if (m.fromDisk) {
      parts.push(m.truncated ? "Verlauf von Platte (gekürzt)" : "Verlauf von Platte");
    } else if (m.diskEnabled && m.retentionDays > 0) {
      parts.push(`Verlauf: ${m.retentionDays} Tage aktiv`);
    } else {
      parts.push("Nur RAM");
    }
    parts.push(`${state.queryEntries.length} Einträge`);
    el.textContent = parts.join(" · ");
  }

  function stopQueryStream() {
    if (state.queryStream) {
      try {
        state.queryStream.close();
      } catch (_) {
        // ignore
      }
      state.queryStream = null;
    }
    updateQueryStreamMeta();
  }

  function startQueryStream() {
    stopQueryStream();
    if (state.activeView !== "querylog") return;
    const cb = document.getElementById("query-live-stream");
    if (!cb || !cb.checked || typeof EventSource === "undefined") return;

    const params = new URLSearchParams({
      status: state.queryStatus,
      search: state.querySearch,
    });
    if (state.queryGroup) params.set("group", state.queryGroup);

    const es = new EventSource(`/api/queries/stream?${params.toString()}`);
    state.queryStream = es;
    es.onopen = () => updateQueryStreamMeta();
    es.addEventListener("query", (ev) => {
      try {
        const entry = JSON.parse(ev.data);
        if (!entry || !entry.domain) return;
        if (state.queryEntries.some((x) => x.id === entry.id)) return;
        state.queryEntries.unshift(entry);
        if (state.queryEntries.length > 250) {
          state.queryEntries.length = 250;
        }
        renderQueries(state.queryEntries);
        updateQueryStreamMeta();
      } catch (_) {
        // ignore malformed event
      }
    });
    es.onerror = () => {
      updateQueryStreamMeta();
    };
    updateQueryStreamMeta();
  }

  async function loadQueries() {
    try {
      const params = buildQueryParams();
      const data = await api(`/api/queries?${params.toString()}`);
      state.queryEntries = data.entries || [];
      state.queryMeta = {
        fromDisk: Boolean(data.from_disk),
        truncated: Boolean(data.truncated),
        retentionDays: Number(data.retention_days || 0),
        diskEnabled: Boolean(data.disk_enabled),
      };
      renderQueries(state.queryEntries);
      updateQueryStreamMeta();
    } catch (err) {
      console.error("Query-Log Fehler:", err);
    }
  }

  function renderQueries(entries) {
    const tbody = document.getElementById("querylog-tbody");
    if (!entries.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-state">Keine passenden Anfragen im Log.</td></tr>`;
      return;
    }

    const statusLabels = {
      allowed: "Erlaubt",
      blocked: "Blockiert",
      local: "Lokal",
      error: "Fehler",
    };

    tbody.innerHTML = entries
      .map((entry) => {
        let actionBtn = "";
        if (entry.status === "blocked") {
          actionBtn = `
            <button class="btn btn-sm btn-ghost" data-quick="temp15" data-domain="${escapeHtml(entry.domain)}" title="15 Minuten temporär freigeben">&#9201; 15m</button>
            <button class="btn btn-sm btn-success-ghost" data-quick="whitelist" data-domain="${escapeHtml(entry.domain)}">Freigeben</button>`;
        } else if (entry.status === "allowed") {
          actionBtn = `<button class="btn btn-sm btn-danger-ghost" data-quick="blacklist" data-domain="${escapeHtml(entry.domain)}">Blockieren</button>`;
        }

        const grpBadges = (entry.groups || [])
          .map((g) => `<span class="badge badge-type" style="font-size:10px;padding:1px 5px">${escapeHtml(g)}</span>`)
          .join(" ");
        const remoteBadge = entry.remote
          ? `<span class="badge badge-local" style="font-size:10px;padding:1px 5px">Unterwegs</span>`
          : "";

        let clientHtml = `<button type="button" class="btn btn-sm btn-ghost" style="padding:1px 6px" data-inspect-client="${escapeHtml(entry.client_ip)}" title="Geräte-Details öffnen"><span class="mono">${escapeHtml(entry.client_ip)}</span></button> ${remoteBadge} ${grpBadges}`;
        if (entry.client_name || entry.client_mac) {
          const addBtn = !entry.client_name && entry.client_mac
            ? `<button class="btn btn-sm btn-ghost" style="padding:1px 6px;font-size:10.5px" data-quick-device-mac="${escapeHtml(entry.client_mac)}" data-quick-device-ip="${escapeHtml(entry.client_ip)}">+ Gerät</button>`
            : "";
          const inspectKey = entry.client_mac || entry.client_ip || entry.client_name;
          clientHtml = `
            <div class="client-cell">
              ${entry.client_name ? `<span class="client-name-line" data-inspect-client="${escapeHtml(inspectKey)}" style="cursor:pointer" title="Klicken für Geräte-Details">${escapeHtml(entry.client_name)} ${remoteBadge}</span>` : ""}
              <span class="client-sub-line">
                <span data-inspect-client="${escapeHtml(inspectKey)}" style="cursor:pointer" title="Klicken für Geräte-Details">${escapeHtml(entry.client_ip)}</span>
                ${entry.client_mac ? `<span>· ${escapeHtml(entry.client_mac)}</span>` : ""}
                ${grpBadges}
                ${addBtn}
              </span>
            </div>`;
        }

        return `
          <tr>
            <td class="mono col-time">${escapeHtml(formatTime(entry.timestamp))}</td>
            <td class="col-client">${clientHtml}</td>
            <td class="mono col-domain" title="${escapeHtml(entry.domain)}">${escapeHtml(entry.domain)}</td>
            <td class="col-type"><span class="badge badge-type">${escapeHtml(entry.query_type)}</span></td>
            <td class="col-status"><span class="badge badge-${escapeHtml(entry.status)}">${escapeHtml(statusLabels[entry.status] || entry.status)}</span>${entry.cached ? `<span class="badge badge-cache">CACHE</span>` : ""}</td>
            <td class="mono col-answer" title="${escapeHtml(entry.answer || "")}">${escapeHtml(entry.answer || "—")}</td>
            <td class="muted col-reason" title="${escapeHtml(entry.reason || "")}">${escapeHtml(entry.reason || "—")}</td>
            <td class="mono col-dur">${Number(entry.duration_ms || 0).toFixed(1)} ms</td>
            <td class="col-right col-act">${actionBtn}</td>
          </tr>`;
      })
      .join("");
  }

  async function handleQuickDomainAction(e) {
    const devBtn = e.target.closest("[data-quick-device-mac]");
    if (devBtn) {
      const mac = devBtn.dataset.quickDeviceMac;
      const ip = devBtn.dataset.quickDeviceIp;
      switchView("devices");
      switchDevicesSubtab("devices");
      await loadDevicesAndGroups();
      fillDeviceForm(mac, ip);
      return;
    }

    const btn = e.target.closest("[data-quick]");
    if (!btn) return;

    const action = btn.dataset.quick;
    const domain = btn.dataset.domain;
    btn.disabled = true;

    try {
      if (action === "temp15") {
        await api("/api/temp-allows", {
          method: "POST",
          body: JSON.stringify({ domain, duration_minutes: 15, note: "Query-Log Schnellfreigabe" }),
        });
        toast(`${domain} für 15 Minuten temporär freigegeben`, "success");
      } else if (action === "whitelist") {
        await api("/api/whitelist", { method: "POST", body: JSON.stringify({ domain }) });
        toast(`${domain} zur Whitelist hinzugefügt`, "success");
      } else if (action === "blacklist") {
        await api("/api/blacklist", { method: "POST", body: JSON.stringify({ domain }) });
        toast(`${domain} zur Sperrliste hinzugefügt`, "success");
      }
      loadStatus();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  // --- Temporary Allows ---
  async function loadTempAllows() {
    try {
      const [taData, gData, dData] = await Promise.all([
        api("/api/temp-allows"),
        state.groups.length ? Promise.resolve({ groups: state.groups }) : api("/api/groups"),
        state.devices.length ? Promise.resolve({ devices: state.devices }) : api("/api/devices"),
      ]);
      if (gData.groups) state.groups = gData.groups;
      if (dData.devices) state.devices = dData.devices;
      state.tempAllows = taData.temp_allows || [];
      populateTempAllowSelectors();
      renderTempAllows();
    } catch (err) {
      console.error("Temporäre Freigaben konnten nicht geladen werden:", err);
    }
  }

  function populateTempAllowSelectors() {
    const grpSel = document.getElementById("ta-group");
    if (grpSel) {
      const prev = grpSel.value;
      grpSel.innerHTML = `<option value="">Alle Gruppen (global)</option>` +
        state.groups.map((g) => `<option value="${escapeHtml(g.id)}">${escapeHtml(g.name)}</option>`).join("");
      grpSel.value = prev;
    }
    const devSel = document.getElementById("ta-device");
    if (devSel) {
      const prev = devSel.value;
      devSel.innerHTML = `<option value="">Alle Geräte</option>` +
        state.devices.map((d) => `<option value="${escapeHtml(d.mac)}">${escapeHtml(d.name)} (${escapeHtml(d.mac)})</option>`).join("");
      devSel.value = prev;
    }
  }

  function formatRemainingShort(sec) {
    const s = Math.max(0, Number(sec || 0));
    if (s < 60) return `${s}s`;
    const m = Math.ceil(s / 60);
    if (m < 60) return `${m} Min.`;
    const h = Math.floor(m / 60);
    const rm = m % 60;
    return rm > 0 ? `${h} Std. ${rm} Min.` : `${h} Std.`;
  }

  function renderTempAllows() {
    const badge = document.getElementById("temp-allows-count-badge");
    const tbody = document.getElementById("temp-allows-tbody");
    if (!tbody) return;
    if (badge) badge.textContent = `${state.tempAllows.length} aktiv`;
    if (!state.tempAllows.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Keine aktiven temporären Freigaben.</td></tr>`;
      return;
    }
    tbody.innerHTML = state.tempAllows
      .map((ta) => {
        const scopes = [];
        if (ta.group_id) scopes.push(`Gruppe: ${ta.group_name || ta.group_id}`);
        if (ta.device_mac) scopes.push(`Gerät: ${ta.device_name ? `${ta.device_name} (${ta.device_mac})` : ta.device_mac}`);
        if (ta.client_ip) scopes.push(`IP: ${ta.client_ip}`);
        const scopeText = scopes.length ? scopes.join(" · ") : "Global (alle Geräte)";
        const domBadge = ta.domain === "*"
          ? `<span class="badge badge-local">* (Komplett-Freigabe)</span>`
          : `<span class="mono">${escapeHtml(ta.domain)}</span>`;
        return `
          <tr>
            <td>${domBadge}</td>
            <td>${escapeHtml(scopeText)}</td>
            <td class="mono">${escapeHtml(formatTime(ta.expires_at))} <span class="badge badge-allowed">${escapeHtml(formatRemainingShort(ta.remaining_sec))}</span></td>
            <td class="muted">${escapeHtml(ta.note || "—")}</td>
            <td class="col-right">
              <button class="btn btn-sm btn-danger-ghost" data-del-temp-allow="${escapeHtml(ta.id)}">Beenden</button>
            </td>
          </tr>`;
      })
      .join("");
  }

  // --- Whitelist, Blacklist & Regex ---
  async function loadDomains() {
    try {
      const data = await api("/api/domains");
      renderDomainList("whitelist-items", data.whitelist || [], "whitelist");
      renderDomainList("blacklist-items", data.blacklist || [], "blacklist");
      renderRegexList(data.regex_blacklist || []);
      document.getElementById("whitelist-count-badge").textContent = String((data.whitelist || []).length);
      document.getElementById("blacklist-count-badge").textContent = String((data.blacklist || []).length);
      document.getElementById("regex-count-badge").textContent = String((data.regex_blacklist || []).length);
    } catch (err) {
      toast(`Listen konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  function renderRegexList(patterns) {
    const ul = document.getElementById("regex-items");
    if (!patterns.length) {
      ul.innerHTML = `<div class="empty-state">Noch keine Regex-Sperrregeln vorhanden.</div>`;
      return;
    }
    ul.innerHTML = patterns
      .map(
        (p) => `
        <li>
          <span>${escapeHtml(p)}</span>
          <button class="btn btn-sm btn-danger-ghost" data-remove-regex="${escapeHtml(p)}">Entfernen</button>
        </li>`
      )
      .join("");
  }

  function renderDomainList(containerId, domains, listType) {
    const ul = document.getElementById(containerId);
    if (!domains.length) {
      ul.innerHTML = `<div class="empty-state">Noch keine Einträge vorhanden.</div>`;
      return;
    }
    ul.innerHTML = domains
      .map(
        (d) => `
        <li>
          <span>${escapeHtml(d)}</span>
          <button class="btn btn-sm btn-danger-ghost" data-remove-list="${listType}" data-domain="${escapeHtml(d)}">Entfernen</button>
        </li>`
      )
      .join("");
  }

  // --- Local DNS Records & Conditional Forwarding ---
  function resetLocalRecordForm() {
    state.editingLocalRecord = null;
    const form = document.getElementById("add-local-record-form");
    if (form) form.reset();
    const ttlEl = document.getElementById("lr-ttl");
    if (ttlEl) ttlEl.value = "300";
    const scopeEl = document.getElementById("lr-scope");
    if (scopeEl) scopeEl.value = "all";
    const titleEl = document.getElementById("lr-form-title");
    if (titleEl) titleEl.textContent = "Lokalen DNS-Eintrag anlegen";
    const saveBtn = document.getElementById("btn-lr-save");
    if (saveBtn) saveBtn.textContent = "Eintrag speichern";
    const cancelBtn = document.getElementById("btn-lr-cancel");
    if (cancelBtn) cancelBtn.classList.add("hidden");
  }

  function startEditLocalRecord(rec) {
    if (!rec) return;
    const scope = rec.scope || "all";
    state.editingLocalRecord = {
      domain: rec.domain,
      type: rec.type,
      scope,
    };
    document.getElementById("lr-domain").value = rec.domain || "";
    document.getElementById("lr-type").value = rec.type || "A";
    document.getElementById("lr-value").value = rec.value || "";
    const scopeEl = document.getElementById("lr-scope");
    if (scopeEl) scopeEl.value = scope;
    document.getElementById("lr-ttl").value = String(rec.ttl || 300);
    const titleEl = document.getElementById("lr-form-title");
    if (titleEl) titleEl.textContent = `Lokalen DNS-Eintrag bearbeiten (${rec.domain})`;
    const saveBtn = document.getElementById("btn-lr-save");
    if (saveBtn) saveBtn.textContent = "Änderungen speichern";
    const cancelBtn = document.getElementById("btn-lr-cancel");
    if (cancelBtn) cancelBtn.classList.remove("hidden");
    const form = document.getElementById("add-local-record-form");
    if (form) form.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function loadLocalRecords() {
    try {
      const [recData, cfData] = await Promise.all([api("/api/local-records"), api("/api/conditional-forwards")]);
      const records = recData.records || [];
      state.localRecords = records;
      const tbody = document.getElementById("local-records-tbody");
      if (!records.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Noch keine lokalen DNS-Einträge vorhanden.</td></tr>`;
      } else {
        const scopeLabel = (s) => {
          if (s === "lan") return `<span class="badge badge-allowed">Nur LAN</span>`;
          if (s === "remote") return `<span class="badge badge-local">Nur Unterwegs</span>`;
          return `<span class="badge badge-type">Überall</span>`;
        };
        tbody.innerHTML = records
          .map(
            (r) => `
            <tr>
              <td class="mono">${escapeHtml(r.domain)}</td>
              <td><span class="badge badge-type">${escapeHtml(r.type)}</span></td>
              <td class="mono">${escapeHtml(r.value)}</td>
              <td>${scopeLabel(r.scope || "all")}</td>
              <td class="mono">${escapeHtml(r.ttl)}s</td>
              <td class="col-right">
                <button class="btn btn-sm btn-ghost" data-edit-record="${escapeHtml(r.domain)}" data-edit-type="${escapeHtml(r.type)}" data-edit-scope="${escapeHtml(r.scope || "all")}">Bearbeiten</button>
                <button class="btn btn-sm btn-danger-ghost" data-del-record="${escapeHtml(r.domain)}" data-del-type="${escapeHtml(r.type)}" data-del-scope="${escapeHtml(r.scope || "all")}">Löschen</button>
              </td>
            </tr>`
          )
          .join("");
      }

      const forwards = cfData.forwards || [];
      const cfTbody = document.getElementById("cf-tbody");
      if (!forwards.length) {
        cfTbody.innerHTML = `<tr><td colspan="3" class="empty-state">Noch keine Conditional-Forwarding-Regeln definiert.</td></tr>`;
      } else {
        cfTbody.innerHTML = forwards
          .map(
            (cf) => `
            <tr>
              <td class="mono">*.${escapeHtml(cf.domain)}</td>
              <td class="mono">${escapeHtml(cf.server)}</td>
              <td class="col-right">
                <button class="btn btn-sm btn-danger-ghost" data-del-cf="${escapeHtml(cf.domain)}">Löschen</button>
              </td>
            </tr>`
          )
          .join("");
      }
    } catch (err) {
      toast(`Lokale Einträge konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  // --- Reverse Proxy IP Blocklists (IPv64 / Firewall) ---
  async function loadIPBlock() {
    try {
      const data = await api("/api/proxy/ipblock");
      const lists = data.ip_blocklists || [];
      const enabledCount = lists.filter((l) => l.enabled).length;

      document.getElementById("proxy-ipbl-pill-count").textContent = enabledCount > 0 ? `(${enabledCount})` : "";
      document.getElementById("ipbl-enabled").checked = Boolean(data.ip_blocking_enabled);
      document.getElementById("ipbl-allow-private").checked = data.allow_private_ips !== false;
      document.getElementById("ipbl-action").value = data.ip_block_action || "403";
      document.getElementById("ipbl-entry-count").textContent = formatNumber(data.entry_count || 0);
      document.getElementById("ipbl-blocked-total").textContent = formatNumber(data.blocked_total || 0);

      const badge = document.getElementById("ipbl-status-badge");
      if (data.ip_blocking_enabled) {
        badge.className = "badge badge-allowed";
        badge.textContent = `Aktiv (${formatNumber(data.entry_count || 0)} IPs/CIDRs)`;
      } else {
        badge.className = "badge badge-type";
        badge.textContent = "Deaktiviert";
      }

      renderIPBlocklists(lists);
      renderManualIPList("manual-ip-bl-items", data.ip_blacklist || [], "blacklist");
      renderManualIPList("manual-ip-wl-items", data.ip_whitelist || [], "whitelist");
      document.getElementById("ipbl-manual-bl-count").textContent = String((data.ip_blacklist || []).length);
      document.getElementById("ipbl-manual-wl-count").textContent = String((data.ip_whitelist || []).length);
      renderBlockedEvents(data.recent_blocked || []);
    } catch (err) {
      console.error("IP-Blocklisten konnten nicht geladen werden:", err);
    }
  }

  function renderIPBlocklists(lists) {
    const grid = document.getElementById("ipbl-grid");
    if (!lists.length) {
      grid.innerHTML = `<div class="card empty-state">Keine IP-Blocklisten konfiguriert.</div>`;
      return;
    }

    grid.innerHTML = lists
      .map((bl) => {
        const errHtml = bl.last_error ? `<div class="bl-error">Fehler: ${escapeHtml(bl.last_error)}</div>` : "";
        const delBtn = bl.builtin
          ? ""
          : `<button class="btn btn-sm btn-danger-ghost" data-ipbl-action="delete" data-id="${escapeHtml(bl.id)}">Löschen</button>`;
        return `
          <article class="bl-card ${bl.enabled ? "enabled" : ""}">
            <div class="bl-head">
              <div>
                <div class="bl-title">${escapeHtml(bl.name)}</div>
                <span class="bl-cat">${escapeHtml(bl.category || "Custom")}</span>
              </div>
              <label class="card-toggle" title="IP-Blocklist per Klick aktivieren/deaktivieren">
                <input type="checkbox" data-ipbl-action="toggle" data-id="${escapeHtml(bl.id)}" ${bl.enabled ? "checked" : ""}>
                <span class="switch"></span>
              </label>
            </div>
            <p class="bl-desc">${escapeHtml(bl.description || "Benutzerdefinierte IP-Blocklist.")}</p>
            <div class="bl-url" title="${escapeHtml(bl.url)}">${escapeHtml(bl.url)}</div>
            ${errHtml}
            <div class="bl-footer">
              <div class="bl-stats">
                <strong>${formatNumber(bl.entry_count)} IPs / CIDRs</strong>
                <span>Stand: ${escapeHtml(formatDateTime(bl.last_updated))}</span>
              </div>
              <div class="bl-actions">
                <button class="btn btn-sm btn-ghost" data-ipbl-action="refresh" data-id="${escapeHtml(bl.id)}">Aktualisieren</button>
                ${delBtn}
              </div>
            </div>
          </article>`;
      })
      .join("");
  }

  function renderManualIPList(containerId, items, listType) {
    const ul = document.getElementById(containerId);
    if (!items.length) {
      ul.innerHTML = `<div class="empty-state">Noch keine Einträge vorhanden.</div>`;
      return;
    }
    ul.innerHTML = items
      .map(
        (cidr) => `
        <li>
          <span>${escapeHtml(cidr)}</span>
          <button class="btn btn-sm btn-danger-ghost" data-del-manual-ip="${escapeHtml(cidr)}" data-manual-list="${listType}">Entfernen</button>
        </li>`
      )
      .join("");
  }

  function renderBlockedEvents(events) {
    const tbody = document.getElementById("ipbl-events-tbody");
    if (!events.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Noch keine geblockten Zugriffe seit Start.</td></tr>`;
      return;
    }
    tbody.innerHTML = events
      .map(
        (ev) => `
        <tr>
          <td class="mono">${escapeHtml(formatTime(ev.timestamp))}</td>
          <td class="mono">${escapeHtml(ev.client_ip)}</td>
          <td class="mono">${escapeHtml(ev.host || "—")}</td>
          <td class="mono">${escapeHtml(ev.path || "/")}</td>
          <td class="muted">${escapeHtml(ev.source)} (<code>${escapeHtml(ev.rule)}</code>)</td>
          <td class="col-right">
            <button class="btn btn-sm btn-success-ghost" data-allow-ip="${escapeHtml(ev.client_ip)}">Freigeben</button>
          </td>
        </tr>`
      )
      .join("");
  }
  // --- Proxy Attack Guard (Rate-Limit, Auto-Ban / Fail2Ban & GeoIP) ---
  function parseCountryList(raw) {
    return Array.from(
      new Set(
        String(raw || "")
          .toUpperCase()
          .split(/[\s,;]+/)
          .map((s) => s.trim())
          .filter((s) => /^[A-Z]{2}$/.test(s))
      )
    ).sort();
  }

  function syncGeoIPChipHighlights() {
    const selected = new Set(parseCountryList(document.getElementById("guard-geoip-countries").value));
    document.querySelectorAll("#geoip-country-chips [data-geo-cc]").forEach((btn) => {
      const active = selected.has(btn.dataset.geoCc);
      btn.classList.toggle("chip-encrypted", active);
    });
  }

  function renderProxyGuard(data) {
    const f = data.fail2ban || {};
    const g = data.geoip || {};

    document.getElementById("guard-rl-enabled").checked = Boolean(f.rate_limit_enabled);
    document.getElementById("guard-rl-rpm").value = String(f.rate_limit_rpm || 120);
    document.getElementById("guard-ban-enabled").checked = Boolean(f.auto_ban_enabled);
    document.getElementById("guard-ban-threshold").value = String(f.auto_ban_threshold || 10);
    document.getElementById("guard-ban-window").value = String(f.auto_ban_window_sec || 120);
    document.getElementById("guard-ban-duration").value = String(f.auto_ban_duration_min || 30);
    document.getElementById("guard-ban-notify").checked = f.auto_ban_notify !== false;
    document.getElementById("guard-rl-total").textContent = formatNumber(f.rate_limited_total || 0);
    document.getElementById("guard-ban-total").textContent = formatNumber(f.auto_banned_total || 0);

    const fBadge = document.getElementById("guard-f2b-badge");
    if (f.rate_limit_enabled || f.auto_ban_enabled) {
      fBadge.className = "badge badge-allowed";
      const parts = [];
      if (f.rate_limit_enabled) parts.push(`${f.rate_limit_rpm}/Min`);
      if (f.auto_ban_enabled) parts.push("Auto-Ban");
      fBadge.textContent = `Aktiv (${parts.join(" · ")})`;
    } else {
      fBadge.className = "badge badge-type";
      fBadge.textContent = "Deaktiviert";
    }

    const bans = f.active_bans || [];
    const pillBadge = document.getElementById("proxy-bans-pill-count");
    if (pillBadge) {
      pillBadge.textContent = bans.length > 0 ? `(${bans.length} gesperrt)` : "";
    }

    const tbody = document.getElementById("guard-bans-tbody");
    if (!bans.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Derzeit sind keine IPs automatisch gesperrt.</td></tr>`;
    } else {
      tbody.innerHTML = bans
        .map(
          (b) => `
          <tr class="row-blocked">
            <td class="mono">${escapeHtml(b.ip)}</td>
            <td>${escapeHtml(b.reason)}</td>
            <td class="mono">${escapeHtml(b.host || "—")}</td>
            <td class="mono">${formatCountdown(b.remaining_sec)}</td>
            <td class="col-right">
              <button type="button" class="btn btn-sm btn-success-ghost" data-unban-ip="${escapeHtml(b.ip)}">Entsperren</button>
            </td>
          </tr>`
        )
        .join("");
    }

    document.getElementById("guard-geoip-enabled").checked = Boolean(g.enabled);
    document.getElementById("guard-geoip-mode").value = g.mode || "allow";
    document.getElementById("guard-geoip-countries").value = (g.countries || []).join(", ");
    syncGeoIPChipHighlights();

    document.getElementById("guard-geoip-prefixes").textContent = formatNumber(g.prefix_count || 0);
    document.getElementById("guard-geoip-loaded").textContent =
      g.loaded_countries && g.loaded_countries.length ? g.loaded_countries.join(", ") : "noch nicht geladen";
    document.getElementById("guard-geoip-blocked").textContent = formatNumber(g.blocked_total || 0);

    const gBadge = document.getElementById("guard-geoip-badge");
    if (g.enabled) {
      gBadge.className = g.prefix_count > 0 ? "badge badge-allowed" : "badge badge-error";
      gBadge.textContent =
        g.prefix_count > 0
          ? `${g.mode === "block" ? "Sperrt" : "Nur"} ${(g.countries || []).join(", ")}`
          : "Aktiv (Zonen laden!)";
    } else {
      gBadge.className = "badge badge-type";
      gBadge.textContent = "Deaktiviert";
    }
  }

  async function loadProxyGuard() {
    try {
      const data = await api("/api/proxy/guard");
      renderProxyGuard(data);
    } catch (err) {
      console.error("Proxy-Schutz konnte nicht geladen werden:", err);
    }
  }

  // --- System Log ---
  function renderSystemLogs(data) {
    const entries = (data && data.entries) || [];
    const sum = (data && data.summary) || {};

    const totalEl = document.getElementById("syslog-sum-total");
    if (totalEl) totalEl.textContent = `${formatNumber(sum.total || 0)} / ${formatNumber(sum.capacity || 1000)}`;
    const errEl = document.getElementById("syslog-sum-errors");
    if (errEl) errEl.textContent = formatNumber(sum.errors || 0);
    const warnEl = document.getElementById("syslog-sum-warnings");
    if (warnEl) warnEl.textContent = formatNumber(sum.warnings || 0);
    const infoEl = document.getElementById("syslog-sum-info");
    if (infoEl) infoEl.textContent = formatNumber(sum.info || 0);

    const navBadge = document.getElementById("nav-syslog-badge");
    if (navBadge) {
      const errCount = sum.errors || 0;
      navBadge.textContent = String(errCount);
      navBadge.classList.toggle("hidden", errCount <= 0);
    }

    const catSel = document.getElementById("syslog-category");
    if (catSel && Array.isArray(sum.categories)) {
      const cur = state.syslogCategory || "all";
      const opts = [`<option value="all">Alle Bereiche</option>`];
      for (const c of sum.categories) {
        opts.push(`<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`);
      }
      catSel.innerHTML = opts.join("");
      if (cur !== "all" && sum.categories.includes(cur)) {
        catSel.value = cur;
      } else {
        catSel.value = "all";
        state.syslogCategory = "all";
      }
    }

    const tbody = document.getElementById("syslog-tbody");
    if (!tbody) return;
    if (!entries.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Keine passenden System-Log-Einträge gefunden.</td></tr>`;
      return;
    }

    const levelBadge = {
      error: `<span class="badge badge-blocked">FEHLER</span>`,
      warn: `<span class="badge badge-redirect">WARNUNG</span>`,
      info: `<span class="badge badge-allowed">INFO</span>`,
    };

    tbody.innerHTML = entries
      .map(
        (e) => `
        <tr>
          <td class="mono" style="white-space:nowrap">${escapeHtml(formatDateTime(e.timestamp))}</td>
          <td>${levelBadge[e.level] || `<span class="badge badge-type">${escapeHtml(e.level || "info")}</span>`}</td>
          <td><span class="badge badge-type">${escapeHtml(e.category || "system")}</span></td>
          <td class="mono" style="white-space:pre-wrap;word-break:break-word;font-size:12.5px;line-height:1.45">${escapeHtml(e.message || "")}</td>
        </tr>`
      )
      .join("");
  }

  async function loadSystemLogs() {
    try {
      const params = new URLSearchParams({
        limit: "400",
        level: state.syslogLevel || "all",
        category: state.syslogCategory || "all",
        search: state.syslogSearch || "",
      });
      const data = await api(`/api/logs?${params.toString()}`);
      renderSystemLogs(data);
    } catch (err) {
      console.error("System-Log konnte nicht geladen werden:", err);
    }
  }

  // --- Settings ---
  async function loadSettings() {
    try {
      const data = await api("/api/settings");
      document.getElementById("settings-upstreams").value = (data.upstreams || []).join("\n");
      const smartEl = document.getElementById("settings-smart-upstream");
      if (smartEl) smartEl.checked = data.smart_upstream_enabled !== false;
      document.getElementById("settings-blockmode").value = data.block_mode || "null";
      const bpIpEl = document.getElementById("settings-blockpage-ip");
      if (bpIpEl) bpIpEl.value = data.block_page_ip || "";
      const bpUrlEl = document.getElementById("settings-blockpage-url");
      if (bpUrlEl) bpUrlEl.value = data.block_page_url || "";
      document.getElementById("settings-router").value = data.router_addr || "";
      document.getElementById("settings-autoupdate").value = String(data.auto_update_hours ?? 24);
      document.getElementById("settings-cache-max").value = String(data.cache_max_entries || 4096);
      const minTtlEl = document.getElementById("settings-cache-min-ttl");
      if (minTtlEl) minTtlEl.value = String(data.cache_min_ttl_sec || 5);
      const maxTtlEl = document.getElementById("settings-cache-max-ttl");
      if (maxTtlEl) maxTtlEl.value = String(data.cache_max_ttl_sec || 3600);
      document.getElementById("settings-cache-enabled").checked = data.cache_enabled !== false;
      const qlogDaysEl = document.getElementById("settings-qlog-days");
      if (qlogDaysEl) qlogDaysEl.value = String(data.query_log_retention_days ?? 7);
      const prefetchEl = document.getElementById("settings-cache-prefetch");
      if (prefetchEl) prefetchEl.checked = data.cache_prefetch_enabled !== false;
      const staleEl = document.getElementById("settings-cache-stale");
      if (staleEl) staleEl.checked = data.cache_serve_stale_enabled !== false;
      const cnameEl = document.getElementById("settings-cname-cloaking");
      if (cnameEl) cnameEl.checked = data.cname_cloaking_enabled !== false;
      const rebEl = document.getElementById("settings-rebinding");
      if (rebEl) rebEl.checked = Boolean(data.dns_rebinding_protection);
      const rebAllowEl = document.getElementById("settings-rebinding-allow");
      if (rebAllowEl) rebAllowEl.value = (data.dns_rebinding_allowlist || []).join(", ");
      const ffEl = document.getElementById("settings-block-firefox-canary");
      if (ffEl) ffEl.checked = Boolean(data.block_firefox_canary);
      const appleEl = document.getElementById("settings-block-apple-relay");
      if (appleEl) appleEl.checked = Boolean(data.block_apple_private_relay);
      const ddrEl = document.getElementById("settings-block-ddr");
      if (ddrEl) ddrEl.checked = Boolean(data.block_ddr);
      const aclEl = document.getElementById("settings-dns-acl-enabled");
      if (aclEl) aclEl.checked = Boolean(data.dns_acl_enabled);
      const aclCidrsEl = document.getElementById("settings-dns-allowed-cidrs");
      if (aclCidrsEl) aclCidrsEl.value = (data.dns_allowed_cidrs || []).join(", ");

      document.getElementById("info-dns-addr").textContent = data.dns_addr || ":53";
      document.getElementById("info-web-addr").textContent = data.web_addr || ":8080";
      document.getElementById("info-cache-dir").textContent = data.cache_dir || "cache";

      document.getElementById("port-dns-addr").value = data.dns_addr || ":53";
      document.getElementById("port-web-addr").value = data.web_addr || ":8080";
      document.getElementById("port-http-addr").value = data.http_addr || ":80";
      document.getElementById("port-https-addr").value = data.https_addr || ":443";

      const cache = data.cache || {};
      const extraCache = [];
      if (cache.prefetch_count) extraCache.push(`${formatNumber(cache.prefetch_count)} Prefetch`);
      if (cache.stale_hits) extraCache.push(`${formatNumber(cache.stale_hits)} Stale`);
      document.getElementById("info-cache-stats").textContent = cache.enabled
        ? `${formatNumber(cache.entries)} / ${formatNumber(cache.max_entries)} (${Number(cache.hit_ratio || 0).toFixed(1)}% Hits${extraCache.length ? " · " + extraCache.join(" · ") : ""})`
        : "Deaktiviert";

      const port = (data.dns_addr || ":53").split(":").pop();
      const cmd =
        port === "53"
          ? "nslookup doubleclick.net 127.0.0.1"
          : `nslookup -port=${port} doubleclick.net 127.0.0.1`;
      document.getElementById("test-cmd-snippet").textContent = cmd;

      await loadAuthStatus();
      await loadTLS();
      await loadNotify();
      await loadBackups();
      await loadUpdater();
    } catch (err) {
      toast(`Einstellungen konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  // --- Automatic Config Backups with Rotation ---
  function formatFileSize(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(1)} KB`;
  }

  function renderBackups(data) {
    const cfg = data.config || {};
    const snaps = data.snapshots || [];
    const badge = document.getElementById("backup-status-badge");
    if (badge) {
      badge.className = cfg.enabled ? "badge badge-allowed" : "badge badge-type";
      badge.textContent = `${snaps.length} Snapshot(s)`;
    }
    const enEl = document.getElementById("backup-auto-enabled");
    if (enEl) enEl.checked = Boolean(cfg.enabled);
    const intEl = document.getElementById("backup-interval");
    if (intEl) intEl.value = String(cfg.interval_hours || 24);
    const retEl = document.getElementById("backup-retention");
    if (retEl) retEl.value = String(cfg.retention_count || 14);
    const notEl = document.getElementById("backup-notify");
    if (notEl) notEl.checked = Boolean(cfg.notify_on_backup);
    const dirEl = document.getElementById("backup-dir-info");
    if (dirEl) {
      const last = data.last_backup ? ` · Letztes: ${formatDateTime(data.last_backup)}` : "";
      dirEl.textContent = `Ordner: ${data.dir || "cache/backups"}${last}`;
    }

    const tbody = document.getElementById("backup-snapshots-tbody");
    if (!tbody) return;
    if (!snaps.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Noch keine automatischen Snapshots vorhanden.</td></tr>`;
      return;
    }
    tbody.innerHTML = snaps
      .map(
        (s) => `
        <tr>
          <td class="mono">${escapeHtml(s.filename)}</td>
          <td class="mono">${escapeHtml(formatDateTime(s.created_at))}</td>
          <td class="mono">${escapeHtml(formatFileSize(s.size_bytes))}</td>
          <td class="col-right" style="white-space:nowrap">
            <a class="btn btn-sm btn-ghost" href="/api/backups/${encodeURIComponent(s.filename)}/download" download>Download</a>
            <button type="button" class="btn btn-sm btn-primary" data-backup-restore="${escapeHtml(s.filename)}">Wiederherstellen</button>
            <button type="button" class="btn btn-sm btn-danger-ghost" data-backup-delete="${escapeHtml(s.filename)}">Löschen</button>
          </td>
        </tr>`
      )
      .join("");
  }

  async function loadBackups() {
    try {
      const data = await api("/api/backups");
      renderBackups(data);
    } catch (err) {
      console.error("Backups konnten nicht geladen werden:", err);
    }
  }

  // --- GitHub Releases Auto-Updater ---
  function renderUpdater(data) {
    const c = (data && data.config) || {};
    const st = (data && data.status) || {};

    const repoEl = document.getElementById("upd-repo");
    if (repoEl) repoEl.value = c.github_repo || "Niemand2006/local-dns";
    const intEl = document.getElementById("upd-interval");
    if (intEl) intEl.value = String(c.check_interval_hours || 6);
    const tokEl = document.getElementById("upd-token");
    if (tokEl) tokEl.value = "";
    const tokHint = document.getElementById("upd-token-hint");
    if (tokHint) tokHint.textContent = data && data.has_token ? "(gespeichert — leer lassen zum Behalten)" : "";
    const enEl = document.getElementById("upd-enabled");
    if (enEl) enEl.checked = c.enabled !== false;
    const autoEl = document.getElementById("upd-auto-install");
    if (autoEl) autoEl.checked = Boolean(c.auto_install);
    const notEl = document.getElementById("upd-notify");
    if (notEl) notEl.checked = c.notify_on_update !== false;
    const autoPeersEl = document.getElementById("upd-auto-peers");
    if (autoPeersEl) autoPeersEl.checked = Boolean(c.auto_update_peers);

    const navBadge = document.getElementById("nav-update-badge");
    const brandVer = document.querySelector(".brand-ver");
    if (brandVer && st.current_version) {
      brandVer.textContent = st.current_version;
    }
    if (navBadge) {
      if (st.update_available && st.latest_version) {
        navBadge.textContent = st.latest_version;
        navBadge.classList.remove("hidden");
      } else {
        navBadge.classList.add("hidden");
      }
    }

    const badge = document.getElementById("upd-status-badge");
    const box = document.getElementById("upd-status-box");
    const installBtn = document.getElementById("btn-upd-install");
    if (!badge || !box) return;

    box.classList.remove("hidden", "ok", "warn", "err");
    if (installBtn) {
      const canClick = Boolean(st.update_available && st.can_self_update && st.deb_asset_name && st.has_sha256sums && !st.install_pending);
      installBtn.classList.toggle("hidden", !canClick);
      installBtn.textContent = st.latest_version ? `Jetzt auf ${st.latest_version} aktualisieren` : "Jetzt aktualisieren";
    }

    const lastResultLine = st.last_install_err
      ? `<div style="margin-top:6px;color:var(--danger)">Letzter Update-Versuch fehlgeschlagen: ${escapeHtml(st.last_install_err)}</div>`
      : st.last_install_msg
        ? `<div style="margin-top:6px" class="muted">Letztes Update (${escapeHtml(formatDateTime(st.last_install_at))}): ${escapeHtml(st.last_install_msg)}</div>`
        : "";

    const phaseLabels = {
      downloading_sums: "1/5 · Lade SHA256SUMS.txt herunter…",
      downloading_deb: "2/5 · Lade .deb-Paket herunter…",
      verifying_sha256: "3/5 · Prüfe SHA256-Signatur…",
      backing_up: "4/5 · Sichere vorherige Binary für Rollback…",
      installing: "5/5 · Installiere Paket & starte LocalDNS neu…",
      done: "Fertig — Update erfolgreich installiert",
      rolled_back: "Rollback ausgeführt — vorherige Version läuft weiter",
      error: "Fehler beim Update",
    };

    if (st.install_pending) {
      const pLabel = phaseLabels[st.install_phase] || "Warte auf local-dns-updater…";
      badge.className = "badge badge-error";
      badge.textContent = "Update läuft...";
      box.classList.add("warn");
      box.innerHTML = `<strong>Update wird installiert:</strong> ${escapeHtml(pLabel)}<div class="muted" style="margin-top:4px;font-size:12px">${escapeHtml(st.last_install_msg || "local-dns-updater lädt das Paket, prüft SHA256 und startet LocalDNS automatisch neu.")}</div>`;
    } else if (st.last_error) {
      badge.className = "badge badge-blocked";
      badge.textContent = "Prüf-Fehler";
      box.classList.add("err");
      box.innerHTML = `<strong>Aktuell: ${escapeHtml(st.current_version || "")}</strong> · Fehler: ${escapeHtml(st.last_error)}${lastResultLine}`;
    } else if (st.update_available) {
      badge.className = "badge badge-allowed";
      badge.textContent = `Neu: ${st.latest_version}`;
      box.classList.add("warn");
      const linkHtml = st.release_url
        ? ` · <a href="${escapeHtml(st.release_url)}" target="_blank" rel="noopener">Release auf GitHub öffnen</a>`
        : "";
      const notesHtml = st.release_notes
        ? `<details style="margin-top:6px"><summary style="cursor:pointer;font-size:12px">Release-Notes anzeigen</summary><pre class="mono" style="margin:6px 0 0;white-space:pre-wrap;font-size:11.5px">${escapeHtml(st.release_notes.slice(0, 1500))}</pre></details>`
        : "";
      const hostHint = !st.can_self_update
        ? `<div style="margin-top:4px" class="muted">Hinweis: 1-Klick-Installation ist auf Linux-Systemen mit <code>.deb</code>-Paket &amp; <code>systemd</code> aktiv.</div>`
        : "";
      box.innerHTML = `<strong>Update verfügbar: ${escapeHtml(st.latest_version)}</strong> (installiert: ${escapeHtml(st.current_version || "")}${linkHtml})${hostHint}${notesHtml}${lastResultLine}`;
    } else if (st.last_checked) {
      badge.className = "badge badge-allowed";
      badge.textContent = `Aktuell (${st.current_version || ""})`;
      box.classList.add("ok");
      box.innerHTML = `<strong>LocalDNS ${escapeHtml(st.current_version || "")} ist aktuell</strong> (zuletzt geprüft ${escapeHtml(formatDateTime(st.last_checked))}).${lastResultLine}`;
    } else {
      badge.className = "badge badge-type";
      badge.textContent = st.current_version || "Bereit";
      box.classList.add("hidden");
    }
  }

  async function loadUpdater() {
    try {
      const data = await api("/api/updater");
      renderUpdater(data);
    } catch (_) {
      // ignore on unauthenticated or older backend
    }
  }

  // --- Push Notifications ---
  function updateNotifyFieldVisibility() {
    const p = document.getElementById("notify-provider").value;
    document.getElementById("notify-ntfy-url-field").classList.toggle("hidden", p !== "ntfy");
    document.getElementById("notify-ntfy-token-field").classList.toggle("hidden", p !== "ntfy");
    document.getElementById("notify-tg-chat-field").classList.toggle("hidden", p !== "telegram");
    document.getElementById("notify-tg-token-field").classList.toggle("hidden", p !== "telegram");
    document.getElementById("notify-discord-field").classList.toggle("hidden", p !== "discord");
    document.getElementById("notify-wh-url-field").classList.toggle("hidden", p !== "webhook");
    document.getElementById("notify-wh-token-field").classList.toggle("hidden", p !== "webhook");
  }

  function renderNotifyHistory(items) {
    const tbody = document.getElementById("notify-history-tbody");
    if (!items || !items.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Noch keine Benachrichtigungen versendet.</td></tr>`;
      return;
    }
    tbody.innerHTML = items
      .map(
        (rec) => `
        <tr>
          <td class="mono">${escapeHtml(formatTime(rec.timestamp))}</td>
          <td><span class="badge badge-type">${escapeHtml(rec.provider)}</span></td>
          <td>
            <div class="client-cell">
              <span class="client-name-line">${escapeHtml(rec.title)}</span>
              <span class="muted">${escapeHtml(rec.body)}</span>
            </div>
          </td>
          <td>${
            rec.success
              ? `<span class="badge badge-allowed">Gesendet</span>`
              : `<span class="badge badge-blocked" title="${escapeHtml(rec.error || "")}">Fehler</span>`
          }</td>
        </tr>`
      )
      .join("");
  }

  async function loadNotify() {
    try {
      const data = await api("/api/notify");
      const c = data.config || {};
      document.getElementById("notify-enabled").checked = Boolean(c.enabled);
      document.getElementById("notify-provider").value = c.provider || "ntfy";
      document.getElementById("notify-ntfy-url").value = c.ntfy_url || "";
      document.getElementById("notify-ntfy-token").value = "";
      document.getElementById("notify-ntfy-token-hint").textContent = data.has_ntfy_token ? "(gespeichert)" : "";
      document.getElementById("notify-tg-chat").value = c.telegram_chat_id || "";
      document.getElementById("notify-tg-token").value = "";
      document.getElementById("notify-tg-token-hint").textContent = data.has_telegram_token ? "(gespeichert)" : "";
      document.getElementById("notify-discord-url").value = "";
      document.getElementById("notify-discord-hint").textContent = data.has_discord_webhook ? "(gespeichert)" : "";
      document.getElementById("notify-wh-url").value = c.webhook_url || "";
      document.getElementById("notify-wh-token").value = "";
      document.getElementById("notify-wh-token-hint").textContent = data.has_webhook_token ? "(gespeichert)" : "";
      document.getElementById("notify-on-down").checked = c.on_backend_down !== false;
      document.getElementById("notify-on-up").checked = c.on_backend_up !== false;
      document.getElementById("notify-on-tls").checked = c.on_tls_event !== false;
      const rebNotEl = document.getElementById("notify-on-rebinding");
      if (rebNotEl) rebNotEl.checked = c.on_dns_rebinding !== false;
      const syncNotEl = document.getElementById("notify-on-sync-error");
      if (syncNotEl) syncNotEl.checked = c.on_sync_error !== false;

      const badge = document.getElementById("notify-status-badge");
      if (c.enabled) {
        badge.className = "badge badge-allowed";
        badge.textContent = `Aktiv (${(c.provider || "ntfy").toUpperCase()})`;
      } else {
        badge.className = "badge badge-type";
        badge.textContent = "Deaktiviert";
      }

      updateNotifyFieldVisibility();
      renderNotifyHistory(data.history || []);
    } catch (err) {
      console.error("Benachrichtigungen konnten nicht geladen werden:", err);
    }
  }

  // --- Webinterface HTTP / HTTPS & ACME Defaults ---
  function updateTLSFieldVisibility() {
    const protoEl = document.getElementById("tls-protocol");
    const isHTTPS = protoEl && protoEl.value !== "http";
    const certField = document.getElementById("tls-cert-select-field");
    const domField = document.getElementById("tls-domain-field");
    if (certField) certField.classList.toggle("hidden", !isHTTPS);
    if (domField) domField.classList.toggle("hidden", !isHTTPS);
  }

  function updateACMEDefaultsVisibility() {
    const provEl = document.getElementById("acme-dns-provider");
    const whEl = document.getElementById("acme-dns-webhook-field");
    if (!provEl || !whEl) return;
    whEl.classList.toggle("hidden", provEl.value !== "webhook");
  }

  function renderTLSStatus(data) {
    const badge = document.getElementById("tls-status-badge");
    const box = document.getElementById("tls-status-box");
    const st = data.status || {};
    const running = Boolean(data.https_running);
    const httpsErr = data.https_error || "";

    box.classList.remove("hidden", "ok", "warn", "err");

    if (!st.enabled) {
      badge.className = "badge badge-type";
      badge.textContent = "Nur HTTP";
      box.classList.add("hidden");
      return;
    }

    const lines = [];
    if (httpsErr) {
      badge.className = "badge badge-blocked";
      badge.textContent = "Port-Fehler";
      box.classList.add("err");
      lines.push(`<strong>HTTPS-Listener Fehler:</strong> ${escapeHtml(httpsErr)}`);
    } else if (running && st.has_cert) {
      badge.className = "badge badge-allowed";
      badge.textContent = `HTTPS aktiv (${st.days_left} Tage gültig)`;
      box.classList.add("ok");
      lines.push(`<strong>HTTPS aktiv</strong> auf <code>${escapeHtml(st.https_addr)}</code>`);
      lines.push(
        `Aktives Zertifikat: <code>${escapeHtml(st.subject || st.domain)}</code> · Aussteller: ${escapeHtml(st.issuer || "—")} · Gültig bis: ${escapeHtml(formatDateTime(st.not_after))} (${st.days_left} Tage)`
      );
    } else if (running) {
      badge.className = "badge badge-error";
      badge.textContent = "HTTPS aktiv (kein Zertifikat)";
      box.classList.add("warn");
      lines.push(`<strong>HTTPS-Listener aktiv</strong> auf <code>${escapeHtml(st.https_addr)}</code> — noch kein aktives Zertifikat vorhanden.`);
      lines.push(`Wechsle zum Menüpunkt <strong>Zertifikate</strong>, lege ein Zertifikat an und klicke auf <strong>„Anfordern“</strong>.`);
    } else {
      badge.className = "badge badge-error";
      badge.textContent = "Nicht gestartet";
      box.classList.add("warn");
      lines.push("HTTPS ist aktiviert, aber noch nicht gestartet.");
    }

    if (st.last_error) {
      box.classList.remove("ok", "warn");
      box.classList.add("err");
      lines.push(`<strong>Letzter Zertifikats-Fehler:</strong> ${escapeHtml(st.last_error)}`);
    }

    box.innerHTML = lines.map((l) => `<div>${l}</div>`).join("");
  }

  async function loadTLS() {
    try {
      const data = await api("/api/tls");
      const c = data.config || {};
      if (Array.isArray(data.certificates)) {
        populateCertDropdowns(data.certificates);
      }

      const protoEl = document.getElementById("tls-protocol");
      if (protoEl) {
        if (!c.enabled) {
          protoEl.value = "http";
        } else if (c.redirect_http === false) {
          protoEl.value = "https_no_redirect";
        } else {
          protoEl.value = "https";
        }
      }
      const defSel = document.getElementById("tls-default-cert-id");
      if (defSel && c.default_cert_id) {
        defSel.value = c.default_cert_id;
      }
      const domEl = document.getElementById("tls-domain");
      if (domEl) domEl.value = c.domain || "";

      // Populate ACME & DNS-01 defaults form in the Certificates view
      const acmeProv = document.getElementById("acme-dns-provider");
      if (acmeProv) acmeProv.value = c.dns_provider || "hetzner-cloud";
      const acmeTok = document.getElementById("acme-dns-token");
      if (acmeTok) acmeTok.value = "";
      const acmeHint = document.getElementById("acme-token-hint");
      if (acmeHint) acmeHint.textContent = data.has_dns_token ? "(bereits gespeichert)" : "";
      const acmeWh = document.getElementById("acme-dns-webhook");
      if (acmeWh) acmeWh.value = c.dns_webhook_url || "";
      const acmeEmail = document.getElementById("acme-email");
      if (acmeEmail) acmeEmail.value = c.email || "";
      const acmeDir = document.getElementById("acme-certdir");
      if (acmeDir) acmeDir.value = c.cert_dir || "certs";

      updateTLSFieldVisibility();
      updateACMEDefaultsVisibility();
      renderTLSStatus(data);
    } catch (err) {
      console.error("TLS-Status konnte nicht geladen werden:", err);
    }
  }

  // --- Unified Certificate Manager ---
  function getCertLabel(certId) {
    const list = state.certOptions && state.certOptions.length ? state.certOptions : state.managedCerts || [];
    if (!certId) {
      const def = list.find((c) => c.is_default) || list[0];
      return def ? `${def.name} (Standard)` : "Standard-Zertifikat";
    }
    const found = list.find((c) => c.id === certId);
    return found ? found.name : certId;
  }

  function populateCertDropdowns(certs) {
    const list = Array.isArray(certs) ? certs : [];
    state.certOptions = list;
    const navBadge = document.getElementById("nav-certs-badge");
    if (navBadge) navBadge.textContent = String(list.length);

    const defCert = list.find((c) => c.is_default) || list[0];
    const deployDefaultLabel = defCert ? `Standard-Zertifikat (${defCert.name})` : "Standard-Zertifikat";

    const updateSelect = (elId, defaultLabel, includeEmpty = true) => {
      const sel = document.getElementById(elId);
      if (!sel) return;
      const prev = sel.value;
      const opts = [];
      if (includeEmpty || list.length === 0) {
        opts.push(`<option value="">${escapeHtml(defaultLabel)}</option>`);
      }
      for (const c of list) {
        const domPreview = (c.domains || []).slice(0, 2).join(", ");
        const statusHint = c.has_cert ? ` (${c.days_left} Tage)` : " (noch nicht ausgestellt)";
        const defHint = c.is_default ? " ★" : "";
        const label = `${c.name}${defHint}${domPreview ? " — " + domPreview : ""}${statusHint}`;
        opts.push(`<option value="${escapeHtml(c.id)}">${escapeHtml(label)}</option>`);
      }
      sel.innerHTML = opts.join("");
      if (prev && list.some((c) => c.id === prev)) {
        sel.value = prev;
      } else if (!includeEmpty && defCert) {
        sel.value = defCert.id;
      }
    };

    updateSelect("deploy-cert-id", deployDefaultLabel, true);
    updateSelect("tls-default-cert-id", "Noch kein Zertifikat unter „Zertifikate“ angelegt", false);
  }

  function updateManagedCertFieldVisibility() {
    const modeEl = document.getElementById("mc-mode");
    if (!modeEl) return;
    const mode = modeEl.value;
    const provider = document.getElementById("mc-dns-provider").value;
    const isDNS01 = mode === "dns01";
    const isManual = mode === "manual";

    document.getElementById("mc-dns-provider-field").classList.toggle("hidden", !isDNS01);
    document.getElementById("mc-dns-token-field").classList.toggle("hidden", !isDNS01);
    document.getElementById("mc-dns-webhook-field").classList.toggle("hidden", !(isDNS01 && provider === "webhook"));
    document.getElementById("mc-certfile-field").classList.toggle("hidden", !isManual);
    document.getElementById("mc-keyfile-field").classList.toggle("hidden", !isManual);
    document.getElementById("mc-email-field").classList.toggle("hidden", isManual);
    document.getElementById("mc-autorenew-wrap").classList.toggle("hidden", isManual);
    document.getElementById("mc-staging-wrap").classList.toggle("hidden", isManual);
  }

  function renderManagedCerts(data) {
    const certs = (data && data.certificates) || [];
    state.managedCerts = certs;
    populateCertDropdowns(certs);

    const countBadge = document.getElementById("managed-certs-count");
    if (countBadge) {
      countBadge.textContent = `${certs.length} ${certs.length === 1 ? "Zertifikat" : "Zertifikate"}`;
      countBadge.className = certs.length ? "badge badge-allowed" : "badge badge-type";
    }

    const hintEl = document.getElementById("mc-global-hint");
    if (hintEl && data) {
      if (data.global_dns_provider && data.has_global_dns_token) {
        hintEl.textContent = `Globaler DNS-01-Anbieter (${data.global_dns_provider}) & Token sind oben hinterlegt und werden automatisch wiederverwendet.`;
      } else {
        hintEl.textContent = "Tipp: Nach dem Speichern direkt auf „Anfordern“ klicken, um das Zertifikat sofort auszustellen.";
      }
    }

    const tbody = document.getElementById("managed-certs-tbody");
    if (!tbody) return;
    if (!certs.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Noch keine Zertifikate angelegt. Unten dein erstes Zertifikat konfigurieren und anfordern.</td></tr>`;
      return;
    }

    const modeLabels = {
      dns01: `<span class="badge badge-local">DNS-01</span>`,
      http01: `<span class="badge badge-redirect">HTTP-01</span>`,
      manual: `<span class="badge badge-type">PEM</span>`,
    };

    tbody.innerHTML = certs
      .map((mc) => {
        const modeBadge = modeLabels[mc.mode] || `<span class="badge badge-type">${escapeHtml(mc.mode)}</span>`;
        const badges = [];
        if (mc.is_default) {
          badges.push(`<span class="badge badge-allowed" title="Fallback- / Standard-Zertifikat">★ Standard</span>`);
        }
        badges.push(modeBadge);
        if (mc.mode !== "manual" && mc.auto_renew) {
          badges.push(`<span class="badge badge-allowed" title="Wird automatisch erneuert bei ≤ 30 Tagen Restlaufzeit">Auto-Renew</span>`);
        }
        if (mc.staging) {
          badges.push(`<span class="badge badge-redirect">Staging</span>`);
        }
        if (mc.mode === "dns01" && mc.dns_provider) {
          badges.push(`<span class="badge badge-type">${escapeHtml(mc.dns_provider)}</span>`);
        }

        const domList = (mc.domains || []).map((d) => `<code>${escapeHtml(d)}</code>`).join(" ");

        let statusHtml = `<span class="badge badge-type">Noch nicht ausgestellt</span>`;
        if (mc.has_cert) {
          const daysClass = mc.days_left <= 14 ? "badge-blocked" : mc.days_left <= 30 ? "badge-redirect" : "badge-allowed";
          const errLine = mc.last_error
            ? `<span class="muted" style="color:var(--danger,#f43f5e);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(mc.last_error)}">⚠ ${escapeHtml(mc.last_error)}</span>`
            : "";
          statusHtml = `<div class="client-cell">
            <span class="badge ${daysClass}">Aktiv · ${mc.days_left} Tage</span>
            <span class="muted">${escapeHtml(mc.issuer || "Zertifikat")} · bis ${escapeHtml(formatDateTime(mc.not_after))}</span>
            ${errLine}
          </div>`;
        } else if (mc.last_error) {
          statusHtml = `<div class="client-cell">
            <span class="badge badge-blocked" title="${escapeHtml(mc.last_error)}">Fehler</span>
            <span class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(mc.last_error)}">${escapeHtml(mc.last_error)}</span>
          </div>`;
        }

        return `
          <tr>
            <td>
              <div class="client-cell">
                <span class="client-name-line">${escapeHtml(mc.name)}</span>
                <div class="tag-list" style="margin-top:4px">${badges.join("")}</div>
              </div>
            </td>
            <td class="mono" style="line-height:1.6">${domList || "—"}</td>
            <td>${statusHtml}</td>
            <td class="col-right" style="white-space:nowrap">
              <button type="button" class="btn btn-sm btn-primary" data-mc-obtain="${escapeHtml(mc.id)}">${mc.has_cert ? "Erneuern / Prüfen" : "Anfordern"}</button>
              ${!mc.is_default && certs.length > 1 ? `<button type="button" class="btn btn-sm btn-ghost" data-mc-default="${escapeHtml(mc.id)}" title="Als Standard-/Fallback-Zertifikat festlegen">Als Standard</button>` : ""}
              <button type="button" class="btn btn-sm btn-ghost" data-mc-edit="${escapeHtml(mc.id)}">Bearbeiten</button>
              <button type="button" class="btn btn-sm btn-danger-ghost" data-mc-del="${escapeHtml(mc.id)}">Löschen</button>
            </td>
          </tr>`;
      })
      .join("");
  }

  async function loadManagedCerts() {
    try {
      const data = await api("/api/tls/certificates");
      renderManagedCerts(data);
    } catch (err) {
      console.error("Zusätzliche Zertifikate konnten nicht geladen werden:", err);
    }
  }

  function fillManagedCertForm(mc) {
    document.getElementById("mc-id").value = mc.id || "";
    document.getElementById("mc-name").value = mc.name || "";
    document.getElementById("mc-mode").value = mc.mode || "dns01";
    document.getElementById("mc-domains").value = (mc.domains || []).join("\n");
    document.getElementById("mc-dns-provider").value = mc.dns_provider || "";
    document.getElementById("mc-dns-token").value = "";
    document.getElementById("mc-token-hint").textContent = mc.has_dns_token ? "(eigener Token gespeichert — leer lassen zum Behalten)" : "";
    document.getElementById("mc-dns-webhook").value = mc.dns_webhook_url || "";
    document.getElementById("mc-certfile").value = mc.cert_file || "";
    document.getElementById("mc-keyfile").value = mc.key_file || "";
    document.getElementById("mc-email").value = mc.email || "";
    document.getElementById("mc-auto-renew").checked = mc.auto_renew !== false;
    document.getElementById("mc-staging").checked = Boolean(mc.staging);
    document.getElementById("mc-form-title").textContent = `Zertifikat bearbeiten (${mc.name})`;
    document.getElementById("btn-mc-cancel").classList.remove("hidden");
    updateManagedCertFieldVisibility();
    document.getElementById("mc-name").focus();
  }

  function resetManagedCertForm() {
    document.getElementById("managed-cert-form").reset();
    document.getElementById("mc-id").value = "";
    document.getElementById("mc-mode").value = "dns01";
    document.getElementById("mc-dns-provider").value = "";
    document.getElementById("mc-token-hint").textContent = "";
    document.getElementById("mc-auto-renew").checked = true;
    document.getElementById("mc-staging").checked = false;
    document.getElementById("mc-form-title").textContent = "Neues Zertifikat anlegen";
    document.getElementById("btn-mc-cancel").classList.add("hidden");
    updateManagedCertFieldVisibility();
  }

  // --- 1-Click Certificate Deployment (FRITZ!Box, OPNsense, UniFi, Synology, Proxmox, TrueNAS & Webhook) ---
  function updateDeployTypeUI() {
    const type = document.getElementById("deploy-type").value;
    const isOPNsense = type === "opnsense";
    const isUniFi = type === "unifi";
    const isSyno = type === "synology";
    const isProxmox = type === "proxmox";
    const isTrueNAS = type === "truenas";
    const isWebhook = type === "webhook";

    document.getElementById("deploy-proxmox-node-field").classList.toggle("hidden", !isProxmox);
    document.getElementById("deploy-syno-desc-field").classList.toggle("hidden", !(isSyno || isTrueNAS || isOPNsense || isUniFi));
    document.getElementById("deploy-syno-default-field").classList.toggle("hidden", !(isSyno || isTrueNAS || isOPNsense || isUniFi));

    const nameIn = document.getElementById("deploy-name");
    const urlIn = document.getElementById("deploy-url");
    const urlLbl = document.getElementById("deploy-url-label");
    const userIn = document.getElementById("deploy-username");
    const pwdIn = document.getElementById("deploy-password");
    const userHint = document.getElementById("deploy-user-hint");
    const tip = document.getElementById("deploy-type-tip");
    const descLbl = document.getElementById("deploy-cert-desc-label");
    const descIn = document.getElementById("deploy-cert-desc");
    const defLbl = document.getElementById("deploy-set-default-label");
    const defCb = document.getElementById("deploy-set-default");
    const isNew = !document.getElementById("deploy-id").value;

    if (urlLbl) urlLbl.textContent = isUniFi ? "Cloud Key IP / SSH-Adresse" : "Adresse (URL im Heimnetz)";
    if (descIn) descIn.placeholder = "z. B. LocalDNS (aktualisiert gleichnamiges Zertifikat direkt)";

    if (isOPNsense) {
      nameIn.placeholder = "z. B. OPNsense Firewall";
      urlIn.placeholder = "https://192.168.1.1";
      userIn.placeholder = "OPNsense API-Key";
      pwdIn.placeholder = "OPNsense API-Secret";
      userHint.textContent = "(OPNsense API-Key aus System → Zugang → Benutzer)";
      descLbl.textContent = "Zertifikats-Beschreibung in OPNsense (In-Place-Update)";
      defLbl.textContent = "Caddy auf OPNsense nach Deploy automatisch neu laden";
      tip.textContent = "Tipp: Dem OPNsense-API-Benutzer Rechte für „System: Trust: Zertifikate“ (und für den automatischen Caddy-Reload zusätzlich „Services: Caddy“) geben. Vorhandene Zertifikate mit gleicher Beschreibung werden In-Place ersetzt und Caddy sofort neu geladen.";
    } else if (isUniFi) {
      nameIn.placeholder = "z. B. UniFi Cloud Key Gen2+";
      urlIn.placeholder = "192.168.1.5 oder ssh://192.168.1.5:22";
      userIn.placeholder = "root (Standard)";
      pwdIn.placeholder = "UniFi SSH-Passwort oder SSH Private Key";
      userHint.textContent = "(Standard: root — SSH in UniFi OS Konsolen-Einstellungen aktivieren)";
      descLbl.textContent = "SSH-Host-Key-Fingerprint (optional, z. B. SHA256:...)";
      if (descIn) descIn.placeholder = "optional — leer lassen bei LAN-Vertrauen, sonst SHA256:...";
      defLbl.textContent = "Zertifikatsdateien per chattr +i vor UniFi-OS-Reset schützen (optional)";
      if (isNew && defCb) defCb.checked = false;
      tip.textContent = "Tipp: In UniFi OS unter Konsolen-Einstellungen → SSH aktivieren und Passwort (oder SSH-Key) eintragen. Erkennt automatisch UniFi OS 3.x/4.x (activeCertId & unifi-core.crt) sowie Cloud Key Gen1 und lädt unifi-core ohne Neustart der Konsole neu.";
    } else if (isSyno) {
      nameIn.placeholder = "z. B. Synology DS920+";
      urlIn.placeholder = "https://192.168.178.20:5001 oder http://nas.local:5000";
      userIn.placeholder = "z. B. cert-admin";
      pwdIn.placeholder = "Admin-Passwort";
      userHint.textContent = "(DSM Admin-Konto ohne 2FA)";
      descLbl.textContent = "Zertifikats-Bezeichnung in DSM (optional)";
      defLbl.textContent = "Als Standard-Zertifikat im Synology DSM setzen";
      tip.textContent = "Tipp: Lokales Synology-Admin-Konto ohne 2FA verwenden. Bestehende Zertifikate mit gleicher Beschreibung werden nahtlos ersetzt (In-Place).";
    } else if (isProxmox) {
      nameIn.placeholder = "z. B. Proxmox Node pve";
      urlIn.placeholder = "https://192.168.178.30:8006";
      userIn.placeholder = "z. B. root@pam!localdns (API-Token) oder root@pam";
      pwdIn.placeholder = "API-Token-Secret (UUID) oder Passwort";
      userHint.textContent = "(API-Token user@pam!tokenid oder root@pam)";
      tip.textContent = "Tipp: Am besten einen Proxmox API-Token ohne Privilege-Separation anlegen (Format: root@pam!localdns + Token-Secret). pveproxy startet automatisch neu.";
    } else if (isTrueNAS) {
      nameIn.placeholder = "z. B. TrueNAS SCALE";
      urlIn.placeholder = "https://192.168.178.40";
      userIn.placeholder = "Leer lassen für API-Key (empfohlen) oder Admin-Name";
      pwdIn.placeholder = "TrueNAS API-Key (Bearer) oder Passwort";
      userHint.textContent = "(leer = API-Key als Bearer-Token)";
      descLbl.textContent = "Zertifikats-Präfix in TrueNAS (optional)";
      defLbl.textContent = "Direkt als TrueNAS Web-UI-Zertifikat aktivieren";
      tip.textContent = "Tipp: In TrueNAS unter Benutzer-Menü → API Keys einen Key erzeugen, Benutzername leer lassen und API-Key im Passwort-Feld eintragen.";
    } else if (isWebhook) {
      nameIn.placeholder = "z. B. Unraid / OPNsense Webhook";
      urlIn.placeholder = "https://192.168.178.50:9000/deploy-cert";
      userIn.placeholder = "Optional (für HTTP Basic Auth)";
      pwdIn.placeholder = "Optional (Bearer-Token oder Basic-Passwort)";
      userHint.textContent = "(optional — leer + Passwort = Bearer-Token)";
      tip.textContent = "Tipp: Sendet JSON-POST mit subject, not_after, cert_pem, inter_cert_pem, fullchain_pem, key_pem & combined_pem.";
    } else {
      nameIn.placeholder = "z. B. Meine FRITZ!Box 7590";
      urlIn.placeholder = "https://fritz.box oder http://192.168.178.1";
      userIn.placeholder = "z. B. fritz1234 oder admin";
      pwdIn.placeholder = "FRITZ!Box-Passwort";
      userHint.textContent = "(FRITZ!Box-Benutzer mit Einstellungs-Recht)";
      tip.textContent = "Tipp: Bei der FRITZ!Box muss der Benutzer unter System → FRITZ!Box-Benutzer die Berechtigung „FRITZ!Box-Einstellungen“ besitzen.";
    }
  }

  function renderDeployTargets(data) {
    const targets = data.targets || [];
    state.deployTargets = targets;
    state.deployHasCert = Boolean(data.has_cert);
    if (Array.isArray(data.certificates)) {
      populateCertDropdowns(data.certificates);
    }

    const badge = document.getElementById("deploy-cert-badge");
    if (badge) {
      if (data.has_cert) {
        badge.className = "badge badge-allowed";
        badge.textContent = `Bereit: ${data.subject || "Zertifikat"} (${data.days_left} Tage)`;
      } else {
        badge.className = "badge badge-error";
        badge.textContent = "Noch kein Zertifikat aktiv";
      }
    }

    const tbody = document.getElementById("deploy-targets-tbody");
    if (!targets.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Noch keine Zielgeräte angelegt. Unten FRITZ!Box, Synology, Proxmox, TrueNAS oder Webhook hinzufügen.</td></tr>`;
      return;
    }

    const typeBadges = {
      fritzbox: `<span class="badge badge-redirect">FRITZ!Box</span>`,
      opnsense: `<span class="badge badge-allowed">OPNsense</span>`,
      unifi: `<span class="badge badge-cache">UniFi Cloud Key</span>`,
      synology: `<span class="badge badge-local">Synology NAS</span>`,
      proxmox: `<span class="badge badge-error">Proxmox VE</span>`,
      truenas: `<span class="badge badge-allowed">TrueNAS</span>`,
      webhook: `<span class="badge badge-type">Webhook</span>`,
    };

    tbody.innerHTML = targets
      .map((t) => {
        const typeBadge = typeBadges[t.type] || `<span class="badge badge-type">${escapeHtml(t.type)}</span>`;

        const opts = [];
        if (t.cert_id) {
          opts.push(`<span class="badge badge-local" title="Zugeordnetes Zertifikat">Cert: ${escapeHtml(getCertLabel(t.cert_id))}</span>`);
        } else if ((state.certOptions || []).length > 0) {
          opts.push(`<span class="badge badge-type" title="Zugeordnetes Zertifikat">${escapeHtml(getCertLabel(""))}</span>`);
        }
        if (t.type === "proxmox" && t.node_name) {
          opts.push(`<span class="badge badge-type">Node: ${escapeHtml(t.node_name)}</span>`);
        }
        if ((t.type === "synology" || t.type === "truenas" || t.type === "opnsense") && t.cert_desc) {
          opts.push(`<span class="badge badge-type" title="Zertifikats-Bezeichnung">${escapeHtml(t.cert_desc)}</span>`);
        }
        if ((t.type === "synology" || t.type === "truenas") && t.set_as_default) {
          opts.push(`<span class="badge badge-type">Standard</span>`);
        }
        if (t.type === "opnsense" && t.set_as_default) {
          opts.push(`<span class="badge badge-local">Caddy Auto-Reload</span>`);
        }
        if (t.type === "unifi" && t.cert_desc && t.cert_desc.startsWith("SHA256:")) {
          opts.push(`<span class="badge badge-type" title="Gepinnter SSH-Host-Key">SSH-Pin</span>`);
        }
        if (t.type === "unifi" && t.set_as_default) {
          opts.push(`<span class="badge badge-type">chattr +i</span>`);
        }
        if (t.auto_deploy) {
          opts.push(`<span class="badge badge-allowed">Auto-Deploy</span>`);
        }

        let statusHtml = `<span class="muted">Noch nicht eingespielt</span>`;
        if (t.last_error) {
          statusHtml = `<div class="client-cell">
            <span class="badge badge-blocked" title="${escapeHtml(t.last_error)}">Fehler</span>
            <span class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(t.last_error)}">${escapeHtml(t.last_error)}</span>
          </div>`;
        } else if (t.last_deployed) {
          statusHtml = `<div class="client-cell">
            <span class="badge badge-allowed">Eingespielt</span>
            <span class="muted">${escapeHtml(formatDateTime(t.last_deployed))}</span>
          </div>`;
        }

        return `
          <tr>
            <td>
              <div class="client-cell">
                <span class="client-name-line">${escapeHtml(t.name)}</span>
                <div style="margin-top:3px">${typeBadge}</div>
              </div>
            </td>
            <td class="mono">${escapeHtml(t.url)}</td>
            <td><div class="tag-list">${opts.join("") || `<span class="muted">—</span>`}</div></td>
            <td>${statusHtml}</td>
            <td class="col-right" style="white-space:nowrap">
              <button type="button" class="btn btn-sm btn-primary" data-deploy-run="${escapeHtml(t.id)}" ${data.has_cert ? "" : 'title="Bitte zuerst oben ein Zertifikat anfordern"'}>Jetzt einspielen</button>
              <button type="button" class="btn btn-sm btn-ghost" data-deploy-edit="${escapeHtml(t.id)}">Bearbeiten</button>
              <button type="button" class="btn btn-sm btn-danger-ghost" data-deploy-del="${escapeHtml(t.id)}">Löschen</button>
            </td>
          </tr>`;
      })
      .join("");
  }

  async function loadDeployTargets() {
    try {
      const data = await api("/api/tls/deploy");
      renderDeployTargets(data);
    } catch (err) {
      console.error("Deploy-Ziele konnten nicht geladen werden:", err);
    }
  }

  function fillDeployTargetForm(t) {
    document.getElementById("deploy-id").value = t.id || "";
    document.getElementById("deploy-type").value = t.type || "fritzbox";
    document.getElementById("deploy-name").value = t.name || "";
    document.getElementById("deploy-url").value = t.url || "";
    const deployCertSel = document.getElementById("deploy-cert-id");
    if (deployCertSel) deployCertSel.value = t.cert_id || "";
    document.getElementById("deploy-username").value = t.username || "";
    document.getElementById("deploy-password").value = "";
    document.getElementById("deploy-pwd-hint").textContent = t.has_password ? "(gespeichert — leer lassen zum Behalten)" : "";
    document.getElementById("deploy-node-name").value = t.node_name || "";
    document.getElementById("deploy-cert-desc").value = t.cert_desc || "";
    document.getElementById("deploy-set-default").checked = Boolean(t.set_as_default);
    document.getElementById("deploy-skip-tls").checked = t.insecure_skip_verify !== false;
    document.getElementById("deploy-auto").checked = Boolean(t.auto_deploy);
    document.getElementById("deploy-form-title").textContent = `Zielgerät bearbeiten (${t.name})`;
    document.getElementById("btn-deploy-cancel").classList.remove("hidden");
    updateDeployTypeUI();
    document.getElementById("deploy-name").focus();
  }

  function resetDeployTargetForm() {
    document.getElementById("deploy-target-form").reset();
    document.getElementById("deploy-id").value = "";
    const deployCertSel = document.getElementById("deploy-cert-id");
    if (deployCertSel) deployCertSel.value = "";
    document.getElementById("deploy-node-name").value = "";
    document.getElementById("deploy-pwd-hint").textContent = "";
    document.getElementById("deploy-skip-tls").checked = true;
    document.getElementById("deploy-auto").checked = true;
    document.getElementById("deploy-set-default").checked = true;
    document.getElementById("deploy-form-title").textContent = "Neues Zielgerät hinzufügen";
    document.getElementById("btn-deploy-cancel").classList.add("hidden");
    updateDeployTypeUI();
  }

  async function clearDNSCache() {
    try {
      await api("/api/cache/clear", { method: "POST" });
      toast("DNS-Cache geleert", "success");
      loadStatus();
      if (state.activeView === "settings") loadSettings();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // --- Remote DNS (Android DoT / DoH + QR-Codes) & Built-in DynDNS ---
  function renderRemoteGroupCheckboxes(selectedIDs = []) {
    const container = document.getElementById("rc-groups-list");
    if (!container) return;
    const selected = new Set(selectedIDs || []);
    if (!state.remoteGroups.length) {
      container.innerHTML = `<span class="muted">Keine Gruppen vorhanden — globale Blocklisten gelten automatisch.</span>`;
      return;
    }
    container.innerHTML = state.remoteGroups
      .map(
        (g) => `
        <label class="group-checkbox-item">
          <input type="checkbox" name="rc-group" value="${escapeHtml(g.id)}" ${selected.has(g.id) ? "checked" : ""}>
          <span>${escapeHtml(g.name)}</span>
        </label>`
      )
      .join("");
  }

  function renderRemoteClients(data) {
    state.remoteClients = data.clients || [];
    state.remoteGroups = data.groups || [];

    const badge = document.getElementById("remote-status-badge");
    const warnBox = document.getElementById("remote-warn-box");
    const dotStatus = data.dot_status || {};
    const dotRunning = Boolean(dotStatus.running);
    const dohOn = Boolean(data.doh_enabled);

    if (badge) {
      if (dotRunning && dohOn) {
        badge.className = "badge badge-allowed";
        badge.textContent = `DoT (${dotStatus.addr}) & DoH aktiv`;
      } else if (dotRunning) {
        badge.className = "badge badge-allowed";
        badge.textContent = `DoT aktiv (${dotStatus.addr})`;
      } else if (dohOn) {
        badge.className = "badge badge-allowed";
        badge.textContent = "DoH aktiv";
      } else {
        badge.className = "badge badge-type";
        badge.textContent = "Deaktiviert";
      }
    }

    const warnings = [];
    if (dotStatus.error) {
      warnings.push(`<strong>DoT-Fehler:</strong> ${escapeHtml(dotStatus.error)}`);
    }
    if ((data.dot_enabled || data.doh_enabled) && !data.has_cert) {
      warnings.push(
        `<strong>Kein HTTPS-Zertifikat vorhanden:</strong> Bitte unter <em>Einstellungen → HTTPS &amp; Let's Encrypt</em> ein gültiges Zertifikat anfordern.`
      );
    } else if (data.dot_enabled && !data.has_wildcard) {
      warnings.push(
        `<strong>Hinweis für Android DoT:</strong> Aktuell ist kein Wildcard-Zertifikat (<code>*.${escapeHtml(
          data.effective_bd || "deinedomain.de"
        )}</code>) aktiv. Android prüft bei <code>&lt;token&gt;.deinedomain.de</code> das Zertifikat streng — bitte unter <em>Einstellungen → HTTPS (DNS-01)</em> das Wildcard hinzufügen.`
      );
    }
    if ((data.dot_enabled || data.doh_enabled) && !data.effective_bd) {
      warnings.push(`<strong>Basis-Domain fehlt:</strong> Bitte unten deine Domain (z. B. <code>meinedomain.de</code>) eintragen.`);
    }

    if (warnBox) {
      if (warnings.length) {
        warnBox.classList.remove("hidden", "ok");
        warnBox.classList.add("err");
        warnBox.innerHTML = warnings.join("<br>");
      } else if (dotRunning || dohOn) {
        warnBox.classList.remove("hidden", "err");
        warnBox.classList.add("ok");
        warnBox.innerHTML = `<strong>Bereit für unterwegs:</strong> Basis-Domain <code>${escapeHtml(
          data.effective_bd
        )}</code>${dotRunning ? ` · DoT lauscht auf <code>${escapeHtml(dotStatus.addr)}</code>` : ""}${
          dohOn ? ` · DoH über <code>${escapeHtml(data.https_addr || ":443")}</code>` : ""
        }`;
      } else {
        warnBox.classList.add("hidden");
      }
    }

    document.getElementById("remote-dot-enabled").checked = Boolean(data.dot_enabled);
    document.getElementById("remote-doh-enabled").checked = Boolean(data.doh_enabled);
    document.getElementById("remote-dot-addr").value = data.dot_addr || ":853";
    document.getElementById("remote-base-domain").value = data.base_domain || "";

    // Keep currently checked groups if user is editing
    const editingId = document.getElementById("rc-id").value;
    if (!editingId) {
      renderRemoteGroupCheckboxes([]);
    }

    const remBadge = document.getElementById("nav-remote-badge");
    if (remBadge) remBadge.textContent = String(state.remoteClients.length);

    const groupNameById = {};
    state.remoteGroups.forEach((g) => {
      groupNameById[g.id] = g.name;
    });

    const tbody = document.getElementById("remote-clients-tbody");
    if (!state.remoteClients.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Noch keine Unterwegs-Geräte angelegt. Oben einfach dein Android-Handy anlegen &amp; QR-Code scannen!</td></tr>`;
      return;
    }

    tbody.innerHTML = state.remoteClients
      .map((c) => {
        const grpTags = (c.group_ids || [])
          .map((gid) => `<span class="badge badge-type">${escapeHtml(groupNameById[gid] || gid)}</span>`)
          .join("");
        const st = c.stats || {};
        const protoTag = st.protocol ? ` (${escapeHtml(st.protocol)})` : "";
        const lastSeen = st.last_seen
          ? `Zuletzt: ${escapeHtml(formatDateTime(st.last_seen))}${protoTag}`
          : "Noch keine Anfragen";
        const hostDisplay = c.dot_host
          ? `<code class="mono" style="font-size:12px">${escapeHtml(c.dot_host)}</code>`
          : `<span class="muted">Basis-Domain fehlt</span>`;
        return `
          <tr>
            <td>
              <label class="switch" title="${c.enabled ? "Gerät deaktivieren" : "Gerät aktivieren"}">
                <input type="checkbox" data-rc-toggle="${escapeHtml(c.id)}" ${c.enabled ? "checked" : ""}>
                <span class="slider"></span>
              </label>
            </td>
            <td>
              <div class="client-cell">
                <span class="client-name-line">${escapeHtml(c.name)}</span>
                ${c.notes ? `<span class="client-sub-line">${escapeHtml(c.notes)}</span>` : ""}
                ${grpTags ? `<div class="tag-list" style="margin-top:4px">${grpTags}</div>` : ""}
              </div>
            </td>
            <td>${hostDisplay}</td>
            <td>
              <div class="client-cell">
                <span><strong>${formatNumber(st.queries || 0)}</strong> Anfragen · <span class="text-danger">${formatNumber(
          st.blocked || 0
        )}</span> geblockt</span>
                <span class="client-sub-line">${lastSeen}</span>
              </div>
            </td>
            <td class="col-right" style="white-space:nowrap">
              <button type="button" class="btn btn-sm btn-primary" data-rc-qr="${escapeHtml(c.id)}">QR-Code</button>
              <button type="button" class="btn btn-sm btn-ghost" data-rc-edit="${escapeHtml(c.id)}">Bearbeiten</button>
              <button type="button" class="btn btn-sm btn-ghost" data-rc-rotate="${escapeHtml(c.id)}" title="Neues geheimes Token erzeugen (altes wird sofort ungültig)">Token neu</button>
              <button type="button" class="btn btn-sm btn-danger-ghost" data-rc-del="${escapeHtml(c.id)}">Löschen</button>
            </td>
          </tr>`;
      })
      .join("");
  }

  async function loadRemoteDNS() {
    try {
      const data = await api("/api/remote-dns");
      renderRemoteClients(data);
    } catch (err) {
      toast(`Unterwegs-DNS konnte nicht geladen werden: ${err.message}`, "error");
    }
  }

  function fillRemoteClientForm(c) {
    document.getElementById("rc-id").value = c.id || "";
    document.getElementById("rc-name").value = c.name || "";
    document.getElementById("rc-notes").value = c.notes || "";
    renderRemoteGroupCheckboxes(c.group_ids || []);
    document.getElementById("remote-client-form-title").textContent = `Gerät bearbeiten (${c.name})`;
    document.getElementById("btn-remote-client-cancel").classList.remove("hidden");
    document.getElementById("rc-name").focus();
  }

  function resetRemoteClientForm() {
    document.getElementById("remote-client-form").reset();
    document.getElementById("rc-id").value = "";
    renderRemoteGroupCheckboxes([]);
    document.getElementById("remote-client-form-title").textContent = "Neues Unterwegs-Gerät anlegen";
    document.getElementById("btn-remote-client-cancel").classList.add("hidden");
  }

  function renderQRTab(tab) {
    const data = state.activeQR;
    if (!data) return;
    state.activeQRTab = tab;

    document.querySelectorAll("#qr-mode-tabs .pill").forEach((p) => {
      p.classList.toggle("active", p.dataset.qrTab === tab);
    });

    const svgWrap = document.getElementById("qr-svg-wrap");
    const caption = document.getElementById("qr-caption");
    const copyVal = document.getElementById("qr-copy-value");
    const stepsBox = document.getElementById("qr-steps-box");

    if (tab === "android") {
      svgWrap.innerHTML = data.qr_android_svg || "";
      caption.textContent = "Enthält direkt deinen geheimen Android-Hostname (für QR-Scanner mit Kopier-Funktion):";
      copyVal.textContent = data.dot_host || "";
      stepsBox.innerHTML = `
        <strong>Einrichtung auf Android (ohne App):</strong>
        <ol>
          <li>QR-Code scannen &amp; Text kopieren (oder oben auf „Kopieren“ klicken).</li>
          <li><strong>Einstellungen → Netzwerk &amp; Internet → Privates DNS</strong> (Samsung: <em>Verbindungen → Weitere Verbindungseinstellungen → Privates DNS</em>).</li>
          <li><strong>Hostname des privaten DNS-Anbieters</strong> wählen, Hostnamen einfügen &amp; <strong>Speichern</strong>.</li>
        </ol>`;
    } else if (tab === "ios") {
      svgWrap.innerHTML = data.qr_ios_svg || "";
      caption.textContent = `Direkt-Download für Apple DNS-Profil (.mobileconfig, ${data.expires_minutes || 15} Min. gültig):`;
      copyVal.textContent = data.doh_url || "";
      stepsBox.innerHTML = `
        <strong>Einrichtung auf iPhone / iPad (1-Klick):</strong>
        <ol>
          <li>QR-Code mit der iPhone-Kamera scannen und Link in Safari öffnen.</li>
          <li>Profil-Download „Erlauben“.</li>
          <li>In <strong>Einstellungen → Profil geladen</strong> (oder <em>Allgemein → VPN &amp; Geräteverwaltung</em>) installieren.</li>
        </ol>`;
    } else {
      svgWrap.innerHTML = data.qr_setup_svg || "";
      caption.textContent = `Öffnet eine mobile 1-Tap-Kopierseite auf deinem Handy (ohne Login, ${data.expires_minutes || 15} Min. gültig):`;
      copyVal.textContent = data.dot_host || "";
      stepsBox.innerHTML = `
        <strong>Empfohlen für Android &amp; iPhone:</strong>
        <ol>
          <li>QR-Code einfach mit der <strong>Handy-Kamera</strong> scannen.</li>
          <li>Auf der geöffneten Seite auf <strong>„Android-Hostname kopieren“</strong> tippen (oder auf iOS direkt das Profil laden).</li>
          <li>In Android unter <strong>Einstellungen → Privates DNS</strong> einfügen &amp; speichern — fertig!</li>
        </ol>`;
    }
  }

  async function openQRModal(clientID) {
    try {
      const data = await api(`/api/remote-dns/clients/${encodeURIComponent(clientID)}/qr`);
      state.activeQR = data;
      document.getElementById("qr-modal-title").textContent = `QR-Code & Einrichtung — ${
        (data.client && data.client.name) || clientID
      }`;
      renderQRTab("setup");
      document.getElementById("qr-modal").classList.remove("hidden");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function closeQRModal() {
    document.getElementById("qr-modal").classList.add("hidden");
    state.activeQR = null;
  }

  // --- Built-in DynDNS ---
  function updateDynDNSFieldVisibility() {
    const provider = document.getElementById("dyndns-provider").value;
    document.getElementById("dyndns-custom-url-field").classList.toggle("hidden", provider !== "custom");
  }

  function renderDynDNS(data) {
    const cfg = data.config || {};
    const badge = document.getElementById("dyndns-status-badge");
    const errBox = document.getElementById("dyndns-error-box");

    if (badge) {
      if (!cfg.enabled) {
        badge.className = "badge badge-type";
        badge.textContent = "Deaktiviert";
      } else if (cfg.last_error) {
        badge.className = "badge badge-blocked";
        badge.textContent = "Fehler";
      } else {
        badge.className = "badge badge-allowed";
        badge.textContent = `Aktiv (${cfg.provider || "ipv64"})`;
      }
    }

    document.getElementById("dyndns-last-ipv4").textContent = cfg.last_ipv4 || "—";
    document.getElementById("dyndns-last-ipv6").textContent = cfg.last_ipv6 || "—";
    document.getElementById("dyndns-last-updated").textContent = cfg.last_updated
      ? formatDateTime(cfg.last_updated)
      : "Noch kein Update";

    if (errBox) {
      if (cfg.last_error) {
        errBox.textContent = `Letzter Fehler: ${cfg.last_error}`;
        errBox.classList.remove("hidden");
      } else {
        errBox.classList.add("hidden");
      }
    }

    document.getElementById("dyndns-enabled").checked = Boolean(cfg.enabled);
    document.getElementById("dyndns-provider").value = cfg.provider || "ipv64";
    document.getElementById("dyndns-domain").value = cfg.domain || "";
    document.getElementById("dyndns-token").value = "";
    document.getElementById("dyndns-token-hint").textContent = data.has_token
      ? "(gespeichert — leer lassen zum Behalten)"
      : "";
    document.getElementById("dyndns-interval").value = cfg.interval_minutes || 5;
    document.getElementById("dyndns-custom-url").value = cfg.custom_url || "";
    document.getElementById("dyndns-v4").checked = cfg.update_ipv4 !== false;
    document.getElementById("dyndns-v6").checked = Boolean(cfg.update_ipv6);
    updateDynDNSFieldVisibility();

    const tbody = document.getElementById("dyndns-history-tbody");
    const hist = data.history || [];
    if (!hist.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Noch keine DynDNS-Updates seit Start.</td></tr>`;
      return;
    }
    tbody.innerHTML = hist
      .map((h) => {
        const ips = [h.ipv4, h.ipv6].filter(Boolean).join(" / ") || "—";
        const statusBadge = h.success
          ? `<span class="badge badge-allowed">OK</span> <span class="muted">${escapeHtml(h.message || "")}</span>`
          : `<span class="badge badge-blocked">Fehler</span> <span class="muted">${escapeHtml(h.message || "")}</span>`;
        return `
          <tr>
            <td class="mono">${escapeHtml(formatDateTime(h.timestamp))}</td>
            <td><span class="badge badge-type">${escapeHtml(h.provider || "")}</span></td>
            <td class="mono">${escapeHtml(h.domain || "")}</td>
            <td class="mono">${escapeHtml(ips)}</td>
            <td>${statusBadge}</td>
          </tr>`;
      })
      .join("");
  }

  async function loadDynDNS() {
    try {
      const data = await api("/api/dyndns");
      renderDynDNS(data);
    } catch (err) {
      toast(`DynDNS konnte nicht geladen werden: ${err.message}`, "error");
    }
  }

  // --- Multi-Site Cluster Sync ---
  function updateClusterRoleUI() {
    const role = document.getElementById("cluster-role").value;
    const isSec = role === "secondary";
    const isPrim = role === "primary";
    const foOn = isSec && document.getElementById("cluster-fo-enabled").checked;
    const foProv = document.getElementById("cluster-fo-provider").value;

    document.getElementById("cluster-primary-url-field").classList.toggle("hidden", !isSec);
    document.getElementById("cluster-poll-field").classList.toggle("hidden", !isSec);
    document.getElementById("cluster-insecure-field").classList.toggle("hidden", !isSec);
    document.getElementById("cluster-scopes-field").classList.toggle("hidden", !isPrim);
    document.getElementById("cluster-failover-field").classList.toggle("hidden", !isSec);
    document.getElementById("cluster-fo-provider-field").classList.toggle("hidden", !foOn);
    document.getElementById("cluster-fo-domain-field").classList.toggle("hidden", !foOn);
    document.getElementById("cluster-fo-token-field").classList.toggle("hidden", !foOn);
    document.getElementById("cluster-fo-thresh-field").classList.toggle("hidden", !foOn);
    document.getElementById("cluster-fo-custom-field").classList.toggle("hidden", !(foOn && foProv === "custom"));
    document.getElementById("cluster-fo-opts-field").classList.toggle("hidden", !foOn);
    const supportsMultiIP = foProv === "hetzner-cloud" || foProv === "cloudflare";
    const multiWrap = document.getElementById("cluster-fo-multi-ip-wrap");
    const multiChk = document.getElementById("cluster-fo-multi-ip");
    const primIpField = document.getElementById("cluster-fo-primary-ip-field");
    if (multiWrap) multiWrap.classList.toggle("hidden", !(foOn && supportsMultiIP));
    if (primIpField) primIpField.classList.toggle("hidden", !(foOn && supportsMultiIP && multiChk && multiChk.checked));

    document.getElementById("cluster-notify-field").classList.toggle("hidden", !isPrim);
    document.getElementById("cluster-primary-panel").classList.toggle("hidden", !isPrim);
    document.getElementById("cluster-secondary-panel").classList.toggle("hidden", !isSec);

    const syncBtn = document.getElementById("btn-cluster-sync-now");
    if (syncBtn) {
      syncBtn.classList.toggle("hidden", role === "standalone");
      syncBtn.textContent = isPrim ? "Alle Push-Nodes synchronisieren" : "Jetzt vom Primary abrufen";
    }
    const updPeersBtn = document.getElementById("btn-cluster-update-peers");
    if (updPeersBtn) {
      updPeersBtn.classList.toggle("hidden", !isPrim);
    }
    const settingsUpdPeersBtn = document.getElementById("btn-upd-cluster-peers");
    if (settingsUpdPeersBtn) {
      settingsUpdPeersBtn.classList.toggle("hidden", !isPrim);
    }
  }

  function renderCluster(data) {
    const cfg = data.config || {};
    const st = data.status || {};
    const role = cfg.role || "standalone";

    updateClusterBadges(role, cfg.site_label || cfg.node_name || "");

    const badge = document.getElementById("cluster-status-badge");
    if (badge) {
      if (role === "primary") {
        const onlineCnt = (st.nodes || []).filter((n) => n.online).length;
        badge.className = "badge badge-allowed";
        badge.textContent = `Primary (${onlineCnt} Node(s) online)`;
      } else if (role === "secondary") {
        badge.className = st.last_error ? "badge badge-blocked" : "badge badge-redirect";
        badge.textContent = st.last_error ? "Secondary (Sync-Fehler)" : "Secondary aktiv";
      } else {
        badge.className = "badge badge-type";
        badge.textContent = "Standalone";
      }
    }

    document.getElementById("cluster-role").value = role;
    document.getElementById("cluster-node-name").value = cfg.node_name || "";
    document.getElementById("cluster-site-label").value = cfg.site_label || "";
    document.getElementById("cluster-secret").value = "";
    document.getElementById("cluster-secret-hint").textContent = data.has_secret
      ? "(gespeichert — leer lassen zum Behalten)"
      : "(noch nicht gesetzt)";
    document.getElementById("cluster-primary-url").value = cfg.primary_url || "";
    document.getElementById("cluster-poll-sec").value = cfg.poll_interval_seconds || 60;
    document.getElementById("cluster-insecure").checked = Boolean(cfg.insecure_skip_verify);
    document.getElementById("cluster-notify-offline").checked = cfg.notify_on_offline !== false;

    const sc = cfg.scopes || {};
    document.getElementById("scope-blocklists").checked = sc.sync_blocklists !== false;
    document.getElementById("scope-groups").checked = sc.sync_groups !== false;
    document.getElementById("scope-devices").checked = sc.sync_devices !== false;
    document.getElementById("scope-remote-dns").checked = sc.sync_remote_dns !== false;
    document.getElementById("scope-ip-firewall").checked = sc.sync_ip_firewall !== false;
    document.getElementById("scope-upstreams").checked = sc.sync_upstreams !== false;
    document.getElementById("scope-tls-cert").checked = sc.sync_tls_cert !== false;
    document.getElementById("scope-deploy-targets").checked = Boolean(sc.sync_deploy_targets);
    document.getElementById("scope-local-records").checked = Boolean(sc.sync_local_records);
    document.getElementById("scope-notify").checked = Boolean(sc.sync_notify);
    document.getElementById("scope-hetzner-dns").checked = Boolean(sc.sync_hetzner_dns);

    const fo = cfg.failover || {};
    document.getElementById("cluster-fo-enabled").checked = Boolean(fo.enabled);
    document.getElementById("cluster-fo-provider").value = fo.provider || "hetzner-cloud";
    document.getElementById("cluster-fo-domain").value = fo.domain || "";
    document.getElementById("cluster-fo-token").value = "";
    document.getElementById("cluster-fo-token-hint").textContent = data.has_failover_token
      ? "(gespeichert — leer lassen zum Behalten)"
      : "";
    document.getElementById("cluster-fo-threshold").value = fo.threshold_failures || 3;
    document.getElementById("cluster-fo-custom-url").value = fo.custom_url || "";
    document.getElementById("cluster-fo-v4").checked = fo.update_ipv4 !== false;
    document.getElementById("cluster-fo-v6").checked = Boolean(fo.update_ipv6);
    document.getElementById("cluster-fo-failback").checked = fo.failback_on_recovery !== false;
    const foMultiEl = document.getElementById("cluster-fo-multi-ip");
    if (foMultiEl) foMultiEl.checked = Boolean(fo.multi_ip_active);
    const foPrimEl = document.getElementById("cluster-fo-primary-ip");
    if (foPrimEl) foPrimEl.value = fo.primary_public_ip || "";

    const foSt = st.failover || {};
    const foStateEl = document.getElementById("cluster-sec-failover-state");
    const foNowBtn = document.getElementById("btn-cluster-failover-now");
    const foRecBtn = document.getElementById("btn-cluster-reconcile-multiip");
    if (foNowBtn) foNowBtn.classList.toggle("hidden", !fo.enabled);
    if (foRecBtn) foRecBtn.classList.toggle("hidden", !(fo.enabled && fo.multi_ip_active));
    if (foStateEl) {
      if (!fo.enabled) {
        foStateEl.className = "badge badge-type";
        foStateEl.textContent = "Deaktiviert";
      } else if (foSt.active) {
        foStateEl.className = "badge badge-blocked";
        foStateEl.textContent = foSt.multi_ip_active
          ? `Multi-IP Failover (nur Secondary: ${foSt.last_ip || fo.domain})`
          : `FAILOVER AKTIV (${foSt.last_ip || fo.domain})`;
      } else if (foSt.consecutive_failures > 0) {
        foStateEl.className = "badge badge-redirect";
        foStateEl.textContent = `Warnung: ${foSt.consecutive_failures}/${foSt.threshold_failures} Fehler`;
      } else if (foSt.multi_ip_active && Array.isArray(foSt.active_ips) && foSt.active_ips.length > 0) {
        foStateEl.className = "badge badge-allowed";
        foStateEl.textContent = `Active-Active (${foSt.active_ips.length} IPs): ${foSt.active_ips.join(", ")}`;
      } else {
        foStateEl.className = "badge badge-allowed";
        foStateEl.textContent = `Bereit (${fo.domain || "aktiv"})`;
      }
    }

    document.getElementById("cluster-revision").textContent = st.revision || "—";
    document.getElementById("cluster-node-id").textContent = cfg.node_id || "—";
    if (data.suggested_url) {
      document.getElementById("cluster-suggested-url").textContent = data.suggested_url;
    }

    updateClusterRoleUI();

    // Primary: Live connected Secondary nodes
    const nodesTbody = document.getElementById("cluster-nodes-tbody");
    const nodes = st.nodes || [];
    if (!nodes.length) {
      nodesTbody.innerHTML = `<tr><td colspan="6" class="empty-state">Noch keine Secondary-Nodes verbunden.</td></tr>`;
    } else {
      nodesTbody.innerHTML = nodes
        .map((n) => {
          const onlineBadge = n.online
            ? `<span class="badge badge-allowed">Online</span>`
            : `<span class="badge badge-blocked">Offline</span>`;
          const syncBadge = n.last_error
            ? `<span class="badge badge-blocked" title="${escapeHtml(n.last_error)}">Fehler</span>`
            : n.in_sync
            ? `<span class="badge badge-allowed">Synchron</span>`
            : `<span class="badge badge-redirect">Ausstehend</span>`;
          const versionMismatch = st.version && n.version && n.version !== st.version;
          const versionBadge = n.version
            ? versionMismatch
              ? ` <span class="badge badge-error" title="Version weicht vom Primary (v${escapeHtml(st.version)}) ab">v${escapeHtml(n.version)} ≠ v${escapeHtml(st.version)}</span>`
              : ` · v${escapeHtml(n.version)}`
            : "";
          return `
            <tr>
              <td>${onlineBadge}</td>
              <td>
                <div class="client-cell">
                  <span class="client-name-line">${escapeHtml(n.node_name || n.node_id)}</span>
                  ${n.site_label ? `<span class="client-sub-line">${escapeHtml(n.site_label)}</span>` : ""}
                </div>
              </td>
              <td>
                <div class="client-cell">
                  <span class="mono">${escapeHtml(n.remote_ip || "—")}</span>
                  <span class="client-sub-line">${escapeHtml((n.mode || "pull").toUpperCase())}${versionBadge}</span>
                </div>
              </td>
              <td>
                ${syncBadge}
                ${n.last_synced_hash ? `<code class="mono" style="margin-left:6px;font-size:11px">${escapeHtml(n.last_synced_hash)}</code>` : ""}
              </td>
              <td class="mono">${escapeHtml(formatDateTime(n.last_seen))}</td>
              <td class="col-right">
                <button type="button" class="btn btn-sm btn-danger-ghost" data-cluster-node-del="${escapeHtml(n.node_id)}">Entfernen</button>
              </td>
            </tr>`;
        })
        .join("");
      nodesTbody.querySelectorAll("[data-cluster-node-del]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const nid = btn.dataset.clusterNodeDel;
          try {
            const res = await api(`/api/cluster/nodes/${encodeURIComponent(nid)}`, { method: "DELETE" });
            renderCluster(res);
            toast("Standort-Node entfernt", "success");
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
    }

    // Primary: Configured Push Peers
    const peersTbody = document.getElementById("cluster-peers-tbody");
    const peers = cfg.peers || [];
    if (!peers.length) {
      peersTbody.innerHTML = `<tr><td colspan="4" class="empty-state">Keine Sofort-Push-Ziele konfiguriert (Pull-Sync funktioniert trotzdem automatisch!).</td></tr>`;
    } else {
      peersTbody.innerHTML = peers
        .map(
          (p) => `
          <tr>
            <td><strong>${escapeHtml(p.name)}</strong></td>
            <td class="mono">${escapeHtml(p.url)}</td>
            <td><span class="badge badge-type">${p.insecure_skip_verify ? "Self-Signed OK" : "Strict TLS"}</span></td>
            <td class="col-right">
              <button type="button" class="btn btn-sm btn-danger-ghost" data-cluster-peer-del="${escapeHtml(p.id)}">Entfernen</button>
            </td>
          </tr>`
        )
        .join("");
    }

    // Secondary status panel
    document.getElementById("cluster-sec-primary").textContent = st.last_primary || cfg.primary_url || "—";
    document.getElementById("cluster-sec-last-sync").textContent = st.last_sync_at
      ? formatDateTime(st.last_sync_at)
      : "Noch kein Sync";
    document.getElementById("cluster-sec-rev").textContent = st.last_applied_rev || "—";
    const secErr = document.getElementById("cluster-sec-error");
    if (st.last_error) {
      secErr.textContent = `Letzter Sync-Fehler: ${st.last_error}`;
      secErr.classList.remove("hidden");
    } else {
      secErr.classList.add("hidden");
    }

    // History table
    const histTbody = document.getElementById("cluster-history-tbody");
    const hist = st.history || [];
    if (!hist.length) {
      histTbody.innerHTML = `<tr><td colspan="5" class="empty-state">Noch keine Cluster-Synchronisationen seit Start.</td></tr>`;
    } else {
      const dirLabels = {
        pull: "Pull ← Primary",
        push: "Push → Secondary",
        "recv-push": "Push ← Primary",
        "serve-pull": "Pull → Secondary",
        update: "Remote-Update",
        failover: "DNS-Failover",
      };
      histTbody.innerHTML = hist
        .map(
          (h) => `
          <tr>
            <td class="mono">${escapeHtml(formatDateTime(h.timestamp))}</td>
            <td><span class="badge badge-type">${escapeHtml(dirLabels[h.direction] || h.direction)}</span></td>
            <td>${escapeHtml(h.peer || "—")}</td>
            <td class="mono">${escapeHtml(h.revision || "—")}</td>
            <td>
              ${h.success ? `<span class="badge badge-allowed">OK</span>` : `<span class="badge badge-blocked">Fehler</span>`}
              <span class="muted" style="margin-left:6px">${escapeHtml(h.message || "")}</span>
            </td>
          </tr>`
        )
        .join("");
    }
  }

  async function loadCluster() {
    try {
      const data = await api("/api/cluster");
      renderCluster(data);
    } catch (err) {
      toast(`Cluster-Status konnte nicht geladen werden: ${err.message}`, "error");
    }
  }

  // --- Hetzner DNS Manager (Cloud Console & Legacy DNS API) ---
  function updateHetznerFQDNPreview() {
    const el = document.getElementById("hdns-fqdn-preview");
    if (!el) return;
    const zoneObj = state.hetznerZones.find((z) => z.id === state.hetznerActiveZone || z.name === state.hetznerActiveZone);
    const zoneName = zoneObj ? zoneObj.name : state.hetznerActiveZone;
    const rawName = (document.getElementById("hdns-rec-name").value || "").trim();
    if (!zoneName) {
      el.textContent = "Vorschau: —";
      return;
    }
    if (!rawName || rawName === "@") {
      el.innerHTML = `Vorschau: <code>${escapeHtml(zoneName)}</code>`;
    } else {
      el.innerHTML = `Vorschau: <code>${escapeHtml(rawName)}.${escapeHtml(zoneName)}</code>`;
    }
  }

  function resetHetznerRecordForm() {
    document.getElementById("hdns-rec-id").value = "";
    document.getElementById("hdns-rec-old-name").value = "";
    document.getElementById("hdns-rec-old-type").value = "";
    document.getElementById("hdns-rec-name").value = "";
    document.getElementById("hdns-rec-type").value = "A";
    document.getElementById("hdns-rec-ttl").value = "300";
    document.getElementById("hdns-rec-values").value = "";
    document.getElementById("hdns-rec-comment").value = "";
    document.getElementById("hdns-form-title").textContent = "Neuen Hetzner DNS-Eintrag anlegen";
    document.getElementById("btn-hdns-cancel").classList.add("hidden");
    updateHetznerFQDNPreview();
  }

  function fillHetznerRecordForm(rec) {
    document.getElementById("hdns-rec-id").value = rec.id || "";
    document.getElementById("hdns-rec-old-name").value = rec.name || "";
    document.getElementById("hdns-rec-old-type").value = rec.type || "";
    document.getElementById("hdns-rec-name").value = rec.name || "@";
    document.getElementById("hdns-rec-type").value = rec.type || "A";
    document.getElementById("hdns-rec-ttl").value = String(rec.ttl ?? 300);
    const vals = (rec.records || []).map((r) => r.value).join("\n");
    const comment = (rec.records || []).find((r) => r.comment)?.comment || "";
    document.getElementById("hdns-rec-values").value = vals;
    document.getElementById("hdns-rec-comment").value = comment;
    document.getElementById("hdns-form-title").textContent = `Eintrag bearbeiten (${rec.name} · ${rec.type})`;
    document.getElementById("btn-hdns-cancel").classList.remove("hidden");
    updateHetznerFQDNPreview();
    document.getElementById("hdns-rec-values").focus();
  }

  function renderHetznerRecords() {
    const tbody = document.getElementById("hdns-records-tbody");
    const countEl = document.getElementById("hdns-records-count");
    const zoneObj = state.hetznerZones.find((z) => z.id === state.hetznerActiveZone || z.name === state.hetznerActiveZone);
    const zoneName = zoneObj ? zoneObj.name : "";

    const search = (state.hetznerSearch || "").trim().toLowerCase();
    const typeF = state.hetznerTypeFilter || "all";

    const filtered = (state.hetznerRecords || []).filter((r) => {
      if (typeF !== "all" && r.type !== typeF) return false;
      if (!search) return true;
      const vals = (r.records || []).map((x) => `${x.value} ${x.comment || ""}`).join(" ").toLowerCase();
      return (
        (r.name || "").toLowerCase().includes(search) ||
        (r.type || "").toLowerCase().includes(search) ||
        vals.includes(search)
      );
    });

    if (countEl) {
      countEl.textContent = `${filtered.length} von ${(state.hetznerRecords || []).length} Einträgen`;
    }

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">${
        state.hetznerActiveZone ? "Keine passenden DNS-Einträge in dieser Zone gefunden." : "Noch keine Hetzner-Zone geladen."
      }</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((rec, idx) => {
        const fqdn = zoneName ? (rec.name === "@" ? zoneName : `${rec.name}.${zoneName}`) : rec.name;
        const valsHtml = (rec.records || [])
          .map(
            (v) =>
              `<div class="mono" style="word-break:break-all">${escapeHtml(v.value)}${
                v.comment ? ` <span class="muted">(${escapeHtml(v.comment)})</span>` : ""
              }</div>`
          )
          .join("");
        const ttlText = rec.ttl > 0 ? `${rec.ttl}s` : `<span class="muted">Standard</span>`;
        const isSOA = rec.type === "SOA";
        return `
          <tr>
            <td>
              <div class="client-cell">
                <span class="mono client-name-line">${escapeHtml(rec.name)}</span>
                ${zoneName ? `<span class="client-sub-line">${escapeHtml(fqdn)}</span>` : ""}
              </div>
            </td>
            <td><span class="badge ${rec.type === "A" || rec.type === "AAAA" ? "badge-allowed" : rec.type === "CNAME" ? "badge-local" : "badge-type"}">${escapeHtml(rec.type)}</span></td>
            <td class="mono">${ttlText}</td>
            <td>${valsHtml || `<span class="muted">—</span>`}</td>
            <td class="col-right" style="white-space:nowrap">
              ${
                isSOA
                  ? `<span class="muted">System</span>`
                  : `<button type="button" class="btn btn-sm btn-ghost" data-hdns-edit="${idx}">Bearbeiten</button>
                     <button type="button" class="btn btn-sm btn-danger-ghost" data-hdns-del="${idx}">Löschen</button>`
              }
            </td>
          </tr>`;
      })
      .join("");

    // Keep filtered array reference for index-based edit/delete actions
    tbody._filteredRecords = filtered;
  }

  async function loadHetznerRecords(zoneKey) {
    const key = zoneKey || state.hetznerActiveZone;
    if (!key) {
      state.hetznerRecords = [];
      renderHetznerRecords();
      return;
    }
    const tbody = document.getElementById("hdns-records-tbody");
    tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Lade Einträge von Hetzner...</td></tr>`;
    try {
      const data = await api(`/api/hetzner-dns/zones/${encodeURIComponent(key)}/records`);
      state.hetznerRecords = data.records || [];
      renderHetznerRecords();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Fehler: ${escapeHtml(err.message)}</td></tr>`;
      toast(`Hetzner-Einträge konnten nicht geladen werden: ${err.message}`, "error");
    }
  }

  async function loadHetznerZones() {
    const sel = document.getElementById("hdns-zone-select");
    const badge = document.getElementById("hdns-status-badge");
    try {
      const data = await api("/api/hetzner-dns/zones");
      state.hetznerZones = data.zones || [];
      state.hetznerMode = data.mode || "cloud";
      if (badge) {
        badge.className = "badge badge-allowed";
        badge.textContent = `Verbunden (${state.hetznerZones.length} Zone${state.hetznerZones.length === 1 ? "" : "n"})`;
      }
      if (!state.hetznerZones.length) {
        sel.innerHTML = `<option value="">Keine Zonen im Hetzner-Account gefunden</option>`;
        state.hetznerActiveZone = "";
        state.hetznerRecords = [];
        renderHetznerRecords();
        return;
      }
      // In Cloud mode zone name works directly in URL; in Legacy mode zone ID is required.
      const zoneValue = (z) => (z.mode === "legacy" ? z.id : z.name);
      sel.innerHTML = state.hetznerZones
        .map(
          (z) =>
            `<option value="${escapeHtml(zoneValue(z))}">${escapeHtml(z.name)} (${formatNumber(z.record_count)} Einträge · TTL ${z.ttl || 3600}s)</option>`
        )
        .join("");

      const stillExists = state.hetznerZones.some((z) => zoneValue(z) === state.hetznerActiveZone);
      if (!stillExists) {
        state.hetznerActiveZone = zoneValue(state.hetznerZones[0]);
      }
      sel.value = state.hetznerActiveZone;
      updateHetznerFQDNPreview();
      await loadHetznerRecords(state.hetznerActiveZone);
    } catch (err) {
      if (badge) {
        badge.className = "badge badge-blocked";
        badge.textContent = "Verbindungsfehler";
      }
      toast(err.message, "error");
    }
  }

  async function loadHetznerDNS() {
    try {
      const cfg = await api("/api/hetzner-dns/config");
      state.hetznerMode = cfg.mode || "cloud";
      document.getElementById("hdns-mode").value = cfg.configured_mode || cfg.mode || "cloud";
      document.getElementById("hdns-token").value = "";
      const hint = document.getElementById("hdns-token-hint");
      const srcBox = document.getElementById("hdns-token-source-box");
      if (cfg.token_source === "own") {
        hint.textContent = "(eigenes Token gespeichert — leer lassen zum Behalten)";
        srcBox.classList.add("hidden");
      } else if (cfg.token_source === "tls") {
        hint.textContent = "(nutzt automatisch Token aus HTTPS DNS-01)";
        srcBox.classList.remove("hidden");
        srcBox.innerHTML = `<strong>Automatisch verbunden:</strong> Verwendet dein bereits unter <em>Einstellungen → HTTPS (DNS-01)</em> gespeichertes Hetzner-API-Token (${escapeHtml(cfg.mode === "legacy" ? "Legacy" : "Cloud Console")}).`;
      } else if (cfg.token_source === "dyndns") {
        hint.textContent = "(nutzt automatisch Token aus DynDNS)";
        srcBox.classList.remove("hidden");
        srcBox.innerHTML = `<strong>Automatisch verbunden:</strong> Verwendet dein bereits unter <em>Unterwegs &amp; DynDNS</em> gespeichertes Hetzner-Cloud-Token.`;
      } else {
        hint.textContent = "(noch kein Token gespeichert)";
        srcBox.classList.add("hidden");
      }

      if (cfg.has_token) {
        await loadHetznerZones();
      } else {
        const badge = document.getElementById("hdns-status-badge");
        if (badge) {
          badge.className = "badge badge-type";
          badge.textContent = "Token erforderlich";
        }
      }
    } catch (err) {
      toast(`Hetzner DNS konnte nicht initialisiert werden: ${err.message}`, "error");
    }
  }

  function renderUpstreamStats(data) {
    const tbody = document.getElementById("diag-upstreams-tbody");
    const badge = document.getElementById("diag-smart-badge");
    if (!tbody) return;
    const list = (data && data.upstreams) || [];
    const smart = Boolean(data && data.smart_upstream_enabled);
    if (badge) {
      badge.className = smart ? "badge badge-allowed" : "badge badge-type";
      badge.textContent = smart ? "Smart-Fastest aktiv" : "Feste Reihenfolge";
    }
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">Keine Upstream-DNS-Server konfiguriert.</td></tr>`;
      return;
    }
    const protoLabels = { doh: "DoH (HTTPS)", dot: "DoT (TLS)", udp: "UDP/TCP" };
    tbody.innerHTML = list
      .map((u) => {
        const statusParts = [];
        if (u.preferred) {
          statusParts.push(`<span class="badge badge-allowed" title="Wird aktuell bevorzugt abgefragt">★ Aktiv</span>`);
        }
        if (u.consecutive_failures > 0) {
          statusParts.push(`<span class="badge badge-blocked" title="${escapeHtml(u.last_error || "Fehler")}">Fehler (${u.consecutive_failures})</span>`);
        } else if (u.success_count > 0) {
          statusParts.push(`<span class="badge badge-allowed">OK</span>`);
        } else {
          statusParts.push(`<span class="badge badge-type">Ungeprüft</span>`);
        }
        const fmtMs = (v, has) => (has ? `${Number(v || 0).toFixed(1)} ms` : "—");
        const measured = u.success_count > 0;
        const minMax = measured ? `${Number(u.min_latency_ms).toFixed(1)} / ${Number(u.max_latency_ms).toFixed(1)} ms` : "—";
        return `
          <tr>
            <td class="mono">${escapeHtml(u.address)}</td>
            <td><span class="badge badge-local">${escapeHtml(protoLabels[u.protocol] || u.protocol)}</span></td>
            <td><div class="tag-list">${statusParts.join("")}</div></td>
            <td class="mono"><strong>${fmtMs(u.avg_latency_ms, measured)}</strong></td>
            <td class="mono">${fmtMs(u.last_latency_ms, measured || u.error_count > 0)}</td>
            <td class="mono muted">${escapeHtml(minMax)}</td>
            <td class="mono">${formatNumber(u.success_count || 0)} / ${formatNumber(u.error_count || 0)}</td>
          </tr>`;
      })
      .join("");
  }

  async function loadUpstreamStats() {
    try {
      const data = await api("/api/diagnostics/upstreams");
      renderUpstreamStats(data);
    } catch (_) {
      // ignore
    }
  }

  function updateMikroTikRedirectWizard() {
    const outEl = document.getElementById("mt-wiz-output");
    if (!outEl) return;
    const ip = (document.getElementById("mt-wiz-ip")?.value || "").trim() || "192.168.1.3";
    const cidr = (document.getElementById("mt-wiz-cidr")?.value || "").trim() || "192.168.1.0/24";
    const lines = [
      `# LocalDNS: Transparente Port-53-Umleitung (RouterOS v7)`,
      `# 1. LocalDNS selbst von der Umleitung ausnehmen (verhindert Endlosschleife):`,
      `/ip/firewall/nat/add chain=dstnat action=accept protocol=udp dst-port=53 src-address=${ip} comment="LocalDNS Bypass UDP"`,
      `/ip/firewall/nat/add chain=dstnat action=accept protocol=tcp dst-port=53 src-address=${ip} comment="LocalDNS Bypass TCP"`,
      `# 2. Alle uebrigen DNS-Anfragen im Subnetz auf ${ip}:53 umleiten:`,
      `/ip/firewall/nat/add chain=dstnat action=dst-nat to-addresses=${ip} to-ports=53 protocol=udp dst-port=53 src-address=${cidr} dst-address=!${ip} comment="LocalDNS Redirect UDP"`,
      `/ip/firewall/nat/add chain=dstnat action=dst-nat to-addresses=${ip} to-ports=53 protocol=tcp dst-port=53 src-address=${cidr} dst-address=!${ip} comment="LocalDNS Redirect TCP"`,
      `# 3. Hairpin-NAT (damit Clients im selben Subnetz die Antwort akzeptieren):`,
      `/ip/firewall/nat/add chain=srcnat action=masquerade protocol=udp dst-port=53 src-address=${cidr} dst-address=${ip} comment="LocalDNS Hairpin UDP"`,
      `/ip/firewall/nat/add chain=srcnat action=masquerade protocol=tcp dst-port=53 src-address=${cidr} dst-address=${ip} comment="LocalDNS Hairpin TCP"`,
    ];
    outEl.textContent = lines.join("\n");
  }

  // --- MikroTik RouterOS v7 DHCP, ARP, Neighbors & DNS Sync ---
  function renderMikroTikGroupActions(macLower, ip, curName, hint, sourceLabel, dev, groups) {
    if (!macLower) {
      return `<span class="muted">Keine MAC</span>`;
    }
    const assigned = new Set((dev && dev.group_ids) || []);
    const chips = groups.map((g) => {
      const on = assigned.has(g.id);
      return `<button type="button" class="chip-btn ${on ? "chip-encrypted" : ""}" data-mt-assign-mac="${escapeHtml(macLower)}" data-mt-assign-group="${escapeHtml(g.id)}" title="${on ? "Aus Gruppe entfernen" : "Dieser Gruppe zuordnen"}">${on ? "✓ " : "+ "}${escapeHtml(g.name)}</button>`;
    });
    const renameLabel = dev && dev.name ? "Umbenennen" : "Benennen";
    const renameBtn = `<button type="button" class="btn btn-sm btn-ghost" data-mt-rename-mac="${escapeHtml(macLower)}" data-mt-rename-ip="${escapeHtml(ip || "")}" data-mt-rename-cur="${escapeHtml(curName || "")}" data-mt-rename-hint="${escapeHtml(hint || "")}" data-mt-rename-src="${escapeHtml(sourceLabel || "")}" title="Eigenen Namen für dieses Gerät in LocalDNS speichern">${renameLabel}</button>`;
    return `<div class="preset-row">${chips.join("")}${renameBtn}</div>`;
  }

  function renderMikroTikLeases() {
    const tbody = document.getElementById("mt-leases-tbody");
    const countEl = document.getElementById("mt-leases-count");
    if (!tbody) return;

    const groups = state.mikrotikGroups || [];
    const devByMAC = new Map();
    for (const d of state.mikrotikDevices || []) {
      if (d.mac) devByMAC.set(d.mac.toLowerCase(), d);
    }
    const groupNameByID = new Map(groups.map((g) => [g.id, g.name]));

    const needle = (state.mikrotikSearch || "").trim().toLowerCase();
    const onlyActive = Boolean(state.mikrotikOnlyActive);
    const sortMode = state.mikrotikSort || "ip-asc";
    updateSortIndicators("mikrotik", sortMode);
    const list = (state.mikrotikLeases || [])
      .filter((l) => {
        if (onlyActive && !isRecentlyActive(l.last_seen, 900)) return false;
        if (!needle) return true;
        const dev = l.mac ? devByMAC.get(l.mac.toLowerCase()) : null;
        const gNames = dev ? (dev.group_ids || []).map((gid) => groupNameByID.get(gid) || gid).join(" ") : "";
        return (
          (l.display_name || "").toLowerCase().includes(needle) ||
          (l.host_name || "").toLowerCase().includes(needle) ||
          (l.comment || "").toLowerCase().includes(needle) ||
          (l.fqdn || "").toLowerCase().includes(needle) ||
          (l.ip || "").toLowerCase().includes(needle) ||
          (l.mac || "").toLowerCase().includes(needle) ||
          (l.vendor || "").toLowerCase().includes(needle) ||
          (l.device_hint || "").toLowerCase().includes(needle) ||
          (l.random_mac && "zufalls-mac".includes(needle)) ||
          (l.server || "").toLowerCase().includes(needle) ||
          (dev && (dev.name || "").toLowerCase().includes(needle)) ||
          gNames.toLowerCase().includes(needle)
        );
      })
      .sort((a, b) => {
        if (sortMode === "ip-asc") return compareIPs(a.ip, b.ip, false);
        if (sortMode === "ip-desc") return compareIPs(a.ip, b.ip, true);
        if (sortMode === "active-desc") {
          const c = compareActivityDesc(a.last_seen, b.last_seen);
          return c !== 0 ? c : compareIPs(a.ip, b.ip, false);
        }
        const da = a.mac ? devByMAC.get(a.mac.toLowerCase()) : null;
        const db = b.mac ? devByMAC.get(b.mac.toLowerCase()) : null;
        const na = ((da && da.name) || a.display_name || "").trim();
        const nb = ((db && db.name) || b.display_name || "").trim();
        if (Boolean(na) !== Boolean(nb)) return na ? -1 : 1;
        const nc = na.localeCompare(nb, "de", { numeric: true });
        return nc !== 0 ? nc : compareIPs(a.ip, b.ip, false);
      });
    if (countEl) {
      countEl.textContent = `${list.length} ${list.length === 1 ? "Gerät" : "Geräte"}`;
    }
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">${
        state.mikrotikLeases.length ? "Keine passenden Geräte für diesen Filter." : "Noch keine MikroTik-Leases synchronisiert."
      }</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((l) => {
        const macLower = (l.mac || "").toLowerCase();
        const dev = macLower ? devByMAC.get(macLower) : null;

        const primaryName = (dev && dev.name) || l.display_name || "Unbenannt";
        const subParts = [];
        if (dev && dev.name && l.display_name && dev.name !== l.display_name) {
          subParts.push(`DHCP: ${l.display_name}`);
        }
        if (l.comment && l.comment !== primaryName && l.comment !== l.display_name) {
          subParts.push(l.comment);
        } else if (l.host_name && l.host_name !== primaryName && l.host_name !== l.display_name) {
          subParts.push(l.host_name);
        }
        const sub = subParts.join(" · ");
        const hintBadge = renderHintBadge(l.device_hint, l.device_hint_domain);
        const vendorBadge = renderVendorBadge(l.vendor, l.random_mac);

        const statusBadge =
          l.status === "bound"
            ? `<span class="badge badge-allowed">Aktiv</span>`
            : `<span class="badge badge-type">${escapeHtml(l.status || "statisch")}</span>`;
        const typeBadge = l.dynamic
          ? `<span class="badge badge-type">DHCP</span>`
          : `<span class="badge badge-local">Statisch</span>`;

        const actionHtml = renderMikroTikGroupActions(
          macLower,
          l.ip,
          (dev && dev.name) || l.display_name || "",
          l.device_hint || "",
          l.server ? `MikroTik (${l.server})` : "MikroTik DHCP",
          dev,
          groups
        );

        return `
          <tr>
            <td>
              <div class="client-cell">
                <span class="client-name-line">${escapeHtml(primaryName)}</span>
                ${sub ? `<span class="muted">${escapeHtml(sub)}</span>` : ""}
                ${hintBadge ? `<div class="tag-list" style="margin-top:3px">${hintBadge}</div>` : ""}
              </div>
            </td>
            <td class="mono">${l.fqdn ? `<code>${escapeHtml(l.fqdn)}</code>` : `<span class="muted">—</span>`}</td>
            <td>
              <button type="button" class="btn btn-sm btn-ghost" style="padding:1px 6px" data-inspect-client="${escapeHtml(l.ip)}" title="Klicken für DNS-Traffic („Wer funkt wohin?“)">
                <span class="mono">${escapeHtml(l.ip)}</span>
              </button>
            </td>
            <td>
              <div class="client-cell">
                <span class="mono">${escapeHtml(l.mac || "—")}</span>
                ${vendorBadge ? `<div class="tag-list" style="margin-top:3px">${vendorBadge}</div>` : ""}
              </div>
            </td>
            <td>
              <div class="tag-list">
                ${renderActivityBadge(l.last_seen)}
                ${statusBadge}
                ${typeBadge}
                ${l.server ? `<span class="badge badge-type">${escapeHtml(l.server)}</span>` : ""}
              </div>
            </td>
            <td>${actionHtml}</td>
          </tr>`;
      })
      .join("");
  }

  function renderMikroTikARP() {
    const tbody = document.getElementById("mt-arp-tbody");
    const countEl = document.getElementById("mt-arp-count");
    if (!tbody) return;

    const groups = state.mikrotikGroups || [];
    const devByMAC = new Map();
    for (const d of state.mikrotikDevices || []) {
      if (d.mac) devByMAC.set(d.mac.toLowerCase(), d);
    }
    const groupNameByID = new Map(groups.map((g) => [g.id, g.name]));
    const needle = (state.mikrotikSearch || "").trim().toLowerCase();
    const onlyStatic = Boolean(state.mikrotikARPOnlyStatic);
    const onlyActive = Boolean(state.mikrotikOnlyActive);
    const sortMode = state.mikrotikSort || "ip-asc";

    const list = (state.mikrotikARP || [])
      .filter((a) => {
        if (onlyStatic && a.has_dhcp) return false;
        if (onlyActive && !isRecentlyActive(a.last_seen, 900)) return false;
        if (!needle) return true;
        const dev = a.mac ? devByMAC.get(a.mac.toLowerCase()) : null;
        const gNames = dev ? (dev.group_ids || []).map((gid) => groupNameByID.get(gid) || gid).join(" ") : "";
        return (
          (a.ip || "").toLowerCase().includes(needle) ||
          (a.mac || "").toLowerCase().includes(needle) ||
          (a.interface || "").toLowerCase().includes(needle) ||
          (a.host_name || "").toLowerCase().includes(needle) ||
          (a.comment || "").toLowerCase().includes(needle) ||
          (a.vendor || "").toLowerCase().includes(needle) ||
          (a.device_hint || "").toLowerCase().includes(needle) ||
          (a.random_mac && "zufalls-mac".includes(needle)) ||
          (!a.has_dhcp && "feste ip".includes(needle)) ||
          (dev && (dev.name || "").toLowerCase().includes(needle)) ||
          gNames.toLowerCase().includes(needle)
        );
      })
      .sort((a, b) => {
        if (sortMode === "ip-asc") return compareIPs(a.ip, b.ip, false);
        if (sortMode === "ip-desc") return compareIPs(a.ip, b.ip, true);
        if (sortMode === "active-desc") {
          const c = compareActivityDesc(a.last_seen, b.last_seen);
          return c !== 0 ? c : compareIPs(a.ip, b.ip, false);
        }
        const da = a.mac ? devByMAC.get(a.mac.toLowerCase()) : null;
        const db = b.mac ? devByMAC.get(b.mac.toLowerCase()) : null;
        const na = ((da && da.name) || a.host_name || a.comment || "").trim();
        const nb = ((db && db.name) || b.host_name || b.comment || "").trim();
        if (Boolean(na) !== Boolean(nb)) return na ? -1 : 1;
        const nc = na.localeCompare(nb, "de", { numeric: true });
        return nc !== 0 ? nc : compareIPs(a.ip, b.ip, false);
      });

    if (countEl) {
      countEl.textContent = `${list.length} ${list.length === 1 ? "Eintrag" : "Einträge"}`;
    }
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">${
        (state.mikrotikARP || []).length
          ? "Keine ARP-Einträge für diesen Filter."
          : "Keine ARP-Einträge geladen (Checkbox „ARP-Tabelle abrufen“ aktivieren & synchronisieren)."
      }</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((a) => {
        const macLower = (a.mac || "").toLowerCase();
        const dev = macLower ? devByMAC.get(macLower) : null;
        const primaryName = (dev && dev.name) || a.host_name || a.comment || "Unbenannt";
        const subParts = [];
        if (dev && dev.name && a.host_name && dev.name !== a.host_name) {
          subParts.push(a.host_name);
        }
        if (a.comment && a.comment !== primaryName) {
          subParts.push(a.comment);
        }
        const sub = subParts.join(" · ");
        const hintBadge = renderHintBadge(a.device_hint, a.device_hint_domain);
        const vendorBadge = renderVendorBadge(a.vendor, a.random_mac);
        const dhcpBadge = a.has_dhcp
          ? `<span class="badge badge-allowed">DHCP</span>`
          : `<span class="badge badge-error" title="Dieses Gerät ist in der MikroTik-ARP-Tabelle sichtbar, hat aber keinen DHCP-Lease (z. B. feste IP, Server, Drucker, Switch)">Feste IP (kein DHCP)</span>`;
        const actionHtml = renderMikroTikGroupActions(
          macLower,
          a.ip,
          (dev && dev.name) || a.host_name || a.comment || "",
          a.device_hint || "",
          a.interface ? `MikroTik ARP (${a.interface})` : "MikroTik ARP",
          dev,
          groups
        );

        return `
          <tr>
            <td>
              <div class="client-cell">
                <span class="client-name-line">${escapeHtml(primaryName)}</span>
                ${sub ? `<span class="muted">${escapeHtml(sub)}</span>` : ""}
                ${hintBadge ? `<div class="tag-list" style="margin-top:3px">${hintBadge}</div>` : ""}
              </div>
            </td>
            <td>
              <button type="button" class="btn btn-sm btn-ghost" style="padding:1px 6px" data-inspect-client="${escapeHtml(a.ip)}" title="Klicken für DNS-Traffic („Wer funkt wohin?“)">
                <span class="mono">${escapeHtml(a.ip)}</span>
              </button>
            </td>
            <td>
              <div class="client-cell">
                <span class="mono">${escapeHtml(a.mac || "—")}</span>
                ${vendorBadge ? `<div class="tag-list" style="margin-top:3px">${vendorBadge}</div>` : ""}
              </div>
            </td>
            <td>
              <div class="tag-list">
                ${renderActivityBadge(a.last_seen)}
                ${dhcpBadge}
                ${a.interface ? `<span class="badge badge-type">${escapeHtml(a.interface)}</span>` : ""}
                ${a.status ? `<span class="badge badge-type">${escapeHtml(a.status)}</span>` : ""}
              </div>
            </td>
            <td>${actionHtml}</td>
          </tr>`;
      })
      .join("");
  }

  function renderMikroTikNeighbors() {
    const tbody = document.getElementById("mt-neighbors-tbody");
    const countEl = document.getElementById("mt-neighbors-count");
    if (!tbody) return;

    const needle = (state.mikrotikSearch || "").trim().toLowerCase();
    const sortMode = state.mikrotikSort || "ip-asc";
    const list = (state.mikrotikNeighbors || [])
      .filter((n) => {
        if (!needle) return true;
        return (
          (n.identity || "").toLowerCase().includes(needle) ||
          (n.ip || "").toLowerCase().includes(needle) ||
          (n.mac || "").toLowerCase().includes(needle) ||
          (n.vendor || "").toLowerCase().includes(needle) ||
          (n.interface || "").toLowerCase().includes(needle) ||
          (n.platform || "").toLowerCase().includes(needle) ||
          (n.board || "").toLowerCase().includes(needle) ||
          (n.version || "").toLowerCase().includes(needle)
        );
      })
      .sort((a, b) => {
        if (sortMode === "ip-asc") return compareIPs(a.ip, b.ip, false);
        if (sortMode === "ip-desc") return compareIPs(a.ip, b.ip, true);
        return (a.identity || "").localeCompare(b.identity || "", "de", { numeric: true });
      });

    if (countEl) {
      countEl.textContent = `${list.length} ${list.length === 1 ? "Nachbar" : "Nachbarn"}`;
    }
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">${
        (state.mikrotikNeighbors || []).length
          ? "Keine Nachbarn für diesen Filter."
          : "Keine LLDP/MNDP-Nachbarn erkannt (Switches, Access Points & Router melden sich hier automatisch)."
      }</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((n) => {
        const vendorBadge = renderVendorBadge(n.vendor, false);
        const ipHtml = n.ip
          ? `<button type="button" class="btn btn-sm btn-ghost" style="padding:1px 6px" data-inspect-client="${escapeHtml(n.ip)}" title="Klicken für DNS-Traffic"><span class="mono">${escapeHtml(n.ip)}</span></button>`
          : `<span class="muted">—</span>`;
        const detailParts = [n.platform, n.board, n.version].filter(Boolean);
        return `
          <tr>
            <td><strong>${escapeHtml(n.identity || "Unbenannter Nachbar")}</strong></td>
            <td>${ipHtml}</td>
            <td>
              <div class="client-cell">
                <span class="mono">${escapeHtml(n.mac || "—")}</span>
                ${vendorBadge ? `<div class="tag-list" style="margin-top:3px">${vendorBadge}</div>` : ""}
              </div>
            </td>
            <td>${n.interface ? `<span class="badge badge-type">${escapeHtml(n.interface)}</span>` : `<span class="muted">—</span>`}</td>
            <td>${detailParts.length ? escapeHtml(detailParts.join(" · ")) : `<span class="muted">—</span>`}</td>
          </tr>`;
      })
      .join("");
  }

  function renderMikroTik(data) {
    const c = (data && data.config) || {};
    const st = (data && data.status) || {};
    state.mikrotikLeases = st.leases || [];
    state.mikrotikARP = st.arp_entries || [];
    state.mikrotikNeighbors = st.neighbors || [];
    if (Array.isArray(data && data.groups)) state.mikrotikGroups = data.groups;
    if (Array.isArray(data && data.devices)) state.mikrotikDevices = data.devices;

    document.getElementById("mt-enabled").checked = Boolean(c.enabled);
    document.getElementById("mt-url").value = c.url || "";
    document.getElementById("mt-domain-suffix").value = c.domain_suffix || "";
    document.getElementById("mt-username").value = c.username || "";
    document.getElementById("mt-password").value = "";
    document.getElementById("mt-pwd-hint").textContent = data && data.has_password ? "(gespeichert — leer lassen zum Behalten)" : "";
    document.getElementById("mt-interval").value = String(c.interval_seconds || 60);
    document.getElementById("mt-skip-tls").checked = c.insecure_skip_verify !== false;
    document.getElementById("mt-sync-dhcp").checked = c.sync_dhcp_leases !== false;
    document.getElementById("mt-register-dns").checked = c.register_dns !== false;
    document.getElementById("mt-bound-only").checked = c.include_bound_only !== false;
    document.getElementById("mt-use-comment").checked = Boolean(c.use_comment_as_name);
    const wbCb = document.getElementById("mt-write-back-comments");
    if (wbCb) wbCb.checked = Boolean(c.write_back_comments);
    document.getElementById("mt-sync-static").checked = Boolean(c.sync_static_dns);
    const arpCb = document.getElementById("mt-sync-arp");
    if (arpCb) arpCb.checked = Boolean(c.sync_arp);
    const nbCb = document.getElementById("mt-sync-neighbors");
    if (nbCb) nbCb.checked = Boolean(c.sync_neighbors);
    document.getElementById("mt-allowed-servers").value = (c.allowed_servers || []).join(", ");
    document.getElementById("mt-allowed-cidrs").value = (c.allowed_cidrs || []).join(", ");

    const chipsEl = document.getElementById("mt-server-chips");
    if (chipsEl) {
      const avail = st.available_servers || [];
      if (avail.length) {
        const activeSet = new Set((c.allowed_servers || []).map((s) => s.toLowerCase()));
        chipsEl.classList.remove("hidden");
        chipsEl.innerHTML =
          `<span class="muted" style="font-size:12px">Erkannte DHCP-Server:</span> ` +
          avail
            .map((srv) => {
              const on = activeSet.has(srv.toLowerCase());
              return `<button type="button" class="chip-btn ${on ? "chip-encrypted" : ""}" data-mt-server-chip="${escapeHtml(srv)}" title="Klicken zum Hinzufügen/Entfernen">${on ? "✓ " : "+ "}${escapeHtml(srv)}</button>`;
            })
            .join("");
      } else {
        chipsEl.classList.add("hidden");
        chipsEl.innerHTML = "";
      }
    }

    document.getElementById("mt-sum-leases").textContent =
      st.filtered_out_count > 0
        ? `${formatNumber(st.lease_count || 0)} (${formatNumber(st.filtered_out_count)} gefiltert)`
        : formatNumber(st.lease_count || 0);
    document.getElementById("mt-sum-dns").textContent = formatNumber(st.dns_record_count || 0);
    const sumArp = document.getElementById("mt-sum-arp");
    if (sumArp) {
      sumArp.textContent =
        st.static_ip_count > 0
          ? `${formatNumber(st.arp_count || 0)} (${formatNumber(st.static_ip_count)} fest)`
          : formatNumber(st.arp_count || 0);
    }
    const sumNb = document.getElementById("mt-sum-neighbors");
    if (sumNb) {
      sumNb.textContent = formatNumber(st.neighbor_count || 0);
    }
    document.getElementById("mt-sum-static").textContent = formatNumber(st.static_dns_count || 0);
    document.getElementById("mt-sum-last").textContent = st.last_success ? formatTime(st.last_success) : "—";

    const navBadge = document.getElementById("nav-mikrotik-badge");
    if (navBadge) navBadge.textContent = c.enabled ? String(st.lease_count || 0) : "Aus";

    const badge = document.getElementById("mt-status-badge");
    const box = document.getElementById("mt-status-box");
    box.classList.remove("hidden", "ok", "warn", "err");

    if (!c.enabled) {
      badge.className = "badge badge-type";
      badge.textContent = "Deaktiviert";
      box.classList.add("hidden");
    } else if (st.last_error) {
      badge.className = "badge badge-blocked";
      badge.textContent = "Sync-Fehler";
      box.classList.add("err");
      box.innerHTML = `<strong>MikroTik-Fehler:</strong> ${escapeHtml(st.last_error)}`;
    } else if (st.last_success) {
      badge.className = "badge badge-allowed";
      badge.textContent = `Verbunden · ${st.lease_count || 0} Leases`;
      box.classList.add("ok");
      const extraInfo = [];
      if (st.arp_count > 0) extraInfo.push(`${st.arp_count} ARP (${st.static_ip_count || 0} feste IPs)`);
      if (st.neighbor_count > 0) extraInfo.push(`${st.neighbor_count} Nachbarn`);
      box.innerHTML = `<strong>Aktiv:</strong> Verbunden mit <code>${escapeHtml(c.url)}</code> · ${st.lease_count || 0} DHCP-Leases, ${st.dns_record_count || 0} DNS-Namen${extraInfo.length ? ", " + extraInfo.join(", ") : ""} (zuletzt ${escapeHtml(formatDateTime(st.last_success))}).`;
    } else {
      badge.className = "badge badge-error";
      badge.textContent = "Warte auf ersten Sync";
      box.classList.add("warn");
      box.innerHTML = `Aktiviert — klicke auf <strong>„Verbindung testen &amp; jetzt synchronisieren“</strong> oder warte auf den nächsten Intervall.`;
    }

    renderMikroTikLeases();
    renderMikroTikARP();
    renderMikroTikNeighbors();
    const wizIp = document.getElementById("mt-wiz-ip");
    if (wizIp && !wizIp.value && window.location.hostname && /^\d+\.\d+\.\d+\.\d+$/.test(window.location.hostname)) {
      wizIp.value = window.location.hostname;
    }
    updateMikroTikRedirectWizard();
  }

  async function loadMikroTik() {
    try {
      const data = await api("/api/mikrotik");
      renderMikroTik(data);
    } catch (err) {
      toast(`MikroTik-Status konnte nicht geladen werden: ${err.message}`, "error");
    }
  }

  // --- Theme Switcher (Dark / Light) ---
  function applyTheme(theme) {
    const isLight = theme === "light";
    if (isLight) {
      document.documentElement.dataset.theme = "light";
    } else {
      delete document.documentElement.dataset.theme;
    }
    const sun = document.getElementById("theme-icon-sun");
    const moon = document.getElementById("theme-icon-moon");
    const btn = document.getElementById("btn-theme-toggle");
    if (sun && moon) {
      sun.classList.toggle("hidden", !isLight);
      moon.classList.toggle("hidden", isLight);
    }
    if (btn) {
      btn.title = isLight ? "Zu Dark-Mode wechseln" : "Zu Light-Mode wechseln";
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem("localdns_theme") || "dark";
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved);
    const btn = document.getElementById("btn-theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
        applyTheme(next);
        try {
          localStorage.setItem("localdns_theme", next);
        } catch (_) {
          // ignore storage errors
        }
      });
    }
  }

  // --- Event Binding ---
  function init() {
    initTheme();
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // Timed pause controls
    const pauseBtn = document.getElementById("btn-pause-menu");
    const pausePopover = document.getElementById("pause-popover");
    pauseBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      pausePopover.classList.toggle("hidden");
    });
    document.addEventListener("click", (e) => {
      if (!e.target.closest("#pause-menu-wrap")) {
        pausePopover.classList.add("hidden");
      }
    });
    pausePopover.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-pause-sec]");
      if (!btn) return;
      pauseBlocking(parseInt(btn.dataset.pauseSec, 10));
    });
    document.getElementById("pause-custom-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const mins = parseInt(document.getElementById("pause-custom-minutes").value, 10);
      if (!mins || mins < 1) return;
      pauseBlocking(mins * 60);
    });
    document.getElementById("btn-resume-blocking").addEventListener("click", () => pauseBlocking(0));

    // Global blocking switch
    document.getElementById("global-blocking-toggle").addEventListener("change", async (e) => {
      const enabled = e.target.checked;
      e.target.disabled = true;
      try {
        const res = await api("/api/blocking/toggle", {
          method: "POST",
          body: JSON.stringify({ enabled }),
        });
        updateGlobalHeader(res);
        const csSuffix = formatClusterSyncSuffix(res.cluster_sync);
        toast((enabled ? "DNS-Blocking aktiviert" : "DNS-Blocking dauerhaft deaktiviert") + csSuffix, enabled ? "success" : "warning");
        loadStatus();
      } catch (err) {
        e.target.checked = !enabled;
        toast(err.message, "error");
      } finally {
        e.target.disabled = false;
      }
    });

    // Domain test
    document.getElementById("test-domain-form").addEventListener("submit", handleTestDomain);

    // Blocklist category filters
    const blSearchEl = document.getElementById("blocklist-search");
    if (blSearchEl) {
      blSearchEl.addEventListener("input", (e) => {
        state.blocklistSearch = e.target.value;
        renderBlocklists();
      });
    }

    document.getElementById("blocklist-category-filters").addEventListener("click", (e) => {
      const pill = e.target.closest(".pill");
      if (!pill) return;
      state.blocklistCategory = pill.dataset.category;
      document.querySelectorAll("#blocklist-category-filters .pill").forEach((p) => {
        p.classList.toggle("active", p === pill);
      });
      renderBlocklists();
    });

    const blGrid = document.getElementById("blocklist-grid");
    blGrid.addEventListener("change", handleBlocklistGridAction);
    blGrid.addEventListener("click", handleBlocklistGridAction);
    document.getElementById("btn-refresh-all").addEventListener("click", handleRefreshAllBlocklists);
    document.getElementById("add-blocklist-form").addEventListener("submit", handleAddBlocklist);

    // Devices & Groups subtabs and actions
    document.getElementById("devices-subtabs").addEventListener("click", (e) => {
      const pill = e.target.closest(".pill");
      if (!pill) return;
      switchDevicesSubtab(pill.dataset.subtab);
    });

    document.getElementById("btn-scan-arp").addEventListener("click", async (e) => {
      const btn = e.target;
      btn.disabled = true;
      btn.textContent = "Scanne...";
      try {
        await api("/api/devices/scan", { method: "POST" });
        await loadDevicesAndGroups();
        toast("ARP-Tabelle aktualisiert", "success");
      } catch (err) {
        toast(`ARP-Scan fehlgeschlagen: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Netzwerk scannen (ARP)";
      }
    });

    // Create group service chip toggle
    document.getElementById("create-group-services").addEventListener("click", (e) => {
      const chip = e.target.closest("[data-create-svc]");
      if (!chip) return;
      const id = chip.dataset.createSvc;
      if (state.createGroupServices.has(id)) {
        state.createGroupServices.delete(id);
      } else {
        state.createGroupServices.add(id);
      }
      renderCreateGroupServices();
    });

    // Create group submit
    document.getElementById("create-group-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        name: document.getElementById("grp-name").value.trim(),
        description: document.getElementById("grp-desc").value.trim(),
        blocked_services: Array.from(state.createGroupServices),
        custom_blocked: parseDomainInput(document.getElementById("grp-custom").value),
        bypass_blocklists: document.getElementById("grp-bypass").checked,
        safe_search: document.getElementById("grp-safesearch").checked,
        youtube_restricted: document.getElementById("grp-yt-restrict").value,
      };
      try {
        await api("/api/groups", { method: "POST", body: JSON.stringify(payload) });
        e.target.reset();
        state.createGroupServices.clear();
        toast(`Gruppe "${payload.name}" erstellt`, "success");
        await loadDevicesAndGroups();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Existing group card actions (edit, add/remove member, 1-click service toggle, custom domains, bypass, delete)
    const groupsGrid = document.getElementById("groups-grid");
    groupsGrid.addEventListener("click", async (e) => {
      const editBtn = e.target.closest("[data-grp-edit]");
      if (editBtn) {
        const grpId = editBtn.dataset.grpEdit;
        state.editingGroupId = state.editingGroupId === grpId ? null : grpId;
        renderGroups();
        return;
      }

      const cancelEditBtn = e.target.closest("[data-grp-edit-cancel]");
      if (cancelEditBtn) {
        state.editingGroupId = null;
        renderGroups();
        return;
      }

      const saveEditBtn = e.target.closest("[data-grp-edit-save]");
      if (saveEditBtn) {
        const grpId = saveEditBtn.dataset.grpEditSave;
        const grp = state.groups.find((g) => g.id === grpId);
        const nameInput = groupsGrid.querySelector(`[data-grp-edit-name="${CSS.escape(grpId)}"]`);
        const descInput = groupsGrid.querySelector(`[data-grp-edit-desc="${CSS.escape(grpId)}"]`);
        if (!grp || !nameInput) return;
        const newName = nameInput.value.trim();
        if (!newName) {
          toast("Gruppenname darf nicht leer sein", "error");
          return;
        }
        state.editingGroupId = null;
        await saveGroupUpdate(
          { ...grp, name: newName, description: descInput ? descInput.value.trim() : "" },
          `Gruppe "${newName}" aktualisiert`
        );
        return;
      }

      const removeMemberBtn = e.target.closest("[data-grp-remove-mac]");
      if (removeMemberBtn) {
        const grpId = removeMemberBtn.dataset.grpId;
        const mac = removeMemberBtn.dataset.grpRemoveMac;
        try {
          await api(`/api/groups/${encodeURIComponent(grpId)}/devices/${encodeURIComponent(mac)}`, {
            method: "DELETE",
          });
          toast("Gerät aus Gruppe entfernt", "success");
          await loadDevicesAndGroups();
          loadDeviceDropdown();
        } catch (err) {
          toast(`Fehler beim Entfernen: ${err.message}`, "error");
        }
        return;
      }

      const addMemberBtn = e.target.closest("[data-grp-add-btn]");
      if (addMemberBtn) {
        const grpId = addMemberBtn.dataset.grpAddBtn;
        const sel = groupsGrid.querySelector(`[data-grp-add-select="${CSS.escape(grpId)}"]`);
        const manualRow = groupsGrid.querySelector(`[data-grp-manual-row="${CSS.escape(grpId)}"]`);
        if (!sel) return;
        const val = sel.value;
        if (!val) {
          toast("Bitte zuerst ein Gerät auswählen", "warning");
          return;
        }
        if (val === "__manual__") {
          if (manualRow) {
            manualRow.classList.remove("hidden");
            const macIn = groupsGrid.querySelector(`[data-grp-manual-mac="${CSS.escape(grpId)}"]`);
            if (macIn) macIn.focus();
          }
          return;
        }
        const opt = sel.options[sel.selectedIndex];
        const ip = opt && opt.dataset ? opt.dataset.ip || "" : "";
        const devName = opt && opt.dataset ? opt.dataset.name || "" : "";
        try {
          await api(`/api/groups/${encodeURIComponent(grpId)}/devices`, {
            method: "POST",
            body: JSON.stringify({ mac: val, name: devName, last_ip: ip }),
          });
          toast("Gerät zur Gruppe hinzugefügt", "success");
          await loadDevicesAndGroups();
          loadDeviceDropdown();
        } catch (err) {
          toast(`Fehler beim Hinzufügen: ${err.message}`, "error");
        }
        return;
      }

      const manualAddBtn = e.target.closest("[data-grp-manual-add]");
      if (manualAddBtn) {
        const grpId = manualAddBtn.dataset.grpManualAdd;
        const nameIn = groupsGrid.querySelector(`[data-grp-manual-name="${CSS.escape(grpId)}"]`);
        const macIn = groupsGrid.querySelector(`[data-grp-manual-mac="${CSS.escape(grpId)}"]`);
        const mac = macIn ? macIn.value.trim() : "";
        const name = nameIn ? nameIn.value.trim() : "";
        if (!mac) {
          toast("Bitte eine MAC-Adresse eingeben", "error");
          return;
        }
        try {
          await api(`/api/groups/${encodeURIComponent(grpId)}/devices`, {
            method: "POST",
            body: JSON.stringify({ mac, name }),
          });
          toast("Gerät gespeichert und zur Gruppe hinzugefügt", "success");
          await loadDevicesAndGroups();
          loadDeviceDropdown();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const schedDayBtn = e.target.closest("[data-sched-day]");
      if (schedDayBtn) {
        schedDayBtn.classList.toggle("active");
        return;
      }

      const schedPresetBtn = e.target.closest("[data-sched-preset]");
      if (schedPresetBtn) {
        const grpId = schedPresetBtn.dataset.grpId;
        const preset = schedPresetBtn.dataset.schedPreset;
        const want =
          preset === "weekdays"
            ? new Set([1, 2, 3, 4, 5])
            : preset === "weekend"
            ? new Set([0, 6])
            : new Set([0, 1, 2, 3, 4, 5, 6]);
        groupsGrid.querySelectorAll(`[data-sched-day][data-grp-id="${CSS.escape(grpId)}"]`).forEach((btn) => {
          btn.classList.toggle("active", want.has(parseInt(btn.dataset.schedDay, 10)));
        });
        return;
      }

      const schedSaveBtn = e.target.closest("[data-sched-save]");
      if (schedSaveBtn) {
        const grpId = schedSaveBtn.dataset.schedSave;
        const grp = state.groups.find((g) => g.id === grpId);
        if (!grp) return;
        const schedule = readScheduleFromCard(groupsGrid, grpId);
        await saveGroupUpdate({ ...grp, schedule }, `Zeitplan für "${grp.name}" gespeichert`);
        return;
      }

      const svcBtn = e.target.closest("[data-grp-toggle-svc]");
      if (svcBtn) {
        const grpId = svcBtn.dataset.grpId;
        const svcId = svcBtn.dataset.grpToggleSvc;
        const grp = state.groups.find((g) => g.id === grpId);
        if (!grp) return;
        const set = new Set(grp.blocked_services || []);
        let msg;
        const svcObj = state.services.find((s) => s.id === svcId);
        const svcName = svcObj ? svcObj.name : svcId;
        if (set.has(svcId)) {
          set.delete(svcId);
          msg = `${svcName} in "${grp.name}" wieder erlaubt`;
        } else {
          set.add(svcId);
          msg = `${svcName} in "${grp.name}" deaktiviert`;
        }
        await saveGroupUpdate({ ...grp, blocked_services: Array.from(set) }, msg);
        return;
      }

      const saveCustomBtn = e.target.closest("[data-grp-save-custom]");
      if (saveCustomBtn) {
        const grpId = saveCustomBtn.dataset.grpSaveCustom;
        const grp = state.groups.find((g) => g.id === grpId);
        const input = groupsGrid.querySelector(`[data-grp-custom-input="${CSS.escape(grpId)}"]`);
        if (!grp || !input) return;
        await saveGroupUpdate(
          { ...grp, custom_blocked: parseDomainInput(input.value) },
          `Gesperrte Domains für "${grp.name}" gespeichert`
        );
        return;
      }

      const saveAllowedBtn = e.target.closest("[data-grp-save-allowed]");
      if (saveAllowedBtn) {
        const grpId = saveAllowedBtn.dataset.grpSaveAllowed;
        const grp = state.groups.find((g) => g.id === grpId);
        const input = groupsGrid.querySelector(`[data-grp-allowed-input="${CSS.escape(grpId)}"]`);
        if (!grp || !input) return;
        await saveGroupUpdate(
          { ...grp, custom_allowed: parseDomainInput(input.value) },
          `Gruppen-Whitelist für "${grp.name}" gespeichert`
        );
        return;
      }

      const tempGrpBtn = e.target.closest("[data-grp-temp-bypass]");
      if (tempGrpBtn) {
        const grpId = tempGrpBtn.dataset.grpTempBypass;
        const mins = parseInt(tempGrpBtn.dataset.mins, 10) || 15;
        const grp = state.groups.find((g) => g.id === grpId);
        try {
          const res = await api("/api/temp-allows", {
            method: "POST",
            body: JSON.stringify({
              domain: "*",
              group_id: grpId,
              duration_minutes: mins,
              note: `Gruppe "${grp ? grp.name : grpId}" freigegeben`,
            }),
          });
          toast(`Gruppe "${grp ? grp.name : grpId}" für ${mins} Minuten freigegeben${formatClusterSyncSuffix(res.cluster_sync)}`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const budgetToggleAddBtn = e.target.closest("[data-budget-add-toggle]");
      if (budgetToggleAddBtn) {
        const gid = budgetToggleAddBtn.dataset.budgetAddToggle;
        const form = groupsGrid.querySelector(`[data-budget-add-form="${CSS.escape(gid)}"]`);
        if (form) form.classList.toggle("hidden");
        return;
      }

      const budgetSvcBtn = e.target.closest("[data-budget-svc-pick]");
      if (budgetSvcBtn) {
        budgetSvcBtn.classList.toggle("blocked");
        return;
      }

      const budgetSaveNewBtn = e.target.closest("[data-budget-save-new]");
      if (budgetSaveNewBtn) {
        const gid = budgetSaveNewBtn.dataset.budgetSaveNew;
        const grp = state.groups.find((g) => g.id === gid);
        if (!grp) return;
        const nameEl = groupsGrid.querySelector(`[data-budget-name="${CSS.escape(gid)}"]`);
        const minsEl = groupsGrid.querySelector(`[data-budget-mins="${CSS.escape(gid)}"]`);
        const weekEl = groupsGrid.querySelector(`[data-budget-week-mins="${CSS.escape(gid)}"]`);
        const monthEl = groupsGrid.querySelector(`[data-budget-month-mins="${CSS.escape(gid)}"]`);
        const domEl = groupsGrid.querySelector(`[data-budget-domains="${CSS.escape(gid)}"]`);
        const notifyEl = groupsGrid.querySelector(`[data-budget-notify="${CSS.escape(gid)}"]`);
        const selectedSvcs = Array.from(
          groupsGrid.querySelectorAll(`[data-budget-add-form="${CSS.escape(gid)}"] [data-budget-svc-pick].blocked`)
        ).map((b) => b.dataset.budgetSvcPick);
        const customDomains = parseDomainInput(domEl ? domEl.value : "");
        const dailyMinutes = Math.max(0, parseInt(minsEl ? minsEl.value : "0", 10) || 0);
        const weeklyMinutes = Math.max(0, parseInt(weekEl ? weekEl.value : "0", 10) || 0);
        const monthlyMinutes = Math.max(0, parseInt(monthEl ? monthEl.value : "0", 10) || 0);
        if (!selectedSvcs.length && !customDomains.length) {
          toast("Bitte mindestens einen Dienst oder eine Domain für das Zeitbudget auswählen.", "error");
          return;
        }
        if (dailyMinutes === 0 && weeklyMinutes === 0 && monthlyMinutes === 0) {
          toast("Bitte mindestens ein Tages-, Wochen- oder Monatslimit (> 0 Min.) angeben.", "error");
          return;
        }
        const nextBudgets = [...(grp.time_budgets || [])];
        nextBudgets.push({
          id: "",
          name: (nameEl && nameEl.value.trim()) || "Zeitbudget",
          services: selectedSvcs,
          custom_domains: customDomains,
          daily_minutes: dailyMinutes,
          weekly_minutes: weeklyMinutes,
          monthly_minutes: monthlyMinutes,
          enabled: true,
          notify_on_exhausted: Boolean(notifyEl && notifyEl.checked),
        });
        try {
          const res = await api(`/api/groups/${encodeURIComponent(gid)}/budgets`, {
            method: "PUT",
            body: JSON.stringify({ time_budgets: nextBudgets }),
          });
          toast(`Zeitbudget gespeichert${formatClusterSyncSuffix(res.cluster_sync)}`, "success");
          await loadDevicesAndGroups();
          await loadDashboardGroups();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const budgetBonusBtn = e.target.closest("[data-budget-bonus]");
      if (budgetBonusBtn) {
        const gid = budgetBonusBtn.dataset.grpId;
        const bid = budgetBonusBtn.dataset.budgetBonus;
        const mins = parseInt(budgetBonusBtn.dataset.mins, 10) || 15;
        try {
          const res = await api(`/api/groups/${encodeURIComponent(gid)}/budgets/${encodeURIComponent(bid)}/bonus`, {
            method: "POST",
            body: JSON.stringify({ minutes: mins }),
          });
          toast(`+${mins} Bonusminuten gewährt${formatClusterSyncSuffix(res.cluster_sync)}`, "success");
          await loadDevicesAndGroups();
          await loadDashboardGroups();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const budgetResetBtn = e.target.closest("[data-budget-reset]");
      if (budgetResetBtn) {
        const gid = budgetResetBtn.dataset.grpId;
        const bid = budgetResetBtn.dataset.budgetReset;
        try {
          const res = await api(`/api/groups/${encodeURIComponent(gid)}/budgets/${encodeURIComponent(bid)}/reset`, {
            method: "POST",
            body: JSON.stringify({}),
          });
          toast(`Tageskontingent zurückgesetzt${formatClusterSyncSuffix(res.cluster_sync)}`, "success");
          await loadDevicesAndGroups();
          await loadDashboardGroups();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const budgetToggleBtn = e.target.closest("[data-budget-toggle]");
      if (budgetToggleBtn) {
        const gid = budgetToggleBtn.dataset.grpId;
        const bid = budgetToggleBtn.dataset.budgetToggle;
        const grp = state.groups.find((g) => g.id === gid);
        if (!grp) return;
        const nextBudgets = (grp.time_budgets || []).map((b) => (b.id === bid ? { ...b, enabled: !b.enabled } : b));
        try {
          const res = await api(`/api/groups/${encodeURIComponent(gid)}/budgets`, {
            method: "PUT",
            body: JSON.stringify({ time_budgets: nextBudgets }),
          });
          toast(`Zeitbudget aktualisiert${formatClusterSyncSuffix(res.cluster_sync)}`, "success");
          await loadDevicesAndGroups();
          await loadDashboardGroups();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const budgetDelBtn = e.target.closest("[data-budget-delete]");
      if (budgetDelBtn) {
        const gid = budgetDelBtn.dataset.grpId;
        const bid = budgetDelBtn.dataset.budgetDelete;
        const grp = state.groups.find((g) => g.id === gid);
        if (!grp) return;
        if (!confirm("Dieses Zeitbudget wirklich löschen?")) return;
        const nextBudgets = (grp.time_budgets || []).filter((b) => b.id !== bid);
        try {
          const res = await api(`/api/groups/${encodeURIComponent(gid)}/budgets`, {
            method: "PUT",
            body: JSON.stringify({ time_budgets: nextBudgets }),
          });
          toast(`Zeitbudget gelöscht${formatClusterSyncSuffix(res.cluster_sync)}`, "success");
          await loadDevicesAndGroups();
          await loadDashboardGroups();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delBtn = e.target.closest("[data-grp-delete]");
      if (delBtn) {
        const grpId = delBtn.dataset.grpDelete;
        const grp = state.groups.find((g) => g.id === grpId);
        if (!confirm(`Gruppe "${grp ? grp.name : grpId}" wirklich löschen?`)) return;
        try {
          await api(`/api/groups/${encodeURIComponent(grpId)}`, { method: "DELETE" });
          toast("Gruppe gelöscht", "success");
          await loadDevicesAndGroups();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    groupsGrid.addEventListener("change", async (e) => {
      const addSel = e.target.closest("[data-grp-add-select]");
      if (addSel) {
        const grpId = addSel.dataset.grpAddSelect;
        const manualRow = groupsGrid.querySelector(`[data-grp-manual-row="${CSS.escape(grpId)}"]`);
        if (manualRow) {
          manualRow.classList.toggle("hidden", addSel.value !== "__manual__");
        }
        return;
      }

      const schedToggle = e.target.closest("[data-sched-enabled]");
      if (schedToggle) {
        const grpId = schedToggle.dataset.schedEnabled;
        const grp = state.groups.find((g) => g.id === grpId);
        const controls = groupsGrid.querySelector(`[data-sched-controls="${CSS.escape(grpId)}"]`);
        if (controls) {
          controls.classList.toggle("hidden", !schedToggle.checked);
        }
        if (grp && !schedToggle.checked) {
          const schedule = readScheduleFromCard(groupsGrid, grpId);
          schedule.enabled = false;
          await saveGroupUpdate({ ...grp, schedule }, `Zeitplan für "${grp.name}" deaktiviert (jetzt 24/7 aktiv)`);
        }
        return;
      }

      const safeSearchInput = e.target.closest("[data-grp-safesearch]");
      if (safeSearchInput) {
        const grpId = safeSearchInput.dataset.grpSafesearch;
        const grp = state.groups.find((g) => g.id === grpId);
        if (!grp) return;
        await saveGroupUpdate(
          { ...grp, safe_search: safeSearchInput.checked },
          safeSearchInput.checked
            ? `SafeSearch für "${grp.name}" aktiviert`
            : `SafeSearch für "${grp.name}" deaktiviert`
        );
        return;
      }

      const ytSelect = e.target.closest("[data-grp-yt-restrict]");
      if (ytSelect) {
        const grpId = ytSelect.dataset.grpYtRestrict;
        const grp = state.groups.find((g) => g.id === grpId);
        if (!grp) return;
        const mode = ytSelect.value;
        const label = mode === "strict" ? "Streng" : mode === "moderate" ? "Moderat" : "Aus";
        await saveGroupUpdate(
          { ...grp, youtube_restricted: mode },
          `YouTube Restricted Mode für "${grp.name}": ${label}`
        );
        return;
      }

      const portalReqInput = e.target.closest("[data-grp-portal-req]");
      if (portalReqInput) {
        const grpId = portalReqInput.dataset.grpPortalReq;
        const grp = state.groups.find((g) => g.id === grpId);
        if (!grp) return;
        await saveGroupUpdate(
          { ...grp, allow_portal_requests: portalReqInput.checked },
          portalReqInput.checked
            ? `"${grp.name}" ist jetzt im Geräte-Portal (/blocked) auswählbar`
            : `"${grp.name}" ist im Geräte-Portal (/blocked) ausgeblendet`
        );
        return;
      }

      const bypassInput = e.target.closest("[data-grp-bypass]");
      if (!bypassInput) return;
      const grpId = bypassInput.dataset.grpBypass;
      const grp = state.groups.find((g) => g.id === grpId);
      if (!grp) return;
      await saveGroupUpdate(
        { ...grp, bypass_blocklists: bypassInput.checked },
        bypassInput.checked
          ? `"${grp.name}" umgeht jetzt globale Blocklisten`
          : `"${grp.name}" nutzt wieder globale Blocklisten`
      );
    });

    // Device form & tables
    document.getElementById("device-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const groupIDs = Array.from(document.querySelectorAll('#device-group-checkboxes input[name="dev-group"]:checked')).map(
        (el) => el.value
      );
      const payload = {
        name: document.getElementById("dev-name").value.trim(),
        mac: document.getElementById("dev-mac").value.trim(),
        group_ids: groupIDs,
        last_ip: document.getElementById("dev-last-ip").value.trim(),
        notes: document.getElementById("dev-notes").value.trim(),
      };
      try {
        const res = await api("/api/devices", { method: "POST", body: JSON.stringify(payload) });
        if (res && res.mikrotik_comment_error) {
          toast(`Gerät gespeichert, aber MikroTik-Kommentar fehlgeschlagen: ${res.mikrotik_comment_error}`, "error");
        } else if (res && res.mikrotik_comment_ok) {
          toast(`Gerät "${payload.name}" gespeichert & an MikroTik übertragen`, "success");
        } else {
          toast(`Gerät "${payload.name}" gespeichert`, "success");
        }
        resetDeviceForm();
        await loadDevicesAndGroups();
        loadDeviceDropdown();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-device-cancel").addEventListener("click", resetDeviceForm);

    document.getElementById("discovered-devices-tbody").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-pick-mac]");
      if (!btn) return;
      fillDeviceForm(btn.dataset.pickMac, btn.dataset.pickIp, btn.dataset.pickName);
    });

    document.getElementById("registered-devices-tbody").addEventListener("click", async (e) => {
      const tempDevBtn = e.target.closest("[data-dev-temp-bypass]");
      if (tempDevBtn) {
        const mac = tempDevBtn.dataset.devTempBypass;
        const name = tempDevBtn.dataset.devName || mac;
        try {
          await api("/api/temp-allows", {
            method: "POST",
            body: JSON.stringify({
              domain: "*",
              device_mac: mac,
              duration_minutes: 15,
              note: `Gerät "${name}" freigegeben`,
            }),
          });
          toast(`Gerät "${name}" für 15 Minuten freigegeben`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const editBtn = e.target.closest("[data-edit-device]");
      if (editBtn) {
        fillDeviceForm(editBtn.dataset.editDevice);
        return;
      }
      const delBtn = e.target.closest("[data-del-device]");
      if (delBtn) {
        const mac = delBtn.dataset.delDevice;
        if (!confirm(`Gerät (${mac}) wirklich entfernen?`)) return;
        try {
          await api(`/api/devices/${encodeURIComponent(mac)}`, { method: "DELETE" });
          toast("Gerät entfernt", "success");
          await loadDevicesAndGroups();
          loadDeviceDropdown();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // Query log controls
    let searchDebounce = null;
    const reloadQueriesAndStream = () => {
      loadQueries();
      if (document.getElementById("query-live-stream")?.checked) {
        startQueryStream();
      }
    };
    document.getElementById("query-search").addEventListener("input", (e) => {
      state.querySearch = e.target.value;
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(reloadQueriesAndStream, 200);
    });
    document.getElementById("query-range")?.addEventListener("change", (e) => {
      state.queryRange = e.target.value;
      loadQueries();
    });
    document.getElementById("query-group")?.addEventListener("change", (e) => {
      state.queryGroup = e.target.value;
      reloadQueriesAndStream();
    });
    document.getElementById("query-live-stream")?.addEventListener("change", (e) => {
      if (e.target.checked) {
        startQueryStream();
      } else {
        stopQueryStream();
      }
    });

    document.getElementById("query-status-filters").addEventListener("click", (e) => {
      const pill = e.target.closest(".pill");
      if (!pill) return;
      state.queryStatus = pill.dataset.status;
      document.querySelectorAll("#query-status-filters .pill").forEach((p) => {
        p.classList.toggle("active", p === pill);
      });
      reloadQueriesAndStream();
    });

    document.getElementById("btn-refresh-queries").addEventListener("click", loadQueries);
    document.getElementById("btn-clear-queries").addEventListener("click", async () => {
      if (!confirm("Query-Log (inkl. Platten-Verlauf) und Statistiken wirklich zurücksetzen?")) return;
      try {
        await api("/api/queries", { method: "DELETE" });
        toast("Query-Log geleert", "success");
        loadQueries();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });
    document.getElementById("querylog-tbody").addEventListener("click", handleQuickDomainAction);

    // Temporary allows form & delete
    document.getElementById("add-temp-allow-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        domain: document.getElementById("ta-domain").value.trim(),
        duration_minutes: parseInt(document.getElementById("ta-duration").value, 10) || 15,
        group_id: document.getElementById("ta-group").value,
        device_mac: document.getElementById("ta-device").value,
        note: document.getElementById("ta-note").value.trim(),
      };
      try {
        await api("/api/temp-allows", { method: "POST", body: JSON.stringify(payload) });
        document.getElementById("ta-domain").value = "";
        document.getElementById("ta-note").value = "";
        toast(`Temporäre Freigabe (${payload.domain}) für ${payload.duration_minutes} Min. aktiv`, "success");
        loadTempAllows();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("temp-allows-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-del-temp-allow]");
      if (!btn) return;
      const id = btn.dataset.delTempAllow;
      try {
        await api(`/api/temp-allows/${encodeURIComponent(id)}`, { method: "DELETE" });
        toast("Temporäre Freigabe beendet", "success");
        loadTempAllows();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Whitelist & Blacklist forms
    document.getElementById("add-whitelist-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("whitelist-input");
      const domain = input.value.trim();
      if (!domain) return;
      try {
        await api("/api/whitelist", { method: "POST", body: JSON.stringify({ domain }) });
        input.value = "";
        toast(`${domain} freigegeben`, "success");
        loadDomains();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("add-blacklist-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("blacklist-input");
      const domain = input.value.trim();
      if (!domain) return;
      try {
        await api("/api/blacklist", { method: "POST", body: JSON.stringify({ domain }) });
        input.value = "";
        toast(`${domain} gesperrt`, "success");
        loadDomains();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-clear-cache-dash").addEventListener("click", clearDNSCache);
    document.getElementById("btn-clear-cache-settings").addEventListener("click", clearDNSCache);

    document.getElementById("add-regex-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("regex-input");
      const pattern = input.value.trim();
      if (!pattern) return;
      try {
        await api("/api/regex-blacklist", { method: "POST", body: JSON.stringify({ pattern }) });
        input.value = "";
        toast(`Regex-Regel "${pattern}" hinzugefügt`, "success");
        loadDomains();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.querySelectorAll("[data-regex-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("regex-input").value = btn.dataset.regexPreset;
        document.getElementById("regex-input").focus();
      });
    });

    document.getElementById("view-domains").addEventListener("click", async (e) => {
      const rxBtn = e.target.closest("[data-remove-regex]");
      if (rxBtn) {
        const pattern = rxBtn.dataset.removeRegex;
        try {
          await api(`/api/regex-blacklist?pattern=${encodeURIComponent(pattern)}`, { method: "DELETE" });
          toast(`Regex "${pattern}" entfernt`, "success");
          loadDomains();
          loadStatus();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const btn = e.target.closest("[data-remove-list]");
      if (!btn) return;
      const listType = btn.dataset.removeList;
      const domain = btn.dataset.domain;
      try {
        await api(`/api/${listType}?domain=${encodeURIComponent(domain)}`, { method: "DELETE" });
        toast(`${domain} entfernt`, "success");
        loadDomains();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Conditional Forwarding
    document.querySelectorAll("[data-cf-domain]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("cf-domain").value = btn.dataset.cfDomain;
        document.getElementById("cf-server").value = btn.dataset.cfServer;
      });
    });

    document.getElementById("add-cf-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        domain: document.getElementById("cf-domain").value.trim(),
        server: document.getElementById("cf-server").value.trim(),
      };
      try {
        await api("/api/conditional-forwards", { method: "POST", body: JSON.stringify(payload) });
        e.target.reset();
        toast(`Conditional Forward *.${payload.domain} → ${payload.server} gespeichert`, "success");
        loadLocalRecords();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("cf-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-del-cf]");
      if (!btn) return;
      const domain = btn.dataset.delCf;
      try {
        await api(`/api/conditional-forwards?domain=${encodeURIComponent(domain)}`, { method: "DELETE" });
        toast(`Forwarding-Regel für ${domain} gelöscht`, "success");
        loadLocalRecords();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Backup Import
    document.getElementById("backup-config-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        enabled: document.getElementById("backup-auto-enabled").checked,
        interval_hours: parseInt(document.getElementById("backup-interval").value, 10) || 24,
        retention_count: parseInt(document.getElementById("backup-retention").value, 10) || 14,
        notify_on_backup: document.getElementById("backup-notify").checked,
      };
      try {
        const res = await api("/api/backups/config", { method: "PUT", body: JSON.stringify(payload) });
        renderBackups(res);
        toast("Auto-Backup-Zeitplan gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-backup-run-now")?.addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Erstelle...";
      try {
        const res = await api("/api/backups/run", { method: "POST" });
        renderBackups(res.status || {});
        toast(`Snapshot ${res.created?.filename || ""} erstellt`, "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("backup-snapshots-tbody")?.addEventListener("click", async (e) => {
      const restBtn = e.target.closest("[data-backup-restore]");
      if (restBtn) {
        const name = restBtn.dataset.backupRestore;
        if (!confirm(`Snapshot "${name}" wirklich wiederherstellen? Vorher wird automatisch ein Sicherheits-Snapshot angelegt.`)) return;
        try {
          const res = await api(`/api/backups/${encodeURIComponent(name)}/restore`, { method: "POST" });
          renderBackups(res.status || {});
          toast(`Snapshot ${name} erfolgreich wiederhergestellt!`, "success");
          loadSettings();
          loadStatus();
        } catch (err) {
          toast(`Wiederherstellung fehlgeschlagen: ${err.message}`, "error");
        }
        return;
      }
      const delBtn = e.target.closest("[data-backup-delete]");
      if (delBtn) {
        const name = delBtn.dataset.backupDelete;
        if (!confirm(`Snapshot "${name}" wirklich löschen?`)) return;
        try {
          const res = await api(`/api/backups/${encodeURIComponent(name)}`, { method: "DELETE" });
          renderBackups(res);
          toast(`Snapshot ${name} gelöscht`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // Global click delegation for Client Detail Modal ("Wer funkt wohin?")
    document.addEventListener("click", (e) => {
      const target = e.target.closest("[data-inspect-client]");
      if (!target) return;
      openClientDetail(target.dataset.inspectClient);
    });
    document.getElementById("btn-client-detail-close")?.addEventListener("click", closeClientDetail);
    document.getElementById("client-detail-modal")?.addEventListener("click", (e) => {
      if (e.target.id === "client-detail-modal") closeClientDetail();
    });
    document.getElementById("client-detail-range")?.addEventListener("change", loadClientDetail);
    document.getElementById("cd-recent-tbody")?.addEventListener("click", handleQuickDomainAction);

    document.getElementById("backup-import-file").addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      if (!confirm(`Backup "${file.name}" importieren und aktuelle Konfiguration ersetzen?`)) {
        e.target.value = "";
        return;
      }
      try {
        const text = await file.text();
        const res = await fetch("/api/backup/import", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "LocalDNS",
          },
          body: text,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        toast("Konfigurations-Backup erfolgreich importiert!", "success");
        loadSettings();
        loadStatus();
      } catch (err) {
        toast(`Import fehlgeschlagen: ${err.message}`, "error");
      } finally {
        e.target.value = "";
      }
    });

    // Local DNS records (with Split-Horizon scope & in-place editing)
    document.getElementById("add-local-record-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const editing = state.editingLocalRecord;
      const payload = {
        domain: document.getElementById("lr-domain").value.trim(),
        type: document.getElementById("lr-type").value,
        value: document.getElementById("lr-value").value.trim(),
        scope: document.getElementById("lr-scope")?.value || "all",
        ttl: parseInt(document.getElementById("lr-ttl").value, 10) || 300,
      };
      if (editing) {
        payload.original_domain = editing.domain;
        payload.original_type = editing.type;
        payload.original_scope = editing.scope;
      }
      try {
        await api("/api/local-records", { method: "POST", body: JSON.stringify(payload) });
        resetLocalRecordForm();
        toast(
          editing ? `Lokaler Eintrag ${payload.domain} aktualisiert` : `Lokaler Eintrag ${payload.domain} gespeichert`,
          "success"
        );
        loadLocalRecords();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    const lrCancelBtn = document.getElementById("btn-lr-cancel");
    if (lrCancelBtn) {
      lrCancelBtn.addEventListener("click", () => resetLocalRecordForm());
    }

    document.getElementById("local-records-tbody").addEventListener("click", async (e) => {
      const editBtn = e.target.closest("[data-edit-record]");
      if (editBtn) {
        const domain = editBtn.dataset.editRecord;
        const type = editBtn.dataset.editType;
        const scope = editBtn.dataset.editScope || "all";
        const rec = (state.localRecords || []).find(
          (r) => r.domain === domain && r.type === type && (r.scope || "all") === scope
        );
        if (rec) startEditLocalRecord(rec);
        return;
      }
      const btn = e.target.closest("[data-del-record]");
      if (!btn) return;
      const domain = btn.dataset.delRecord;
      const type = btn.dataset.delType;
      const scope = btn.dataset.delScope || "all";
      try {
        await api(`/api/local-records?domain=${encodeURIComponent(domain)}&type=${encodeURIComponent(type)}&scope=${encodeURIComponent(scope)}`, {
          method: "DELETE",
        });
        if (
          state.editingLocalRecord &&
          state.editingLocalRecord.domain === domain &&
          state.editingLocalRecord.type === type &&
          state.editingLocalRecord.scope === scope
        ) {
          resetLocalRecordForm();
        }
        toast(`Eintrag ${domain} (${type}) gelöscht`, "success");
        loadLocalRecords();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Settings
    document.querySelectorAll(".chip-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const area = document.getElementById("settings-upstreams");
        const lines = area.value
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        const preset = btn.dataset.preset;
        if (!lines.includes(preset)) {
          lines.push(preset);
          area.value = lines.join("\n");
        }
      });
    });

    document.getElementById("settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const upstreams = document
        .getElementById("settings-upstreams")
        .value.split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const smartUpstreamEnabled = document.getElementById("settings-smart-upstream")?.checked !== false;
      const blockMode = document.getElementById("settings-blockmode").value;
      const blockPageIP = (document.getElementById("settings-blockpage-ip")?.value || "").trim();
      const blockPageURL = (document.getElementById("settings-blockpage-url")?.value || "").trim();
      const routerAddr = document.getElementById("settings-router").value.trim();
      const autoUpdateHours = parseInt(document.getElementById("settings-autoupdate").value, 10) || 0;
      const cacheMaxEntries = parseInt(document.getElementById("settings-cache-max").value, 10) || 4096;
      const cacheMinTTLSec = parseInt(document.getElementById("settings-cache-min-ttl")?.value || "5", 10) || 5;
      const cacheMaxTTLSec = parseInt(document.getElementById("settings-cache-max-ttl")?.value || "3600", 10) || 3600;
      const cacheEnabled = document.getElementById("settings-cache-enabled").checked;
      const cachePrefetchEnabled = document.getElementById("settings-cache-prefetch")?.checked !== false;
      const cacheServeStaleEnabled = document.getElementById("settings-cache-stale")?.checked !== false;
      const queryLogRetentionDays = parseInt(document.getElementById("settings-qlog-days")?.value ?? "7", 10);
      const cnameEl = document.getElementById("settings-cname-cloaking");
      const cnameCloakingEnabled = cnameEl ? cnameEl.checked : true;
      const dnsRebindingProtection = Boolean(document.getElementById("settings-rebinding")?.checked);
      const dnsRebindingAllowlist = parseDomainInput(document.getElementById("settings-rebinding-allow")?.value || "");
      const blockFirefoxCanary = Boolean(document.getElementById("settings-block-firefox-canary")?.checked);
      const blockApplePrivateRelay = Boolean(document.getElementById("settings-block-apple-relay")?.checked);
      const blockDDR = Boolean(document.getElementById("settings-block-ddr")?.checked);
      const dnsACLEnabled = Boolean(document.getElementById("settings-dns-acl-enabled")?.checked);
      const dnsAllowedCIDRs = (document.getElementById("settings-dns-allowed-cidrs")?.value || "")
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      try {
        await api("/api/settings", {
          method: "PUT",
          body: JSON.stringify({
            upstreams,
            smart_upstream_enabled: smartUpstreamEnabled,
            block_mode: blockMode,
            block_page_ip: blockPageIP,
            block_page_url: blockPageURL,
            router_addr: routerAddr,
            auto_update_hours: autoUpdateHours,
            cache_max_entries: cacheMaxEntries,
            cache_min_ttl_sec: cacheMinTTLSec,
            cache_max_ttl_sec: cacheMaxTTLSec,
            cache_enabled: cacheEnabled,
            cache_prefetch_enabled: cachePrefetchEnabled,
            cache_serve_stale_enabled: cacheServeStaleEnabled,
            query_log_retention_days: Number.isNaN(queryLogRetentionDays) ? 7 : queryLogRetentionDays,
            cname_cloaking_enabled: cnameCloakingEnabled,
            dns_rebinding_protection: dnsRebindingProtection,
            dns_rebinding_allowlist: dnsRebindingAllowlist,
            block_firefox_canary: blockFirefoxCanary,
            block_apple_private_relay: blockApplePrivateRelay,
            block_ddr: blockDDR,
            dns_acl_enabled: dnsACLEnabled,
            dns_allowed_cidrs: dnsAllowedCIDRs,
          }),
        });
        toast("Einstellungen gespeichert", "success");
        loadSettings();
        loadStatus();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Server Ports & Service Restart
    document.getElementById("ports-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-ports-save");
      const orig = btn.textContent;
      const payload = {
        dns_addr: document.getElementById("port-dns-addr").value.trim(),
        web_addr: document.getElementById("port-web-addr").value.trim(),
        http_addr: document.getElementById("port-http-addr").value.trim(),
        https_addr: document.getElementById("port-https-addr").value.trim(),
      };
      if (!confirm("Neue Ports speichern und betroffene Dienste jetzt neu starten?")) return;
      btn.disabled = true;
      btn.textContent = "Starte Dienste neu...";
      try {
        const res = await api("/api/settings/ports", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        if (res.warning) {
          toast(`Ports gespeichert, aber Hinweis: ${res.warning}`, "warning");
        } else {
          toast("Ports gespeichert & Dienste erfolgreich neu gestartet!", "success");
        }
        if (res.web_port_changed && res.new_web_port && window.location.protocol === "http:") {
          const targetUrl = `${window.location.protocol}//${window.location.hostname}:${res.new_web_port}${window.location.pathname}`;
          toast(`Leite automatisch um auf ${targetUrl}...`, "info");
          setTimeout(() => {
            window.location.href = targetUrl;
          }, 1100);
          return;
        }
        await loadSettings();
        loadStatus();
      } catch (err) {
        toast(`Port-Wechsel fehlgeschlagen: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("btn-system-restart").addEventListener("click", async (e) => {
      if (!confirm("LocalDNS-Dienst jetzt komplett neu starten?")) return;
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Starte neu...";
      try {
        const res = await api("/api/system/restart", { method: "POST" });
        toast(res.message || "Dienst wird neu gestartet...", "info");
        if (res.mode === "service") {
          setTimeout(() => window.location.reload(), 2500);
        } else {
          await loadSettings();
          loadStatus();
          btn.disabled = false;
          btn.textContent = orig;
        }
      } catch (err) {
        toast(`Neustart fehlgeschlagen: ${err.message}`, "error");
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    // IP Firewall / Blocklists controls (under Remote DNS & DynDNS)
    document.getElementById("ipbl-settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/proxy/ipblock/settings", {
          method: "PUT",
          body: JSON.stringify({
            ip_blocking_enabled: document.getElementById("ipbl-enabled").checked,
            ip_block_action: document.getElementById("ipbl-action").value,
            allow_private_ips: document.getElementById("ipbl-allow-private").checked,
          }),
        });
        toast("IP-Firewall-Einstellungen gespeichert", "success");
        await loadIPBlock();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-ipbl-refresh-all").addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Aktualisiere...";
      try {
        const res = await api("/api/proxy/ipblock/lists/refresh-all", { method: "POST" });
        const results = res.results || [];
        const errs = results.filter((r) => r.error);
        if (errs.length) {
          toast(`${results.length - errs.length}/${results.length} IP-Listen aktualisiert (${errs.length} Fehler)`, "warning");
        } else {
          toast(`${results.length} IP-Blocklist(en) aktualisiert (${formatNumber(res.entry_count)} IPs/CIDRs)`, "success");
        }
        await loadIPBlock();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("ipbl-test-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ip = document.getElementById("ipbl-test-input").value.trim();
      const box = document.getElementById("ipbl-test-result");
      if (!ip) return;
      try {
        const data = await api("/api/proxy/ipblock/test", {
          method: "POST",
          body: JSON.stringify({ ip }),
        });
        const r = data.result || {};
        box.classList.remove("hidden", "res-blocked", "res-allowed", "res-local");
        if (r.whitelisted) {
          box.classList.add("res-allowed");
          box.innerHTML = `<strong>Erlaubt (Whitelist):</strong> <code>${escapeHtml(r.ip)}</code> trifft Regel <code>${escapeHtml(r.matched_rule)}</code>.`;
        } else if (r.private_allow) {
          box.classList.add("res-local");
          box.innerHTML = `<strong>Erlaubt:</strong> <code>${escapeHtml(r.ip)}</code> (${escapeHtml(r.source)}).`;
        } else if (r.blocked) {
          const hint = data.ip_blocking_enabled ? "" : " (Hinweis: IP-Blocker ist aktuell noch deaktiviert)";
          box.classList.add("res-blocked");
          box.innerHTML = `<strong>Blockiert:</strong> <code>${escapeHtml(r.ip)}</code> durch <strong>${escapeHtml(r.source)}</strong> (Eintrag: <code>${escapeHtml(r.matched_rule)}</code>)${escapeHtml(hint)}`;
        } else {
          box.classList.add("res-allowed");
          box.innerHTML = `<strong>Erlaubt:</strong> <code>${escapeHtml(r.ip)}</code> steht auf keiner aktiven IP-Blocklist.`;
        }
      } catch (err) {
        toast(err.message, "error");
      }
    });

    const ipblGrid = document.getElementById("ipbl-grid");
    ipblGrid.addEventListener("change", async (e) => {
      const toggle = e.target.closest('[data-ipbl-action="toggle"]');
      if (!toggle) return;
      const id = toggle.dataset.id;
      const enabled = toggle.checked;
      toggle.disabled = true;
      try {
        const res = await api(`/api/proxy/ipblock/lists/${encodeURIComponent(id)}/toggle`, {
          method: "POST",
          body: JSON.stringify({ enabled }),
        });
        toast(
          enabled
            ? `IP-Liste "${res.blocklist.name}" aktiviert (${formatNumber(res.entry_count)} IPs/CIDRs aktiv)`
            : `IP-Liste "${res.blocklist.name}" deaktiviert`,
          "success"
        );
      } catch (err) {
        toast(`Fehler: ${err.message}`, "error");
      } finally {
        toggle.disabled = false;
        await loadIPBlock();
      }
    });

    ipblGrid.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-ipbl-action]");
      if (!btn || btn.dataset.ipblAction === "toggle") return;
      const id = btn.dataset.id;
      if (btn.dataset.ipblAction === "refresh") {
        btn.disabled = true;
        btn.textContent = "Lädt...";
        try {
          const res = await api(`/api/proxy/ipblock/lists/${encodeURIComponent(id)}/refresh`, { method: "POST" });
          toast(`"${res.blocklist.name}" aktualisiert (${formatNumber(res.blocklist.entry_count)} Einträge)`, "success");
        } catch (err) {
          toast(`Fehler: ${err.message}`, "error");
        } finally {
          await loadIPBlock();
        }
      } else if (btn.dataset.ipblAction === "delete") {
        if (!confirm("Diese benutzerdefinierte IP-Blocklist wirklich entfernen?")) return;
        try {
          await api(`/api/proxy/ipblock/lists/${encodeURIComponent(id)}`, { method: "DELETE" });
          toast("IP-Blocklist entfernt", "success");
          await loadIPBlock();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    document.getElementById("add-ipbl-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        name: document.getElementById("ipbl-add-name").value.trim(),
        category: document.getElementById("ipbl-add-cat").value.trim() || "Custom",
        url: document.getElementById("ipbl-add-url").value.trim(),
        description: document.getElementById("ipbl-add-desc").value.trim(),
        enabled: document.getElementById("ipbl-add-enabled").checked,
      };
      const btn = e.target.querySelector("button[type='submit']");
      btn.disabled = true;
      try {
        const res = await api("/api/proxy/ipblock/lists", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        e.target.reset();
        document.getElementById("ipbl-add-cat").value = "IPv64.net";
        document.getElementById("ipbl-add-enabled").checked = true;
        if (res.warning) {
          toast(`Liste gespeichert, aber Download fehlgeschlagen: ${res.warning}`, "warning");
        } else {
          toast(`IP-Liste "${res.blocklist.name}" hinzugefügt`, "success");
        }
        await loadIPBlock();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("add-manual-ip-bl-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("manual-ip-bl-input");
      const cidr = input.value.trim();
      if (!cidr) return;
      try {
        await api("/api/proxy/ipblock/manual", { method: "POST", body: JSON.stringify({ list: "blacklist", cidr }) });
        input.value = "";
        toast(`${cidr} zur IP-Sperrliste hinzugefügt`, "success");
        await loadIPBlock();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("add-manual-ip-wl-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("manual-ip-wl-input");
      const cidr = input.value.trim();
      if (!cidr) return;
      try {
        await api("/api/proxy/ipblock/manual", { method: "POST", body: JSON.stringify({ list: "whitelist", cidr }) });
        input.value = "";
        toast(`${cidr} zur IP-Whitelist hinzugefügt`, "success");
        await loadIPBlock();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("remote-subtab-ipblock").addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-del-manual-ip]");
      if (delBtn) {
        const cidr = delBtn.dataset.delManualIp;
        const list = delBtn.dataset.manualList;
        try {
          await api(`/api/proxy/ipblock/manual?list=${encodeURIComponent(list)}&cidr=${encodeURIComponent(cidr)}`, {
            method: "DELETE",
          });
          toast(`${cidr} entfernt`, "success");
          await loadIPBlock();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const allowBtn = e.target.closest("[data-allow-ip]");
      if (allowBtn) {
        const ip = allowBtn.dataset.allowIp;
        try {
          await api("/api/proxy/ipblock/manual", { method: "POST", body: JSON.stringify({ list: "whitelist", cidr: ip }) });
          toast(`${ip} zur IP-Whitelist hinzugefügt`, "success");
          await loadIPBlock();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    document.getElementById("btn-ipbl-refresh-events").addEventListener("click", loadIPBlock);

    // Reverse Proxy Attack Guard (Fail2Ban / Rate-Limit / GeoIP)
    document.getElementById("guard-f2b-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/proxy/guard/settings", {
          method: "PUT",
          body: JSON.stringify({
            rate_limit_enabled: document.getElementById("guard-rl-enabled").checked,
            rate_limit_rpm: parseInt(document.getElementById("guard-rl-rpm").value, 10) || 120,
            auto_ban_enabled: document.getElementById("guard-ban-enabled").checked,
            auto_ban_threshold: parseInt(document.getElementById("guard-ban-threshold").value, 10) || 10,
            auto_ban_window_sec: parseInt(document.getElementById("guard-ban-window").value, 10) || 120,
            auto_ban_duration_min: parseInt(document.getElementById("guard-ban-duration").value, 10) || 30,
            auto_ban_notify: document.getElementById("guard-ban-notify").checked,
          }),
        });
        renderProxyGuard(res);
        toast("Rate-Limiting & Auto-Ban gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("geoip-country-chips").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-geo-cc]");
      if (!btn) return;
      const cc = btn.dataset.geoCc;
      const input = document.getElementById("guard-geoip-countries");
      const cur = new Set(parseCountryList(input.value));
      if (cur.has(cc)) {
        cur.delete(cc);
      } else {
        cur.add(cc);
      }
      input.value = Array.from(cur).sort().join(", ");
      syncGeoIPChipHighlights();
    });

    document.getElementById("guard-geoip-countries").addEventListener("input", syncGeoIPChipHighlights);

    document.getElementById("guard-geoip-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const countries = parseCountryList(document.getElementById("guard-geoip-countries").value);
      try {
        const res = await api("/api/proxy/guard/settings", {
          method: "PUT",
          body: JSON.stringify({
            geoip_enabled: document.getElementById("guard-geoip-enabled").checked,
            geoip_mode: document.getElementById("guard-geoip-mode").value,
            geoip_countries: countries,
            has_geoip_countries: true,
          }),
        });
        renderProxyGuard(res);
        toast("GeoIP-Einstellungen gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-geoip-refresh").addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Lade Länder-Zonen...";
      try {
        // Save currently typed countries first so refresh downloads the exact selection.
        const countries = parseCountryList(document.getElementById("guard-geoip-countries").value);
        await api("/api/proxy/guard/settings", {
          method: "PUT",
          body: JSON.stringify({
            geoip_enabled: document.getElementById("guard-geoip-enabled").checked,
            geoip_mode: document.getElementById("guard-geoip-mode").value,
            geoip_countries: countries,
            has_geoip_countries: true,
          }),
        });
        const res = await api("/api/proxy/geoip/refresh", { method: "POST" });
        await loadProxyGuard();
        const g = res.geoip || {};
        toast(`GeoIP geladen: ${formatNumber(g.prefix_count || 0)} Netze (${(g.loaded_countries || []).join(", ")})`, "success");
      } catch (err) {
        toast(`GeoIP-Fehler: ${err.message}`, "error");
        await loadProxyGuard();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("guard-geoip-test-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ip = document.getElementById("guard-geoip-test-ip").value.trim();
      const box = document.getElementById("guard-geoip-test-result");
      if (!ip) return;
      try {
        const res = await api("/api/proxy/geoip/test", { method: "POST", body: JSON.stringify({ ip }) });
        box.classList.remove("hidden", "res-blocked", "res-allowed", "res-local");
        box.classList.add(res.blocked ? "res-blocked" : "res-allowed");
        const hint = res.enabled ? "" : " (Hinweis: GeoIP-Filter ist aktuell deaktiviert)";
        box.innerHTML = `<strong>${res.blocked ? "Blockiert" : "Erlaubt"}:</strong> <code>${escapeHtml(res.ip)}</code> — ${escapeHtml(res.reason)}${escapeHtml(hint)}`;
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-guard-refresh").addEventListener("click", loadProxyGuard);
    document.getElementById("btn-guard-clear-bans").addEventListener("click", async () => {
      if (!confirm("Alle aktiven Auto-Bans sofort entsperren?")) return;
      try {
        const res = await api("/api/proxy/bans", { method: "DELETE" });
        renderProxyGuard(res);
        toast("Alle Auto-Bans entsperrt", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("guard-bans-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-unban-ip]");
      if (!btn) return;
      const ip = btn.dataset.unbanIp;
      try {
        const res = await api(`/api/proxy/bans/${encodeURIComponent(ip)}`, { method: "DELETE" });
        renderProxyGuard(res);
        toast(`${ip} entsperrt`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Push Notification controls
    document.getElementById("notify-provider").addEventListener("change", updateNotifyFieldVisibility);

    document.getElementById("notify-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        enabled: document.getElementById("notify-enabled").checked,
        provider: document.getElementById("notify-provider").value,
        ntfy_url: document.getElementById("notify-ntfy-url").value.trim(),
        ntfy_token: document.getElementById("notify-ntfy-token").value.trim(),
        telegram_chat_id: document.getElementById("notify-tg-chat").value.trim(),
        telegram_bot_token: document.getElementById("notify-tg-token").value.trim(),
        discord_webhook: document.getElementById("notify-discord-url").value.trim(),
        webhook_url: document.getElementById("notify-wh-url").value.trim(),
        webhook_token: document.getElementById("notify-wh-token").value.trim(),
        on_backend_down: document.getElementById("notify-on-down").checked,
        on_backend_up: document.getElementById("notify-on-up").checked,
        on_tls_event: document.getElementById("notify-on-tls").checked,
        on_dns_rebinding: document.getElementById("notify-on-rebinding")?.checked !== false,
        on_sync_error: document.getElementById("notify-on-sync-error")?.checked !== false,
      };
      try {
        await api("/api/notify", { method: "PUT", body: JSON.stringify(payload) });
        toast("Benachrichtigungs-Einstellungen gespeichert", "success");
        await loadNotify();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-notify-test").addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Sende...";
      try {
        const res = await api("/api/notify/test", { method: "POST" });
        toast("Test-Benachrichtigung erfolgreich gesendet!", "success");
        renderNotifyHistory(res.history || []);
      } catch (err) {
        toast(`Test fehlgeschlagen: ${err.message}`, "error");
        await loadNotify();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    // Settings: Webinterface HTTP / HTTPS selection controls
    document.getElementById("tls-protocol").addEventListener("change", updateTLSFieldVisibility);
    document.getElementById("btn-goto-certs").addEventListener("click", () => switchView("certificates"));

    document.getElementById("tls-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const proto = document.getElementById("tls-protocol").value;
      const payload = {
        section: "https",
        enabled: proto !== "http",
        redirect_http: proto === "https",
        default_cert_id: document.getElementById("tls-default-cert-id").value,
        domain: document.getElementById("tls-domain").value.trim(),
      };
      try {
        const res = await api("/api/tls", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        if (Array.isArray(res.certificates)) {
          populateCertDropdowns(res.certificates);
          if (res.config && res.config.default_cert_id) {
            document.getElementById("tls-default-cert-id").value = res.config.default_cert_id;
          }
        }
        renderTLSStatus(res);
        if (res.warning) {
          toast(`Gespeichert, aber Hinweis: ${res.warning}`, "warning");
        } else {
          toast(payload.enabled ? "HTTPS aktiviert & Zertifikat angewendet" : "Auf HTTP umgestellt & gespeichert", "success");
        }
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Certificates view: ACME & DNS-01 default credentials form
    document.getElementById("acme-dns-provider").addEventListener("change", updateACMEDefaultsVisibility);
    document.getElementById("acme-defaults-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        section: "acme",
        dns_provider: document.getElementById("acme-dns-provider").value,
        dns_token: document.getElementById("acme-dns-token").value.trim(),
        dns_webhook_url: document.getElementById("acme-dns-webhook").value.trim(),
        email: document.getElementById("acme-email").value.trim(),
        cert_dir: document.getElementById("acme-certdir").value.trim() || "certs",
      };
      try {
        const res = await api("/api/tls", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        document.getElementById("acme-dns-token").value = "";
        document.getElementById("acme-token-hint").textContent = res.has_dns_token ? "(bereits gespeichert)" : "";
        await loadManagedCerts();
        toast("Standard DNS-01 & ACME-Zugangsdaten gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Unified Certificate Manager controls
    updateManagedCertFieldVisibility();
    document.getElementById("mc-mode").addEventListener("change", updateManagedCertFieldVisibility);
    document.getElementById("mc-dns-provider").addEventListener("change", updateManagedCertFieldVisibility);
    document.getElementById("btn-mc-cancel").addEventListener("click", resetManagedCertForm);

    document.getElementById("managed-cert-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const domains = parseDomainInput(document.getElementById("mc-domains").value);
      const payload = {
        id: document.getElementById("mc-id").value.trim(),
        name: document.getElementById("mc-name").value.trim(),
        mode: document.getElementById("mc-mode").value,
        domains,
        dns_provider: document.getElementById("mc-dns-provider").value,
        dns_token: document.getElementById("mc-dns-token").value.trim(),
        dns_webhook_url: document.getElementById("mc-dns-webhook").value.trim(),
        cert_file: document.getElementById("mc-certfile").value.trim(),
        key_file: document.getElementById("mc-keyfile").value.trim(),
        email: document.getElementById("mc-email").value.trim(),
        auto_renew: document.getElementById("mc-auto-renew").checked,
        staging: document.getElementById("mc-staging").checked,
      };
      try {
        const res = await api("/api/tls/certificates", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        resetManagedCertForm();
        renderManagedCerts(res);
        await loadDeployTargets();
        toast(`Zertifikat "${payload.name}" gespeichert`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("managed-certs-tbody").addEventListener("click", async (e) => {
      const obtainBtn = e.target.closest("[data-mc-obtain]");
      if (obtainBtn) {
        const id = obtainBtn.dataset.mcObtain;
        const orig = obtainBtn.textContent;
        const statusBox = document.getElementById("mc-obtain-status-box");
        let elapsedSec = 0;
        const controller = new AbortController();
        const abortTimer = setTimeout(() => controller.abort(), 270000);
        obtainBtn.disabled = true;
        obtainBtn.textContent = "Fordere an (0s)…";
        if (statusBox) {
          statusBox.className = "tls-status-box";
          statusBox.innerHTML = `<strong>Zertifikat-Anforderung läuft…</strong> (0s / max. 270s) — DNS-01 Challenge &amp; Let's Encrypt Prüfung können 30–120 Sekunden dauern.`;
        }
        const timer = setInterval(() => {
          elapsedSec++;
          obtainBtn.textContent = `Fordere an (${elapsedSec}s)…`;
          if (statusBox) {
            statusBox.innerHTML = `<strong>Zertifikat-Anforderung läuft…</strong> (${elapsedSec}s / max. 270s) — DNS-01 Challenge &amp; Let's Encrypt Prüfung können 30–120 Sekunden dauern.`;
          }
        }, 1000);
        try {
          const res = await api(`/api/tls/certificates/${encodeURIComponent(id)}/obtain`, {
            method: "POST",
            signal: controller.signal,
          });
          clearInterval(timer);
          clearTimeout(abortTimer);
          if (res.certificates) {
            renderManagedCerts({ certificates: res.certificates });
          } else {
            await loadManagedCerts();
          }
          await loadTLS();
          await loadDeployTargets();
          const st = res.status || {};
          if (statusBox) {
            statusBox.className = "tls-status-box ok";
            statusBox.innerHTML = `<strong>✓ Zertifikat erfolgreich ausgestellt / erneuert!</strong>` +
              (st.subject ? ` · <code>${escapeHtml(st.subject)}</code>` : "") +
              (st.days_left ? ` · gültig für ${escapeHtml(String(st.days_left))} Tage` : "") +
              ` (Dauer: ${elapsedSec}s)`;
          }
          toast("Zertifikat erfolgreich ausgestellt / erneuert!", "success");
        } catch (err) {
          clearInterval(timer);
          clearTimeout(abortTimer);
          const errMsg = err && err.name === "AbortError"
            ? "Zeitüberschreitung nach 270s — der Server oder Reverse Proxy hat nicht geantwortet. Bitte unter System-Log nach [tls] filtern."
            : (err.message || "Unbekannter Fehler");
          if (statusBox) {
            statusBox.className = "tls-status-box err";
            statusBox.innerHTML = `<strong>✗ Zertifikat-Fehler (nach ${elapsedSec}s):</strong> ${escapeHtml(errMsg)}`;
          }
          toast(`Zertifikat-Fehler: ${errMsg}`, "error");
          await loadManagedCerts();
        } finally {
          clearInterval(timer);
          clearTimeout(abortTimer);
          obtainBtn.disabled = false;
          obtainBtn.textContent = orig;
        }
        return;
      }

      const defBtn = e.target.closest("[data-mc-default]");
      if (defBtn) {
        const id = defBtn.dataset.mcDefault;
        try {
          const res = await api(`/api/tls/certificates/${encodeURIComponent(id)}/default`, { method: "POST" });
          renderManagedCerts(res);
          await loadTLS();
          await loadDeployTargets();
          toast("Standard-Zertifikat aktualisiert", "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const editBtn = e.target.closest("[data-mc-edit]");
      if (editBtn) {
        const mc = state.managedCerts.find((x) => x.id === editBtn.dataset.mcEdit);
        if (mc) fillManagedCertForm(mc);
        return;
      }

      const delBtn = e.target.closest("[data-mc-del]");
      if (delBtn) {
        const id = delBtn.dataset.mcDel;
        const mc = state.managedCerts.find((x) => x.id === id);
        if (!confirm(`Zertifikat "${mc ? mc.name : id}" wirklich entfernen? Eventuelle Zuordnungen bei Deploy-Zielen werden auf Standard zurückgesetzt.`)) return;
        try {
          const res = await api(`/api/tls/certificates/${encodeURIComponent(id)}`, { method: "DELETE" });
          renderManagedCerts(res);
          await loadDeployTargets();
          toast("Zertifikat entfernt", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // 1-Click Certificate Deployment (FRITZ!Box & Synology NAS)
    updateDeployTypeUI();
    document.getElementById("deploy-type").addEventListener("change", updateDeployTypeUI);
    document.getElementById("btn-deploy-cancel").addEventListener("click", resetDeployTargetForm);

    document.getElementById("deploy-target-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        id: document.getElementById("deploy-id").value.trim(),
        type: document.getElementById("deploy-type").value,
        name: document.getElementById("deploy-name").value.trim(),
        url: document.getElementById("deploy-url").value.trim(),
        cert_id: document.getElementById("deploy-cert-id") ? document.getElementById("deploy-cert-id").value : "",
        username: document.getElementById("deploy-username").value.trim(),
        password: document.getElementById("deploy-password").value,
        node_name: document.getElementById("deploy-node-name").value.trim(),
        cert_desc: document.getElementById("deploy-cert-desc").value.trim(),
        set_as_default: document.getElementById("deploy-set-default").checked,
        insecure_skip_verify: document.getElementById("deploy-skip-tls").checked,
        auto_deploy: document.getElementById("deploy-auto").checked,
      };
      try {
        const res = await api("/api/tls/deploy/targets", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        resetDeployTargetForm();
        renderDeployTargets(res);
        toast(`Zielgerät "${payload.name}" gespeichert`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("deploy-targets-tbody").addEventListener("click", async (e) => {
      const runBtn = e.target.closest("[data-deploy-run]");
      if (runBtn) {
        const id = runBtn.dataset.deployRun;
        const orig = runBtn.textContent;
        runBtn.disabled = true;
        runBtn.textContent = "Spiele ein...";
        try {
          const res = await api(`/api/tls/deploy/targets/${encodeURIComponent(id)}/run`, {
            method: "POST",
          });
          renderDeployTargets({
            targets: res.targets || [],
            has_cert: state.deployHasCert,
          });
          await loadDeployTargets();
          toast((res.result && res.result.message) || "Zertifikat erfolgreich eingespielt!", "success");
        } catch (err) {
          toast(`Einlesen fehlgeschlagen: ${err.message}`, "error");
          await loadDeployTargets();
        } finally {
          runBtn.disabled = false;
          runBtn.textContent = orig;
        }
        return;
      }

      const editBtn = e.target.closest("[data-deploy-edit]");
      if (editBtn) {
        const t = state.deployTargets.find((x) => x.id === editBtn.dataset.deployEdit);
        if (t) fillDeployTargetForm(t);
        return;
      }

      const delBtn = e.target.closest("[data-deploy-del]");
      if (delBtn) {
        const id = delBtn.dataset.deployDel;
        const t = state.deployTargets.find((x) => x.id === id);
        if (!confirm(`Zielgerät "${t ? t.name : id}" wirklich entfernen?`)) return;
        try {
          const res = await api(`/api/tls/deploy/targets/${encodeURIComponent(id)}`, { method: "DELETE" });
          renderDeployTargets(res);
          toast("Zielgerät gelöscht", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // Remote DNS (Android DoT / DoH + QR-Modal) & Built-in DynDNS
    document.getElementById("remote-subtabs").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-remote-subtab]");
      if (!pill) return;
      switchRemoteSubtab(pill.dataset.remoteSubtab);
    });

    document.getElementById("remote-settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/remote-dns/settings", {
          method: "PUT",
          body: JSON.stringify({
            dot_enabled: document.getElementById("remote-dot-enabled").checked,
            doh_enabled: document.getElementById("remote-doh-enabled").checked,
            dot_addr: document.getElementById("remote-dot-addr").value.trim() || ":853",
            base_domain: document.getElementById("remote-base-domain").value.trim(),
          }),
        });
        if (res.warning) {
          toast(`Gespeichert, aber Hinweis: ${res.warning}`, "warning");
        } else {
          toast("Unterwegs-DNS Einstellungen gespeichert", "success");
        }
        await loadRemoteDNS();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-remote-client-cancel").addEventListener("click", resetRemoteClientForm);
    document.getElementById("btn-remote-refresh").addEventListener("click", loadRemoteDNS);

    document.getElementById("remote-client-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const id = document.getElementById("rc-id").value.trim();
      const name = document.getElementById("rc-name").value.trim();
      const notes = document.getElementById("rc-notes").value.trim();
      const groupIDs = Array.from(document.querySelectorAll('input[name="rc-group"]:checked')).map((el) => el.value);
      try {
        const res = await api("/api/remote-dns/clients", {
          method: "POST",
          body: JSON.stringify({ id, name, notes, group_ids: groupIDs }),
        });
        resetRemoteClientForm();
        await loadRemoteDNS();
        toast(id ? `Gerät "${name}" aktualisiert` : `Gerät "${name}" angelegt`, "success");
        if (!id && res.client && res.client.id) {
          // Immediately open QR modal for newly created client if base domain is configured
          const created = state.remoteClients.find((c) => c.id === res.client.id);
          if (created && created.dot_host) {
            openQRModal(created.id);
          }
        }
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("remote-clients-tbody").addEventListener("change", async (e) => {
      const toggle = e.target.closest("[data-rc-toggle]");
      if (!toggle) return;
      const id = toggle.dataset.rcToggle;
      try {
        const res = await api(`/api/remote-dns/clients/${encodeURIComponent(id)}/toggle`, {
          method: "POST",
          body: JSON.stringify({ enabled: toggle.checked }),
        });
        renderRemoteClients(res);
        toast(toggle.checked ? "Gerät aktiviert" : "Gerät sofort gesperrt", "success");
      } catch (err) {
        toast(err.message, "error");
        await loadRemoteDNS();
      }
    });

    document.getElementById("remote-clients-tbody").addEventListener("click", async (e) => {
      const qrBtn = e.target.closest("[data-rc-qr]");
      if (qrBtn) {
        openQRModal(qrBtn.dataset.rcQr);
        return;
      }

      const editBtn = e.target.closest("[data-rc-edit]");
      if (editBtn) {
        const c = state.remoteClients.find((x) => x.id === editBtn.dataset.rcEdit);
        if (c) fillRemoteClientForm(c);
        return;
      }

      const rotBtn = e.target.closest("[data-rc-rotate]");
      if (rotBtn) {
        const id = rotBtn.dataset.rcRotate;
        const c = state.remoteClients.find((x) => x.id === id);
        if (!confirm(`Neues geheimes Token für "${c ? c.name : id}" erzeugen? Der bisherige Hostname wird sofort ungültig.`)) return;
        try {
          const res = await api(`/api/remote-dns/clients/${encodeURIComponent(id)}/rotate`, { method: "POST" });
          renderRemoteClients(res);
          toast("Neues Token erzeugt — bitte QR-Code neu scannen", "success");
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const delBtn = e.target.closest("[data-rc-del]");
      if (delBtn) {
        const id = delBtn.dataset.rcDel;
        const c = state.remoteClients.find((x) => x.id === id);
        if (!confirm(`Unterwegs-Gerät "${c ? c.name : id}" wirklich entfernen?`)) return;
        try {
          const res = await api(`/api/remote-dns/clients/${encodeURIComponent(id)}`, { method: "DELETE" });
          renderRemoteClients(res);
          toast("Gerät entfernt", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // QR Modal controls
    document.getElementById("qr-mode-tabs").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-qr-tab]");
      if (!pill) return;
      renderQRTab(pill.dataset.qrTab);
    });
    document.getElementById("btn-qr-close").addEventListener("click", closeQRModal);
    document.getElementById("qr-modal").addEventListener("click", (e) => {
      if (e.target.id === "qr-modal") closeQRModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.activeQR) closeQRModal();
    });
    document.getElementById("btn-qr-copy").addEventListener("click", async () => {
      const val = document.getElementById("qr-copy-value").textContent.trim();
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        toast("In die Zwischenablage kopiert!", "success");
      } catch (_) {
        toast("Bitte manuell markieren und kopieren", "warning");
      }
    });

    // Built-in DynDNS controls
    document.getElementById("dyndns-provider").addEventListener("change", updateDynDNSFieldVisibility);
    document.getElementById("dyndns-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/dyndns", {
          method: "PUT",
          body: JSON.stringify({
            enabled: document.getElementById("dyndns-enabled").checked,
            provider: document.getElementById("dyndns-provider").value,
            domain: document.getElementById("dyndns-domain").value.trim(),
            token: document.getElementById("dyndns-token").value.trim(),
            interval_minutes: parseInt(document.getElementById("dyndns-interval").value, 10) || 5,
            custom_url: document.getElementById("dyndns-custom-url").value.trim(),
            update_ipv4: document.getElementById("dyndns-v4").checked,
            update_ipv6: document.getElementById("dyndns-v6").checked,
          }),
        });
        renderDynDNS(res);
        toast("DynDNS-Einstellungen gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-dyndns-run").addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Prüfe IP...";
      try {
        const res = await api("/api/dyndns/run", { method: "POST" });
        renderDynDNS(res);
        toast((res.record && res.record.message) || "DynDNS erfolgreich aktualisiert!", "success");
      } catch (err) {
        toast(`DynDNS-Fehler: ${err.message}`, "error");
        await loadDynDNS();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    // Dashboard 24h / 7d / 30d & Multi-Site Cluster stats controls
    document.getElementById("stats-range-pills").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-stats-range]");
      if (!pill) return;
      state.statsRange = pill.dataset.statsRange;
      document.querySelectorAll("#stats-range-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadStatsHistory();
    });
    document.getElementById("stats-scope-pills").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-stats-scope]");
      if (!pill) return;
      state.statsScope = pill.dataset.statsScope;
      document.querySelectorAll("#stats-scope-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadStatsHistory();
    });

    // Multi-Site Cluster controls
    document.getElementById("cluster-role").addEventListener("change", updateClusterRoleUI);
    document.getElementById("cluster-fo-enabled").addEventListener("change", updateClusterRoleUI);
    document.getElementById("cluster-fo-provider").addEventListener("change", updateClusterRoleUI);
    document.getElementById("cluster-fo-multi-ip")?.addEventListener("change", updateClusterRoleUI);
    document.getElementById("btn-cluster-reconcile-multiip")?.addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Gleiche ab...";
      try {
        const res = await api("/api/cluster/failover/reconcile", { method: "POST" });
        toast((res.record && res.record.message) || "Multi-IP-DNS abgeglichen", "success");
        await loadCluster();
      } catch (err) {
        toast(`Multi-IP-Abgleich fehlgeschlagen: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
    document.getElementById("btn-cluster-refresh").addEventListener("click", loadCluster);

    document.getElementById("btn-cluster-failover-now").addEventListener("click", async (e) => {
      if (!confirm("Öffentliche Failover-Domain jetzt sofort auf die IP dieses Standorts umschalten?")) return;
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Schalte um...";
      try {
        const res = await api("/api/cluster/failover/trigger", { method: "POST" });
        toast((res.record && res.record.message) || "DNS-Failover erfolgreich ausgelöst!", "warning");
        await loadCluster();
      } catch (err) {
        toast(`Failover fehlgeschlagen: ${err.message}`, "error");
        await loadCluster();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    // Diagnose-Center controls (upstream latency monitor, dig lookup & 443/853 reachability self-check)
    const probeUpBtn = document.getElementById("btn-diag-probe-upstreams");
    if (probeUpBtn) {
      probeUpBtn.addEventListener("click", async () => {
        const orig = probeUpBtn.textContent;
        probeUpBtn.disabled = true;
        probeUpBtn.textContent = "Messe...";
        try {
          const res = await api("/api/diagnostics/upstreams/probe", { method: "POST" });
          renderUpstreamStats(res);
          toast("Upstream-Latenz aktualisiert", "success");
        } catch (err) {
          toast(`Messung fehlgeschlagen: ${err.message}`, "error");
        } finally {
          probeUpBtn.disabled = false;
          probeUpBtn.textContent = orig;
        }
      });
    }

    document.getElementById("diag-dns-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-diag-dns-run");
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Frage ab...";
      try {
        const res = await api("/api/diagnostics/dns", {
          method: "POST",
          body: JSON.stringify({
            domain: document.getElementById("diag-dns-domain").value.trim(),
            type: document.getElementById("diag-dns-type").value,
            mode: document.getElementById("diag-dns-mode").value,
          }),
        });
        document.getElementById("diag-dns-result").classList.remove("hidden");
        const meta = document.getElementById("diag-dns-meta");
        meta.innerHTML = `
          <div class="proxy-sum-chip"><span>Status (RCODE)</span><strong>${escapeHtml(res.rcode || "—")}</strong></div>
          <div class="proxy-sum-chip"><span>Antwortzeit</span><strong>${Number(res.duration_ms || 0).toFixed(1)} ms</strong></div>
          <div class="proxy-sum-chip ${res.blocked ? "chip-sum-blocked" : "chip-sum-allowed"}">
            <span>Filter-Ergebnis</span>
            <strong>${res.blocked ? escapeHtml(res.block_reason || "Blockiert") : "Erlaubt"}</strong>
          </div>
          ${res.cname_chain && res.cname_chain.length ? `<div class="proxy-sum-chip"><span>CNAME-Kette</span><strong>${escapeHtml(res.cname_chain.join(" → "))}</strong></div>` : ""}
        `;
        const tbody = document.getElementById("diag-dns-tbody");
        const answers = res.answers || [];
        if (!answers.length) {
          tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Keine DNS-Records für diesen Typ zurückgegeben (${escapeHtml(res.rcode || "NOERROR")}).</td></tr>`;
        } else {
          tbody.innerHTML = answers
            .map(
              (a) => `
              <tr>
                <td class="mono">${escapeHtml(a.name)}</td>
                <td><span class="badge badge-type">${escapeHtml(a.type)}</span></td>
                <td class="mono">${escapeHtml(String(a.ttl))}s</td>
                <td class="mono">${escapeHtml(a.value)}</td>
              </tr>`
            )
            .join("");
        }
      } catch (err) {
        toast(`DNS-Diagnose fehlgeschlagen: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("diag-reach-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-diag-reach-run");
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Prüfe Ports & Zertifikate...";
      try {
        const res = await api("/api/diagnostics/reachability", {
          method: "POST",
          body: JSON.stringify({
            domain: document.getElementById("diag-reach-domain").value.trim(),
            client_token: document.getElementById("diag-reach-token").value.trim(),
            https_port: parseInt(document.getElementById("diag-reach-https-port").value, 10) || 443,
            dot_port: parseInt(document.getElementById("diag-reach-dot-port").value, 10) || 853,
          }),
        });
        const box = document.getElementById("diag-reach-results");
        box.classList.remove("hidden");
        const card = (title, p) => `
          <div class="tls-status-box ${p.ok ? "ok" : "err"}" style="margin:0">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
              <strong>${escapeHtml(title)} — <code>${escapeHtml(p.target || "")}</code></strong>
              <span class="badge ${p.ok ? "badge-allowed" : "badge-blocked"}">${p.ok ? "OK" : "FEHLER"} · ${Number(p.latency_ms || 0).toFixed(0)} ms</span>
            </div>
            <div style="margin-top:6px">${escapeHtml(p.message || "")}</div>
            ${p.cert_dns_names && p.cert_dns_names.length ? `<div class="muted" style="margin-top:4px;font-size:12px">Zertifikat-SANs: <code>${escapeHtml(p.cert_dns_names.join(", "))}</code></div>` : ""}
          </div>`;
        box.innerHTML =
          card("1. Öffentliche DNS-Auflösung", res.dns || {}) +
          card("2. HTTPS & DoH", res.https || {}) +
          card("3. Android Privates DNS (DoT + Wildcard)", res.dot || {});
      } catch (err) {
        toast(`Self-Check fehlgeschlagen: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    // Hetzner DNS Manager controls
    document.getElementById("hdns-config-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/hetzner-dns/config", {
          method: "PUT",
          body: JSON.stringify({
            mode: document.getElementById("hdns-mode").value,
            token: document.getElementById("hdns-token").value.trim(),
          }),
        });
        toast("Hetzner DNS-Verbindung gespeichert", "success");
        await loadHetznerDNS();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-hdns-reload-zones").addEventListener("click", loadHetznerZones);
    document.getElementById("btn-hdns-refresh-records").addEventListener("click", () => loadHetznerRecords());
    document.getElementById("btn-hdns-cancel").addEventListener("click", resetHetznerRecordForm);

    document.getElementById("hdns-zone-select").addEventListener("change", (e) => {
      state.hetznerActiveZone = e.target.value;
      resetHetznerRecordForm();
      loadHetznerRecords(state.hetznerActiveZone);
    });

    document.getElementById("hdns-rec-name").addEventListener("input", updateHetznerFQDNPreview);
    document.getElementById("hdns-record-form").addEventListener("click", (e) => {
      const chip = e.target.closest("[data-hdns-name]");
      if (!chip) return;
      document.getElementById("hdns-rec-name").value = chip.dataset.hdnsName;
      updateHetznerFQDNPreview();
    });

    document.getElementById("hdns-record-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.hetznerActiveZone) {
        toast("Bitte zuerst eine Hetzner-Zone laden und auswählen", "error");
        return;
      }
      const btn = document.getElementById("btn-hdns-save-rec");
      const orig = btn.textContent;
      const lines = document
        .getElementById("hdns-rec-values")
        .value.split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const comment = document.getElementById("hdns-rec-comment").value.trim();
      const payload = {
        id: document.getElementById("hdns-rec-id").value.trim(),
        old_name: document.getElementById("hdns-rec-old-name").value.trim(),
        old_type: document.getElementById("hdns-rec-old-type").value.trim(),
        name: document.getElementById("hdns-rec-name").value.trim() || "@",
        type: document.getElementById("hdns-rec-type").value,
        ttl: parseInt(document.getElementById("hdns-rec-ttl").value, 10) || 0,
        records: lines.map((v) => ({ value: v, comment })),
      };
      btn.disabled = true;
      btn.textContent = "Speichere bei Hetzner...";
      try {
        await api(`/api/hetzner-dns/zones/${encodeURIComponent(state.hetznerActiveZone)}/records`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        toast(`Hetzner DNS-Eintrag "${payload.name}" (${payload.type}) gespeichert!`, "success");
        resetHetznerRecordForm();
        await loadHetznerRecords(state.hetznerActiveZone);
      } catch (err) {
        toast(`Fehler beim Speichern: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("hdns-search").addEventListener("input", (e) => {
      state.hetznerSearch = e.target.value;
      renderHetznerRecords();
    });

    document.getElementById("hdns-type-filters").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-hdns-type]");
      if (!pill) return;
      state.hetznerTypeFilter = pill.dataset.hdnsType;
      document.querySelectorAll("#hdns-type-filters .pill").forEach((p) => p.classList.toggle("active", p === pill));
      renderHetznerRecords();
    });

    document.getElementById("hdns-records-tbody").addEventListener("click", async (e) => {
      const tbody = document.getElementById("hdns-records-tbody");
      const list = tbody._filteredRecords || [];
      const editBtn = e.target.closest("[data-hdns-edit]");
      if (editBtn) {
        const rec = list[parseInt(editBtn.dataset.hdnsEdit, 10)];
        if (rec) fillHetznerRecordForm(rec);
        return;
      }
      const delBtn = e.target.closest("[data-hdns-del]");
      if (delBtn) {
        const rec = list[parseInt(delBtn.dataset.hdnsDel, 10)];
        if (!rec) return;
        if (!confirm(`Hetzner DNS-Eintrag "${rec.name}" (${rec.type}) wirklich dauerhaft löschen?`)) return;
        try {
          const qs = new URLSearchParams({
            name: rec.name || "",
            type: rec.type || "",
            id: rec.id || "",
          });
          await api(`/api/hetzner-dns/zones/${encodeURIComponent(state.hetznerActiveZone)}/records?${qs.toString()}`, {
            method: "DELETE",
          });
          toast(`Eintrag "${rec.name}" (${rec.type}) gelöscht`, "success");
          await loadHetznerRecords(state.hetznerActiveZone);
        } catch (err) {
          toast(`Löschen fehlgeschlagen: ${err.message}`, "error");
        }
      }
    });

    document.getElementById("btn-cluster-gen-secret").addEventListener("click", async () => {
      if (!confirm("Neuen 256-Bit Cluster-Key erzeugen? Alle verbundenen Standorte müssen danach denselben Key erhalten.")) return;
      try {
        const res = await api("/api/cluster/secret", { method: "POST" });
        document.getElementById("cluster-new-secret-val").textContent = res.shared_secret || "";
        document.getElementById("cluster-new-secret-box").classList.remove("hidden");
        document.getElementById("cluster-secret-hint").textContent = "(gespeichert — oben kopieren)";
        toast("Neuer Cluster-Key erzeugt und gespeichert!", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-cluster-copy-secret").addEventListener("click", async () => {
      const val = document.getElementById("cluster-new-secret-val").textContent.trim();
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        toast("Cluster-Key kopiert!", "success");
      } catch (_) {
        toast("Bitte Key manuell markieren und kopieren", "warning");
      }
    });

    document.getElementById("cluster-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/cluster", {
          method: "PUT",
          body: JSON.stringify({
            role: document.getElementById("cluster-role").value,
            node_name: document.getElementById("cluster-node-name").value.trim(),
            site_label: document.getElementById("cluster-site-label").value.trim(),
            shared_secret: document.getElementById("cluster-secret").value.trim(),
            primary_url: document.getElementById("cluster-primary-url").value.trim(),
            poll_interval_seconds: parseInt(document.getElementById("cluster-poll-sec").value, 10) || 60,
            insecure_skip_verify: document.getElementById("cluster-insecure").checked,
            notify_on_offline: document.getElementById("cluster-notify-offline").checked,
            scopes: {
              sync_blocklists: document.getElementById("scope-blocklists").checked,
              sync_groups: document.getElementById("scope-groups").checked,
              sync_devices: document.getElementById("scope-devices").checked,
              sync_remote_dns: document.getElementById("scope-remote-dns").checked,
              sync_ip_firewall: document.getElementById("scope-ip-firewall").checked,
              sync_upstreams: document.getElementById("scope-upstreams").checked,
              sync_tls_cert: document.getElementById("scope-tls-cert").checked,
              sync_deploy_targets: document.getElementById("scope-deploy-targets").checked,
              sync_local_records: document.getElementById("scope-local-records").checked,
              sync_notify: document.getElementById("scope-notify").checked,
              sync_hetzner_dns: document.getElementById("scope-hetzner-dns").checked,
            },
            failover: {
              enabled: document.getElementById("cluster-fo-enabled").checked,
              provider: document.getElementById("cluster-fo-provider").value,
              domain: document.getElementById("cluster-fo-domain").value.trim(),
              token: document.getElementById("cluster-fo-token").value.trim(),
              threshold_failures: parseInt(document.getElementById("cluster-fo-threshold").value, 10) || 3,
              custom_url: document.getElementById("cluster-fo-custom-url").value.trim(),
              update_ipv4: document.getElementById("cluster-fo-v4").checked,
              update_ipv6: document.getElementById("cluster-fo-v6").checked,
              failback_on_recovery: document.getElementById("cluster-fo-failback").checked,
              multi_ip_active: Boolean(document.getElementById("cluster-fo-multi-ip")?.checked),
              primary_public_ip: (document.getElementById("cluster-fo-primary-ip")?.value || "").trim(),
            },
          }),
        });
        renderCluster(res);
        toast("Cluster-Einstellungen gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    async function runClusterSyncNow(btn) {
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Synchronisiere...";
      try {
        const res = await api("/api/cluster/sync-now", { method: "POST" });
        if (res.mode === "pull") {
          const rep = res.report || {};
          toast(
            rep.changed
              ? `Synchronisiert (${rep.revision}): ${(rep.sections || []).join(", ")}`
              : "Bereits auf dem neuesten Stand (keine Änderungen)",
            "success"
          );
        } else {
          const results = res.results || [];
          const failed = results.filter((r) => !r.success).length;
          if (!results.length) {
            toast("Keine Push-Ziele konfiguriert (Secondaries holen Änderungen per Pull ab)", "info");
          } else if (failed) {
            toast(`${results.length - failed}/${results.length} Push-Ziele synchronisiert (${failed} Fehler)`, "warning");
          } else {
            toast(`Alle ${results.length} Standort-Node(s) erfolgreich synchronisiert!`, "success");
          }
        }
        await loadCluster();
      } catch (err) {
        toast(`Sync-Fehler: ${err.message}`, "error");
        await loadCluster();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    }

    document.getElementById("btn-cluster-sync-now").addEventListener("click", (e) => runClusterSyncNow(e.target));
    document.getElementById("btn-cluster-pull-now").addEventListener("click", (e) => runClusterSyncNow(e.target));

    async function runClusterUpdatePeers(btn) {
      if (!confirm("Auf allen aktivierten Secondary-Cluster-Nodes jetzt das SHA256-verifizierte Auto-Update anstoßen? Die Nodes werden nacheinander mit kurzer Verzögerung neu gestartet.")) {
        return;
      }
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Löse Cluster-Updates aus…";
      try {
        const res = await api("/api/cluster/update-peers", {
          method: "POST",
          body: JSON.stringify({}),
        });
        const results = res.results || [];
        if (!results.length) {
          toast("Keine aktivierten Secondary-Push-Nodes konfiguriert.", "error");
        } else {
          const ok = results.filter((r) => r.success).length;
          const fail = results.length - ok;
          if (fail === 0) {
            toast(`Cluster-Update auf ${ok}/${results.length} Node(s) angestoßen`, "success");
          } else {
            const firstErr = results.find((r) => !r.success);
            toast(`Cluster-Update: ${ok} ok, ${fail} Fehler (${firstErr ? firstErr.peer_name + ": " + firstErr.message : ""})`, "error");
          }
        }
        await loadCluster();
      } catch (err) {
        toast("Cluster-Update fehlgeschlagen: " + err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    }

    const clusterUpdPeersBtn = document.getElementById("btn-cluster-update-peers");
    if (clusterUpdPeersBtn) {
      clusterUpdPeersBtn.addEventListener("click", (e) => runClusterUpdatePeers(e.target));
    }
    const settingsUpdPeersBtn = document.getElementById("btn-upd-cluster-peers");
    if (settingsUpdPeersBtn) {
      settingsUpdPeersBtn.addEventListener("click", (e) => runClusterUpdatePeers(e.target));
    }

    document.getElementById("cluster-peer-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/cluster/peers", {
          method: "POST",
          body: JSON.stringify({
            name: document.getElementById("peer-name").value.trim(),
            url: document.getElementById("peer-url").value.trim(),
            insecure_skip_verify: document.getElementById("peer-insecure").checked,
            enabled: true,
          }),
        });
        document.getElementById("cluster-peer-form").reset();
        document.getElementById("peer-insecure").checked = true;
        renderCluster(res);
        toast("Push-Ziel gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("cluster-peers-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-cluster-peer-del]");
      if (!btn) return;
      if (!confirm("Dieses Push-Ziel wirklich entfernen?")) return;
      try {
        const res = await api(`/api/cluster/peers/${encodeURIComponent(btn.dataset.clusterPeerDel)}`, {
          method: "DELETE",
        });
        renderCluster(res);
        toast("Push-Ziel entfernt", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // MikroTik RouterOS v7 Sync controls
    document.getElementById("mikrotik-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        enabled: document.getElementById("mt-enabled").checked,
        url: document.getElementById("mt-url").value.trim(),
        domain_suffix: document.getElementById("mt-domain-suffix").value.trim(),
        username: document.getElementById("mt-username").value.trim(),
        password: document.getElementById("mt-password").value,
        interval_seconds: parseInt(document.getElementById("mt-interval").value, 10) || 60,
        insecure_skip_verify: document.getElementById("mt-skip-tls").checked,
        sync_dhcp_leases: document.getElementById("mt-sync-dhcp").checked,
        register_dns: document.getElementById("mt-register-dns").checked,
        include_bound_only: document.getElementById("mt-bound-only").checked,
        use_comment_as_name: document.getElementById("mt-use-comment").checked,
        write_back_comments: Boolean(document.getElementById("mt-write-back-comments") && document.getElementById("mt-write-back-comments").checked),
        sync_static_dns: document.getElementById("mt-sync-static").checked,
        sync_arp: Boolean(document.getElementById("mt-sync-arp") && document.getElementById("mt-sync-arp").checked),
        sync_neighbors: Boolean(document.getElementById("mt-sync-neighbors") && document.getElementById("mt-sync-neighbors").checked),
        allowed_servers: parseDomainInput(document.getElementById("mt-allowed-servers").value),
        allowed_cidrs: parseDomainInput(document.getElementById("mt-allowed-cidrs").value),
      };
      try {
        const res = await api("/api/mikrotik", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        renderMikroTik(res);
        toast("MikroTik-Einstellungen gespeichert", "success");
        if (payload.enabled) {
          // Immediately pull leases so the user sees results right away.
          try {
            const syncRes = await api("/api/mikrotik/sync", { method: "POST" });
            renderMikroTik(syncRes);
            toast(`Sync erfolgreich: ${(syncRes.status && syncRes.status.lease_count) || 0} Geräte übernommen`, "success");
          } catch (syncErr) {
            toast(`Gespeichert, aber Sync-Fehler: ${syncErr.message}`, "error");
            await loadMikroTik();
          }
        }
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-mt-sync").addEventListener("click", async (e) => {
      const btn = e.target;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Synchronisiere...";
      try {
        const res = await api("/api/mikrotik/sync", { method: "POST" });
        renderMikroTik(res);
        toast(`MikroTik Sync erfolgreich: ${(res.status && res.status.lease_count) || 0} DHCP-Leases geladen!`, "success");
      } catch (err) {
        toast(`MikroTik Sync fehlgeschlagen: ${err.message}`, "error");
        await loadMikroTik();
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("mt-search").addEventListener("input", (e) => {
      state.mikrotikSearch = e.target.value;
      renderMikroTikLeases();
      renderMikroTikARP();
      renderMikroTikNeighbors();
    });

    const wizIpEl = document.getElementById("mt-wiz-ip");
    const wizCidrEl = document.getElementById("mt-wiz-cidr");
    const wizCopyBtn = document.getElementById("btn-mt-wiz-copy");
    if (wizIpEl) wizIpEl.addEventListener("input", updateMikroTikRedirectWizard);
    if (wizCidrEl) wizCidrEl.addEventListener("input", updateMikroTikRedirectWizard);
    if (wizCopyBtn) {
      wizCopyBtn.addEventListener("click", async () => {
        const text = document.getElementById("mt-wiz-output")?.textContent || "";
        try {
          await navigator.clipboard.writeText(text);
          toast("RouterOS-v7-Regeln in die Zwischenablage kopiert", "success");
        } catch (_) {
          toast("Bitte den Text manuell markieren und kopieren", "error");
        }
      });
    }
    updateMikroTikRedirectWizard();

    const mtArpOnlyStatic = document.getElementById("mt-arp-only-static");
    if (mtArpOnlyStatic) {
      mtArpOnlyStatic.addEventListener("change", (e) => {
        state.mikrotikARPOnlyStatic = e.target.checked;
        renderMikroTikARP();
      });
    }

    const mtOnlyActive = document.getElementById("mt-only-active");
    if (mtOnlyActive) {
      mtOnlyActive.addEventListener("change", (e) => {
        state.mikrotikOnlyActive = e.target.checked;
        renderMikroTikLeases();
        renderMikroTikARP();
      });
    }

    const bindSortSelect = (id, stateKey, storageKey, renderFn) => {
      const sel = document.getElementById(id);
      if (!sel) return;
      sel.value = state[stateKey] || "ip-asc";
      sel.addEventListener("change", (e) => {
        state[stateKey] = e.target.value;
        try {
          localStorage.setItem(storageKey, state[stateKey]);
        } catch {}
        renderFn();
      });
    };
    bindSortSelect("discovered-sort", "discoveredSort", "localdns.sort.discovered", renderDiscoveredDevices);
    bindSortSelect("registered-sort", "registeredSort", "localdns.sort.registered", renderRegisteredDevices);
    bindSortSelect("mt-sort", "mikrotikSort", "localdns.sort.mikrotik", () => {
      renderMikroTikLeases();
      renderMikroTikARP();
      renderMikroTikNeighbors();
    });

    document.addEventListener("click", (e) => {
      const th = e.target.closest("th[data-sort-table][data-sort-col]");
      if (!th) return;
      const table = th.dataset.sortTable;
      const col = th.dataset.sortCol;
      const cfg = {
        discovered: { key: "discoveredSort", storage: "localdns.sort.discovered", render: renderDiscoveredDevices },
        registered: { key: "registeredSort", storage: "localdns.sort.registered", render: renderRegisteredDevices },
        mikrotik: {
          key: "mikrotikSort",
          storage: "localdns.sort.mikrotik",
          render: () => {
            renderMikroTikLeases();
            renderMikroTikARP();
            renderMikroTikNeighbors();
          },
        },
      }[table];
      if (!cfg) return;
      let next;
      if (col === "ip") {
        next = state[cfg.key] === "ip-asc" ? "ip-desc" : "ip-asc";
      } else if (col === "active") {
        next = "active-desc";
      } else {
        next = "name-asc";
      }
      state[cfg.key] = next;
      try {
        localStorage.setItem(cfg.storage, next);
      } catch {}
      cfg.render();
    });

    document.getElementById("mt-server-chips").addEventListener("click", (e) => {
      const chip = e.target.closest("[data-mt-server-chip]");
      if (!chip) return;
      const srv = chip.dataset.mtServerChip;
      const inp = document.getElementById("mt-allowed-servers");
      const current = parseDomainInput(inp.value);
      const idx = current.findIndex((s) => s.toLowerCase() === srv.toLowerCase());
      if (idx >= 0) {
        current.splice(idx, 1);
      } else {
        current.push(srv);
      }
      inp.value = current.join(", ");
      chip.classList.toggle("chip-encrypted", idx < 0);
      chip.textContent = (idx < 0 ? "✓ " : "+ ") + srv;
    });

    document.getElementById("view-mikrotik").addEventListener("click", async (e) => {
      const renameBtn = e.target.closest("[data-mt-rename-mac]");
      if (renameBtn) {
        const mac = renameBtn.dataset.mtRenameMac;
        const ip = renameBtn.dataset.mtRenameIp || "";
        const cur = renameBtn.dataset.mtRenameCur || "";
        const hint = renameBtn.dataset.mtRenameHint || "";
        const src = renameBtn.dataset.mtRenameSrc || "MikroTik";
        const existing = (state.mikrotikDevices || []).find((d) => (d.mac || "").toLowerCase() === mac);
        const suggested = (existing && existing.name) || cur || hint || "";
        const entered = window.prompt(
          `Name für Gerät ${mac}${ip ? ` (${ip})` : ""} eingeben:`,
          suggested
        );
        if (entered === null) return;
        const trimmed = entered.trim();
        if (!trimmed) {
          toast("Bitte einen Gerätenamen eingeben.", "error");
          return;
        }
        renameBtn.disabled = true;
        try {
          const res = await api("/api/devices", {
            method: "POST",
            body: JSON.stringify({
              mac,
              name: trimmed,
              group_ids: (existing && existing.group_ids) || [],
              last_ip: ip || (existing && existing.last_ip) || "",
              notes: (existing && existing.notes) || src,
            }),
          });
          if (Array.isArray(res.devices)) {
            state.mikrotikDevices = res.devices;
          }
          renderMikroTikLeases();
          renderMikroTikARP();
          toast(`Gerät als "${trimmed}" gespeichert`, "success");
        } catch (err) {
          toast(`Umbenennen fehlgeschlagen: ${err.message}`, "error");
        } finally {
          renameBtn.disabled = false;
        }
        return;
      }

      const btn = e.target.closest("[data-mt-assign-mac]");
      if (!btn) return;
      const mac = btn.dataset.mtAssignMac;
      const groupId = btn.dataset.mtAssignGroup;
      const lease = (state.mikrotikLeases || []).find((l) => (l.mac || "").toLowerCase() === mac);
      const arpEntry = (state.mikrotikARP || []).find((a) => (a.mac || "").toLowerCase() === mac);
      const existing = (state.mikrotikDevices || []).find((d) => (d.mac || "").toLowerCase() === mac);
      const nextGroups = new Set((existing && existing.group_ids) || []);
      const added = !nextGroups.has(groupId);
      if (added) {
        nextGroups.add(groupId);
      } else {
        nextGroups.delete(groupId);
      }
      const devName =
        (existing && existing.name) ||
        (lease && (lease.display_name || lease.host_name || lease.comment || lease.device_hint || lease.ip)) ||
        (arpEntry && (arpEntry.host_name || arpEntry.comment || arpEntry.device_hint || arpEntry.ip)) ||
        mac;
      const grp = (state.mikrotikGroups || []).find((g) => g.id === groupId);
      const lastIP = (lease && lease.ip) || (arpEntry && arpEntry.ip) || (existing && existing.last_ip) || "";
      const notes =
        (existing && existing.notes) ||
        (lease && lease.server ? `MikroTik (${lease.server})` : arpEntry && arpEntry.interface ? `MikroTik ARP (${arpEntry.interface})` : "");
      btn.disabled = true;
      try {
        const res = await api("/api/devices", {
          method: "POST",
          body: JSON.stringify({
            mac,
            name: devName,
            group_ids: Array.from(nextGroups),
            last_ip: lastIP,
            notes,
          }),
        });
        if (Array.isArray(res.devices)) {
          state.mikrotikDevices = res.devices;
        }
        renderMikroTikLeases();
        renderMikroTikARP();
        toast(
          added
            ? `"${devName}" zur Gruppe "${grp ? grp.name : groupId}" hinzugefügt`
            : `"${devName}" aus Gruppe "${grp ? grp.name : groupId}" entfernt`,
          "success"
        );
      } catch (err) {
        toast(`Gruppen-Zuordnung fehlgeschlagen: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
      }
    });

    // System-Log controls
    document.getElementById("syslog-search").addEventListener("input", (e) => {
      state.syslogSearch = e.target.value;
      loadSystemLogs();
    });
    document.getElementById("syslog-category").addEventListener("change", (e) => {
      state.syslogCategory = e.target.value || "all";
      loadSystemLogs();
    });
    document.getElementById("syslog-level-filters").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-syslog-level]");
      if (!pill) return;
      state.syslogLevel = pill.dataset.syslogLevel;
      document.querySelectorAll("#syslog-level-filters .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadSystemLogs();
    });
    document.getElementById("btn-syslog-refresh").addEventListener("click", loadSystemLogs);
    document.getElementById("btn-syslog-download").addEventListener("click", () => {
      const params = new URLSearchParams({
        level: state.syslogLevel || "all",
        category: state.syslogCategory || "all",
        search: state.syslogSearch || "",
      });
      window.location.href = `/api/logs/download?${params.toString()}`;
    });
    document.getElementById("btn-syslog-clear").addEventListener("click", async () => {
      if (!confirm("Gesamten System-Log-Puffer im Arbeitsspeicher leeren?")) return;
      try {
        const res = await api("/api/logs/clear", { method: "POST" });
        renderSystemLogs(res);
        toast("System-Log geleert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Authentication & Login controls
    document.getElementById("auth-enabled").addEventListener("change", updateAuthNewPwdVisibility);

    document.getElementById("auth-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const enabled = document.getElementById("auth-enabled").checked;
      const username = document.getElementById("auth-username").value.trim() || "admin";
      const currentPassword = document.getElementById("auth-current-password").value;
      const newPassword = document.getElementById("auth-new-password").value;
      const confirmPassword = document.getElementById("auth-confirm-password").value;

      if (enabled && newPassword !== confirmPassword) {
        toast("Die neuen Passwörter stimmen nicht überein", "error");
        return;
      }
      if (enabled && !state.auth.enabled && newPassword.length < 8) {
        toast("Passwort muss mindestens 8 Zeichen lang sein", "error");
        return;
      }
      try {
        const res = await api("/api/auth/password", {
          method: "PUT",
          body: JSON.stringify({
            enabled,
            username,
            current_password: currentPassword,
            new_password: newPassword,
          }),
        });
        state.auth.enabled = Boolean(res.enabled);
        state.auth.authenticated = Boolean(res.authenticated);
        if (res.username) state.auth.username = res.username;
        document.getElementById("auth-current-password").value = "";
        document.getElementById("auth-new-password").value = "";
        document.getElementById("auth-confirm-password").value = "";
        syncAuthUI();
        toast(enabled ? "Passwort-Schutz gespeichert & aktiviert" : "Passwort-Schutz deaktiviert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = document.getElementById("login-error");
      const btn = document.getElementById("btn-login-submit");
      errBox.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "Prüfe...";
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            username: document.getElementById("login-username").value.trim(),
            password: document.getElementById("login-password").value,
            totp_code: (document.getElementById("login-totp")?.value || "").trim(),
          }),
        });
        state.auth.enabled = Boolean(res.enabled);
        state.auth.authenticated = Boolean(res.authenticated);
        if (res.username) state.auth.username = res.username;
        document.getElementById("login-password").value = "";
        syncAuthUI();
        toast("Erfolgreich angemeldet", "success");
        switchView(state.activeView || "dashboard");
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "Anmelden";
      }
    });

    document.getElementById("btn-logout").addEventListener("click", async () => {
      try {
        await api("/api/auth/logout", { method: "POST" });
      } catch (_) {
        // ignore logout error
      }
      state.auth.authenticated = false;
      syncAuthUI();
      toast("Abgemeldet", "info");
    });

    // PWA Service Worker, Install Prompt & Mobile Bottom Navigation
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
    let deferredInstallPrompt = null;
    const installBtn = document.getElementById("btn-pwa-install");
    window.addEventListener("beforeinstallprompt", (ev) => {
      ev.preventDefault();
      deferredInstallPrompt = ev;
      if (installBtn) installBtn.classList.remove("hidden");
    });
    window.addEventListener("appinstalled", () => {
      deferredInstallPrompt = null;
      if (installBtn) installBtn.classList.add("hidden");
      toast("LocalDNS App installiert!", "success");
    });
    if (installBtn) {
      installBtn.addEventListener("click", async () => {
        if (!deferredInstallPrompt) return;
        deferredInstallPrompt.prompt();
        await deferredInstallPrompt.userChoice;
        deferredInstallPrompt = null;
        installBtn.classList.add("hidden");
      });
    }
    document.querySelectorAll("[data-mobile-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchView(btn.dataset.mobileView);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });

    // GitHub Releases Auto-Updater controls
    const updForm = document.getElementById("updater-form");
    if (updForm) {
      updForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const payload = {
          enabled: document.getElementById("upd-enabled").checked,
          auto_install: document.getElementById("upd-auto-install").checked,
          github_repo: document.getElementById("upd-repo").value.trim(),
          github_token: document.getElementById("upd-token").value.trim(),
          check_interval_hours: parseInt(document.getElementById("upd-interval").value, 10) || 6,
          notify_on_update: document.getElementById("upd-notify").checked,
          auto_update_peers: Boolean(document.getElementById("upd-auto-peers")?.checked),
        };
        try {
          const res = await api("/api/updater", { method: "PUT", body: JSON.stringify(payload) });
          renderUpdater(res);
          toast("Update-Einstellungen gespeichert", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    const updCheckBtn = document.getElementById("btn-upd-check");
    if (updCheckBtn) {
      updCheckBtn.addEventListener("click", async () => {
        const orig = updCheckBtn.textContent;
        updCheckBtn.disabled = true;
        updCheckBtn.textContent = "Prüfe GitHub...";
        try {
          const res = await api("/api/updater/check", { method: "POST" });
          renderUpdater(res);
          if (res.status && res.status.update_available) {
            toast(`Neue Version ${res.status.latest_version} verfügbar!`, "success");
          } else {
            toast("LocalDNS ist auf dem neuesten Stand.", "info");
          }
        } catch (err) {
          toast(`Update-Prüfung fehlgeschlagen: ${err.message}`, "error");
          await loadUpdater();
        } finally {
          updCheckBtn.disabled = false;
          updCheckBtn.textContent = orig;
        }
      });
    }

    const updInstallBtn = document.getElementById("btn-upd-install");
    if (updInstallBtn) {
      updInstallBtn.addEventListener("click", async () => {
        if (!window.confirm("LocalDNS jetzt über GitHub Releases aktualisieren? Der Dienst startet nach SHA256-Prüfung und Rollback-Sicherung kurz neu.")) {
          return;
        }
        updInstallBtn.disabled = true;
        try {
          const prevVersion = document.querySelector(".brand-ver")?.textContent || "";
          const res = await api("/api/updater/install", { method: "POST" });
          const targetVersion = (res.status && res.status.latest_version) || "";
          if (res.status) renderUpdater({ status: res.status });
          toast(res.message || "Update gestartet — verfolge Fortschritt live...", "success");

          // Poll /api/updater live so the user sees each phase and reloads automatically once restarted.
          let attempts = 0;
          let sawRestart = false;
          const poll = setInterval(async () => {
            attempts++;
            if (attempts > 60) {
              clearInterval(poll);
              updInstallBtn.disabled = false;
              toast("Update-Überwachung abgelaufen — bitte Seite manuell neu laden.", "error");
              return;
            }
            try {
              const u = await api("/api/updater");
              renderUpdater(u);
              const st = u.status || {};
              if (targetVersion && st.current_version === targetVersion) {
                clearInterval(poll);
                toast(`Erfolgreich auf ${st.current_version} aktualisiert — lade Oberfläche neu...`, "success");
                setTimeout(() => window.location.reload(), 1200);
                return;
              }
              if (sawRestart && !st.install_pending && st.current_version) {
                clearInterval(poll);
                if (st.last_install_err) {
                  toast(st.last_install_err, "error");
                  updInstallBtn.disabled = false;
                } else {
                  toast(`Dienst wieder online (${st.current_version || prevVersion})`, "success");
                  setTimeout(() => window.location.reload(), 1000);
                }
              }
            } catch (_err) {
              sawRestart = true;
              const box = document.getElementById("upd-status-box");
              if (box) {
                box.innerHTML = `<strong>Update läuft:</strong> Dienst startet neu — warte auf Rückmeldung...`;
              }
            }
          }, 1500);
        } catch (err) {
          toast(`Update fehlgeschlagen: ${err.message}`, "error");
          updInstallBtn.disabled = false;
        }
      });
    }

    function formatRemainingMMSS(remMs) {
      const totalSec = Math.max(0, Math.ceil(remMs / 1000));
      const h = Math.floor(totalSec / 3600);
      const m = Math.floor((totalSec % 3600) / 60);
      const s = totalSec % 60;
      const pad = (n) => String(n).padStart(2, "0");
      return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
    }

    function updateDashboardGroupCountdowns() {
      const list = document.getElementById("dash-groups-list");
      if (!list) return;
      const nowMs = Date.now();
      let anyExpired = false;
      list.querySelectorAll("[data-grp-bypass-until]").forEach((badge) => {
        const untilMs = Number(badge.getAttribute("data-grp-bypass-until")) || 0;
        if (untilMs <= 0) return;
        const rem = untilMs - nowMs;
        if (rem <= 0) {
          badge.removeAttribute("data-grp-bypass-until");
          anyExpired = true;
          return;
        }
        const clock = new Date(untilMs).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" });
        badge.textContent = `⏸ Pausiert · noch ${formatRemainingMMSS(rem)} (bis ${clock})`;
      });
      if (anyExpired) {
        loadDashboardGroups();
      }
    }

    async function loadDashboardGroups() {
      const card = document.getElementById("dash-groups-card");
      const list = document.getElementById("dash-groups-list");
      if (!card || !list) return;
      try {
        const res = await api("/api/groups");
        const groups = res.groups || [];
        const budgetStatus = res.budget_status || [];
        state.budgetStatus = budgetStatus;
        if (!groups.length) {
          card.classList.add("hidden");
          return;
        }
        card.classList.remove("hidden");
        const nowMs = Date.now();
        list.innerHTML = groups
          .map((g) => {
            const bypassMs = g.bypass_until ? Date.parse(g.bypass_until) : 0;
            const tempPaused = !g.bypass_blocklists && bypassMs > nowMs;
            const paused = g.bypass_blocklists || tempPaused;
            const clock = tempPaused
              ? new Date(bypassMs).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })
              : "";
            const badge = g.bypass_blocklists
              ? `<span class="badge badge-redirect">Dauerhaft frei</span>`
              : tempPaused
              ? `<span class="badge badge-redirect" data-grp-bypass-until="${bypassMs}">⏸ Pausiert · noch ${escapeHtml(formatRemainingMMSS(bypassMs - nowMs))} (bis ${escapeHtml(clock)})</span>`
              : `<span class="badge badge-allowed">● Schutz aktiv</span>`;
            const controls = g.bypass_blocklists
              ? ""
              : tempPaused
              ? `<button type="button" class="btn btn-sm btn-primary" data-grp-pause="${escapeHtml(g.id)}" data-grp-min="0">Fortsetzen</button>`
              : `<button type="button" class="btn btn-sm btn-ghost" data-grp-pause="${escapeHtml(g.id)}" data-grp-min="15">15m</button><button type="button" class="btn btn-sm btn-ghost" data-grp-pause="${escapeHtml(g.id)}" data-grp-min="60">1h</button>`;
            const borderStyle = tempPaused
              ? "border-color:rgba(245,158,11,0.55);background:rgba(245,158,11,0.08)"
              : paused
              ? "border-color:rgba(245,158,11,0.35);background:rgba(245,158,11,0.05)"
              : "border-color:var(--border);background:var(--surface-2,rgba(255,255,255,0.03))";
            const gBudgets = budgetStatus.filter((b) => b.group_id === g.id && b.enabled);
            const budgetsHtml = gBudgets.length
              ? `<div class="dash-budget-list">${gBudgets
                  .map((b) => {
                    const pct = Math.min(100, Math.max(0, Number(b.percent_used) || 0));
                    const fillClass = b.exhausted || pct >= 100 ? "danger" : pct >= 75 ? "warn" : "ok";
                    const colorStyle = b.exhausted ? "color:#ef4444;font-weight:600" : pct >= 75 ? "color:#f59e0b" : "color:var(--text-muted)";
                    const resetBtn = b.exhausted
                      ? `<button type="button" class="btn btn-xs btn-ghost" data-dash-budget-reset="${escapeHtml(b.budget_id)}" data-grp-id="${escapeHtml(g.id)}">Reset</button>`
                      : "";
                    return `<div class="dash-budget-row">
                      <span>${escapeHtml(b.name)}</span>
                      <span class="dash-budget-bar"><span class="budget-bar-fill ${fillClass}" style="display:block;width:${pct}%"></span></span>
                      <span style="font-variant-numeric:tabular-nums;${colorStyle}">${b.used_minutes}/${b.limit_minutes} Min.${b.exhausted ? " · gesperrt" : ""}</span>
                      <span style="display:inline-flex;gap:4px;margin-left:auto">
                        <button type="button" class="btn btn-xs btn-ghost" data-dash-budget-bonus="${escapeHtml(b.budget_id)}" data-grp-id="${escapeHtml(g.id)}">+15m</button>
                        ${resetBtn}
                      </span>
                    </div>`;
                  })
                  .join("")}</div>`
              : "";
            return `<div style="display:flex;align-items:center;gap:8px;padding:7px 10px;border:1px solid;${borderStyle};border-radius:10px;flex-wrap:wrap">
              <strong style="font-size:12.5px">${escapeHtml(g.name)}</strong>
              ${badge}
              <span style="display:inline-flex;gap:4px;margin-left:auto">${controls}</span>
              ${budgetsHtml}
            </div>`;
          })
          .join("");
        list.querySelectorAll("[data-grp-pause]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const gid = btn.getAttribute("data-grp-pause");
            const mins = parseInt(btn.getAttribute("data-grp-min"), 10) || 0;
            const origLabel = btn.textContent;
            btn.disabled = true;
            btn.textContent = "…";
            try {
              const pres = await api(`/api/groups/${encodeURIComponent(gid)}/pause`, {
                method: "POST",
                body: JSON.stringify({ minutes: mins }),
              });
              const csSuffix = formatClusterSyncSuffix(pres.cluster_sync);
              toast((mins > 0 ? `Gruppe für ${mins} Minuten pausiert` : "Gruppen-Schutz wieder aktiv") + csSuffix, "success");
              await loadDashboardGroups();
            } catch (err) {
              toast(err.message, "error");
              btn.disabled = false;
              btn.textContent = origLabel;
            }
          });
        });
        list.querySelectorAll("[data-dash-budget-bonus]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const gid = btn.getAttribute("data-grp-id");
            const bid = btn.getAttribute("data-dash-budget-bonus");
            btn.disabled = true;
            try {
              const bres = await api(`/api/groups/${encodeURIComponent(gid)}/budgets/${encodeURIComponent(bid)}/bonus`, {
                method: "POST",
                body: JSON.stringify({ minutes: 15 }),
              });
              toast(`+15 Bonusminuten gewährt${formatClusterSyncSuffix(bres.cluster_sync)}`, "success");
              await loadDashboardGroups();
            } catch (err) {
              toast(err.message, "error");
              btn.disabled = false;
            }
          });
        });
        list.querySelectorAll("[data-dash-budget-reset]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const gid = btn.getAttribute("data-grp-id");
            const bid = btn.getAttribute("data-dash-budget-reset");
            btn.disabled = true;
            try {
              const bres = await api(`/api/groups/${encodeURIComponent(gid)}/budgets/${encodeURIComponent(bid)}/reset`, {
                method: "POST",
                body: JSON.stringify({}),
              });
              toast(`Zeitbudget zurückgesetzt${formatClusterSyncSuffix(bres.cluster_sync)}`, "success");
              await loadDashboardGroups();
            } catch (err) {
              toast(err.message, "error");
              btn.disabled = false;
            }
          });
        });
      } catch (_err) {
        // Non-critical dashboard widget
      }
    }

    // Initial auth check, hash shortcut routing, load & live timers
    loadAuthStatus().then((auth) => {
      if (!auth.enabled || auth.authenticated) {
        loadUpdater();
        const hashView = (window.location.hash || "").replace(/^#/, "");
        if (hashView && viewTitles[hashView] && hashView !== "dashboard") {
          switchView(hashView);
        } else {
          loadStatus();
          loadDeviceDropdown();
          loadDashboardGroups();
        }
      }
    });

    state.countdownTimer = setInterval(() => {
      if (state.auth.enabled && !state.auth.authenticated) return;
      if (state.pauseUntilMs > 0) {
        const wasPaused = state.pauseUntilMs > Date.now();
        renderBlockingBanner();
        if (!wasPaused) {
          state.pauseUntilMs = 0;
          toast("Pause abgelaufen — Blocklisten sind wieder aktiv", "success");
          loadStatus();
        }
      }
      updateDashboardGroupCountdowns();
    }, 1000);

    state.refreshTimer = setInterval(() => {
      if (document.hidden) return;
      if (state.auth.enabled && !state.auth.authenticated) return;
      if (state.activeView === "dashboard") {
        loadStatus();
      } else if (state.activeView === "querylog" && !state.queryStream && document.getElementById("query-live-stream")?.checked) {
        loadQueries();
      } else if (state.activeView === "systemlog" && document.getElementById("syslog-autorefresh").checked) {
        loadSystemLogs();
      }
    }, 3000);
  }

  // --- FRITZ!Box TR-064 Sync & Hard Timeout ---
  const fbState = { hosts: [], groups: [], devices: [], filter: "all", search: "", bound: false };

  function updateFritzBoxBadge(cfg, st) {
    const b = document.getElementById("nav-fritzbox-badge");
    if (!b) return;
    if (!cfg || !cfg.enabled) { b.textContent = "Aus"; return; }
    b.textContent = String((st && st.host_count) || 0);
  }

  function renderFritzBoxHosts() {
    const tbody = document.getElementById("fb-hosts-tbody");
    if (!tbody) return;
    const q = (fbState.search || "").toLowerCase();
    const list = (fbState.hosts || []).filter((h) => {
      if (fbState.filter === "active" && !h.active) return false;
      if (fbState.filter === "guest" && !h.guest) return false;
      if (q) {
        const hay = `${h.display_name || ""} ${h.host_name || ""} ${h.ip || ""} ${h.mac || ""} ${h.vendor || ""} ${h.device_hint || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Keine passenden FRITZ!Box-Geräte gefunden.</td></tr>';
      return;
    }
    const devByMAC = new Map((fbState.devices || []).map((d) => [String(d.mac || "").toLowerCase(), d]));
    tbody.innerHTML = list.map((h) => {
      const macKey = String(h.mac || "").toLowerCase();
      const dev = devByMAC.get(macKey);
      const assignedGid = dev && dev.group_ids && dev.group_ids[0] ? dev.group_ids[0] : "";
      const grpOpts = ['<option value="">— Keine Gruppe —</option>'].concat(
        (fbState.groups || []).map((g) => `<option value="${escapeHtml(g.id)}" ${g.id === assignedGid ? "selected" : ""}>${escapeHtml(g.name)}</option>`)
      ).join("");
      const badges = [];
      badges.push(h.active ? '<span class="badge badge-allowed">Online</span>' : '<span class="badge badge-type">Offline</span>');
      if (h.guest) badges.push('<span class="badge badge-local">Gast</span>');
      if (h.random_mac) badges.push('<span class="badge badge-blocked" title="Private/Zufällige MAC-Adresse erkannt">Zufalls-MAC</span>');
      if (h.managed_block) badges.push('<span class="badge badge-blocked">Auszeit (WAN)</span>');
      else if (h.wan_blocked) badges.push('<span class="badge badge-blocked">WAN gesperrt</span>');
      const hint = h.device_hint ? ` · <span class="muted">${escapeHtml(h.device_hint)}</span>` : "";
      const wanBtn = h.ip ? `<button type="button" class="btn btn-sm ${h.wan_blocked ? "btn-primary" : "btn-danger-ghost"}" data-fb-wan-ip="${escapeHtml(h.ip)}" data-fb-wan-dis="${h.wan_blocked ? "0" : "1"}">${h.wan_blocked ? "Freigeben" : "Sperren"}</button>` : "—";
      const grpCtrl = h.mac ? `<div style="display:flex;gap:6px;align-items:center"><select data-fb-grp-sel="${escapeHtml(h.mac)}" style="min-width:120px">${grpOpts}</select><button type="button" class="btn btn-sm btn-ghost" data-fb-grp-save="${escapeHtml(h.mac)}" data-fb-dev-name="${escapeHtml(h.display_name || h.host_name || h.ip || h.mac)}" data-fb-dev-ip="${escapeHtml(h.ip || "")}">✓</button></div>` : "—";
      return `<tr>
        <td><strong>${escapeHtml(h.display_name || h.ip || "—")}</strong>${hint}${h.fqdn ? `<div class="muted" style="font-size:11px">${escapeHtml(h.fqdn)}</div>` : ""}</td>
        <td class="mono">${escapeHtml(h.ip || "—")}</td>
        <td class="mono" style="font-size:12px">${escapeHtml(h.mac || "—")}${h.vendor ? `<div class="muted">${escapeHtml(h.vendor)}</div>` : ""}</td>
        <td><div style="display:flex;gap:4px;flex-wrap:wrap">${badges.join("")}</div></td>
        <td>${grpCtrl}</td>
        <td class="col-right">${wanBtn}</td>
      </tr>`;
    }).join("");
  }

  function applyFritzBoxData(data) {
    const cfg = data.config || {};
    const st = data.status || {};
    fbState.hosts = st.hosts || [];
    fbState.groups = data.groups || [];
    fbState.devices = data.devices || [];

    const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
    const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
    setChk("fb-enabled", cfg.enabled);
    setVal("fb-host", cfg.host || "fritz.box");
    setVal("fb-username", cfg.username || "");
    setVal("fb-password", "");
    setVal("fb-interval", cfg.interval_seconds || 60);
    setVal("fb-domain-suffix", cfg.domain_suffix || "");
    setChk("fb-use-https", cfg.use_https !== false);
    setChk("fb-insecure", cfg.insecure_skip_verify !== false);
    setChk("fb-register-dns", cfg.register_dns !== false);
    setChk("fb-include-inactive", cfg.include_inactive !== false);
    setChk("fb-hard-timeout", cfg.hard_timeout_enabled);

    const hint = document.getElementById("fb-pw-hint");
    if (hint) hint.textContent = data.has_password ? "(gespeichert)" : "(nicht gesetzt)";
    const badge = document.getElementById("fb-status-badge");
    if (badge) {
      if (!cfg.enabled) { badge.className = "badge badge-type"; badge.textContent = "Deaktiviert"; }
      else if (st.last_error) { badge.className = "badge badge-blocked"; badge.textContent = "Fehler"; }
      else { badge.className = "badge badge-allowed"; badge.textContent = cfg.hard_timeout_enabled ? "Aktiv · Harte Auszeit" : "Aktiv"; }
    }
    const errEl = document.getElementById("fb-error-banner");
    if (errEl) {
      const msg = data.error || st.last_error || "";
      errEl.textContent = msg;
      errEl.classList.toggle("hidden", !msg);
    }
    const ls = document.getElementById("fb-last-sync");
    if (ls) ls.textContent = st.last_success ? `Letzter Sync: ${new Date(st.last_success).toLocaleTimeString("de-DE")}` : "Noch nicht synchronisiert";
    const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = String(v); };
    setTxt("fb-kpi-total", st.host_count || 0);
    setTxt("fb-kpi-active", st.active_count || 0);
    setTxt("fb-kpi-guest", st.guest_count || 0);
    setTxt("fb-kpi-blocked", st.wan_blocked_count || 0);
    updateFritzBoxBadge(cfg, st);
    renderFritzBoxHosts();
  }

  function bindFritzBoxEvents() {
    if (fbState.bound) return;
    fbState.bound = true;
    document.getElementById("fb-config-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const body = {
          enabled: document.getElementById("fb-enabled").checked,
          host: document.getElementById("fb-host").value.trim(),
          username: document.getElementById("fb-username").value.trim(),
          password: document.getElementById("fb-password").value,
          interval_seconds: parseInt(document.getElementById("fb-interval").value, 10) || 60,
          domain_suffix: document.getElementById("fb-domain-suffix").value.trim(),
          use_https: document.getElementById("fb-use-https").checked,
          insecure_skip_verify: document.getElementById("fb-insecure").checked,
          register_dns: document.getElementById("fb-register-dns").checked,
          include_inactive: document.getElementById("fb-include-inactive").checked,
          hard_timeout_enabled: document.getElementById("fb-hard-timeout").checked,
        };
        const data = await api("/api/fritzbox", { method: "PUT", body: JSON.stringify(body) });
        applyFritzBoxData(data);
        toast("FRITZ!Box-Einstellungen gespeichert", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
    document.getElementById("btn-fb-sync")?.addEventListener("click", async () => {
      const btn = document.getElementById("btn-fb-sync");
      if (btn) btn.disabled = true;
      try {
        const data = await api("/api/fritzbox/sync", { method: "POST" });
        applyFritzBoxData(data);
        toast(`FRITZ!Box synchronisiert (${data.status?.host_count || 0} Geräte)`, "success");
      } catch (err) {
        toast(err.message, "error");
        await loadFritzBox();
      } finally {
        if (btn) btn.disabled = false;
      }
    });
    document.getElementById("fb-search")?.addEventListener("input", (e) => {
      fbState.search = e.target.value || "";
      renderFritzBoxHosts();
    });
    document.querySelectorAll("[data-fb-filter]").forEach((p) => {
      p.addEventListener("click", () => {
        fbState.filter = p.dataset.fbFilter || "all";
        document.querySelectorAll("[data-fb-filter]").forEach((x) => x.classList.toggle("active", x === p));
        renderFritzBoxHosts();
      });
    });
    document.getElementById("fb-hosts-tbody")?.addEventListener("click", async (e) => {
      const saveBtn = e.target.closest("[data-fb-grp-save]");
      if (saveBtn) {
        const mac = saveBtn.dataset.fbGrpSave;
        const sel = document.querySelector(`[data-fb-grp-sel="${CSS.escape(mac)}"]`);
        const gid = sel ? sel.value : "";
        try {
          await api("/api/devices", {
            method: "POST",
            body: JSON.stringify({
              mac,
              name: saveBtn.dataset.fbDevName || mac,
              last_ip: saveBtn.dataset.fbDevIp || "",
              group_ids: gid ? [gid] : [],
            }),
          });
          toast("Gerät & Gruppe gespeichert", "success");
          await loadFritzBox();
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }
      const wanBtn = e.target.closest("[data-fb-wan-ip]");
      if (wanBtn) {
        const ip = wanBtn.dataset.fbWanIp;
        const disallow = wanBtn.dataset.fbWanDis === "1";
        wanBtn.disabled = true;
        try {
          await api("/api/fritzbox/wan-access", {
            method: "POST",
            body: JSON.stringify({ ip, disallow }),
          });
          toast(disallow ? `WAN-Zugang für ${ip} gesperrt` : `WAN-Zugang für ${ip} freigegeben`, "success");
          await loadFritzBox();
        } catch (err) {
          toast(err.message, "error");
        } finally {
          wanBtn.disabled = false;
        }
      }
    });
  }

  async function loadFritzBox() {
    bindFritzBoxEvents();
    try {
      const data = await api("/api/fritzbox");
      applyFritzBoxData(data);
    } catch (err) {
      toast(`FRITZ!Box Status konnte nicht geladen werden: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", init);
  window.addEventListener("localdns:services-changed", () => {
    if (typeof loadDevicesAndGroups === "function") loadDevicesAndGroups();
  });
})();
