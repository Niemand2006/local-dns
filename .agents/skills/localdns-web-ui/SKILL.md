---
name: localdns-web-ui
description: >-
  Use this skill when modifying or debugging the LocalDNS HTTP/HTTPS API
  (internal/web/*.go) or the embedded web interface (index.html, app.js,
  style.css, setup.js). Provides exact line-range maps so large monolithic
  files never need to be read in full.
---

# LocalDNS Web-API & Frontend Landkarte

Alle Pfade relativ zu `C:\Users\Christian\antigravity\DNS\local-dns\internal\web\`.
Das Frontend unter `static/` wird über `//go:embed` direkt in die Go-Binary eingebettet (kein Node.js-Build nötig).

> **Wichtig:** Zeilenangaben sind Orientierungspunkte (Stand beim Anlegen). Immer nur gezielte Blöcke (~50–150 Zeilen) lesen und bei größeren Umstellungen kurz aktualisieren.

## 1. Go-Dateien in `internal/web/`

- **`auth.go`** (~532 Z.) — Session-Login, Passwort-Hash, `securityMiddleware`, CSRF/Header-Schutz, Endpunkte `/api/auth/*`.
- **`remote_dns.go`** (~783 Z.) — `/api/remote-dns/*`, QR-Code-Generierung, Apple `.mobileconfig`, öffentliche Setup-Seite `/setup/` (`static/setup.js`), `/api/dyndns/*`.
- **`cluster.go`** (~281 Z.) — `/api/cluster/*` (Admin-UI-Verwaltung + Weiterleitung der HMAC-geschützten `/api/cluster/sync` & `/api/cluster/push` an `cluster.Manager`).
- **`diagnostics.go`** (~286 Z.) — `/api/diagnostics/dns` (dig-Style Lookup) & `/api/diagnostics/reachability` (443/853 Self-Check).
- **`hetzner_dns.go`** (~158 Z.) — `/api/hetzner-dns/*` (Config mit Auto-Fallback auf TLS/DynDNS-Token, Zonen- & Record-CRUD).
- **`mikrotik.go`** (~95 Z.) — `/api/mikrotik` & `/api/mikrotik/sync` für RouterOS v7 DHCP-/DNS-Sync.
- **`fritzbox.go`** — `/api/fritzbox`, `/api/fritzbox/sync` & `/api/fritzbox/wan-access` für TR-064 Host-Sync & WAN-Sperre.
- **`chores.go`** — `/api/chores`, `/api/chores/presets`, `/api/chores/claim` (LAN-Kinder-Portal) & `/api/chores/claims/{id}/decide` (Sparkonto-Gutschrift, First-Decider-Wins).
- **`v161_features.go`** — Sparkonto-Kontoauszug (`/api/groups/{id}/bank/history`), Zufalls-MAC-Wächter (`/api/devices/unknown*`), eigene 1-Klick-Dienste (`/api/services/custom*`) & 4-Schritt-Einrichtungs-Assistent (`/api/onboarding/*`).
- **`health_dns.go`** — LAN-/VPN-begrenzter `GET`/`HEAD /health/dns` Live-DNS-Probe-Endpunkt für MikroTik Netwatch & OPNsense HAProxy/Monit (+ Multi-Site HA-Assistent im Cluster-Tab in `features.js`).
- **`tls_certs.go`** (~310 Z.) — `/api/tls/certificates` CRUD, `/obtain` & `/default` für die einheitliche Zertifikatsverwaltung sowie `buildCertOptions` für HTTPS-/Deploy-Dropdowns.
- **`systemlog.go`** (~68 Z.) — `/api/logs`, `/api/logs/download` & `/api/logs/clear` für den System-Log-Viewer.
- **`query_features.go`** (~400 Z.) — `/api/temp-allows*` (temporäre Freigaben), `/api/clients/stats` (Geräte-Detailansicht), Query-Filter-Parser & `/api/queries/stream` (SSE-Live-Stream mit `ResponseController`-Deadlines, Per-IP-Limit & Reset bei Reload/Shutdown).
- **`backups.go`** (~128 Z.) — `/api/backups*` (Auto-Backup-Zeitplan, Rotation, manueller Snapshot, Download, 1-Klick-Restore & Löschen).
- **`budgets.go`** — Tageskontingente (`GET /api/groups/budgets`, `PUT /api/groups/{id}/budgets`, `POST /api/groups/{id}/budgets/{budgetId}/bonus`, `POST /api/groups/{id}/budgets/{budgetId}/reset`) & `syncPauseToCluster` (`cluster_sync`-Antwortfeld).
- **`api_tokens.go`** — Scoped Bearer API-Tokens (`/api/auth/tokens*`, SHA-256 gehasht in `AuthConfig.APITokens`, Scope-Prüfung `read:status` inkl. `/api/groups/budgets`, `read:queries`, `write:pause` inkl. Gruppen-Pause/Focus/Budget-Bonus/Reset, `write:temp-allow`).
- **`audit.go`** — Config-Audit-Log Ring-Buffer (`GET /api/audit`) & Snapshot-Diff (`GET /api/backups/diff?name=...`) mit Secret-Maskierung.
- **`diagnose_client.go`** — 60s-Geräte-Diagnose (`GET /api/clients/diagnose?client=...&window_sec=60`, gruppiert nach Domain & Treffer-Quelle).
- **`tls_verify.go`** — Live-TLS-Prüfung für Cert-Deploy-Ziele (`POST /api/tls/deploy/targets/{id}/verify` mit SHA-256-Abgleich).
- **`static/features.js`** — Modulares Frontend für Command-Palette (`Strg+K`), 60s-Diagnose-Modal, TLS-Verify, Cluster-Komplett-Update (`Primary → Secondaries`), API-Tokens & Audit-Log/Diff.
- **`server_test.go` / `security_test.go` / `features_test.go`** — API-, Sicherheits- & Feature-Tests (`go test ./internal/web/...`).

### `server.go` (~3.070 Zeilen) — Abschnitts-Index

| Bereich | Zeilen (ca.) | Inhalt / Routen |
| :--- | :--- | :--- |
| Routen-Registrierung | `85–235` | Alle `mux.HandleFunc(...)` inkl. `/dns-query/{token}`, `/setup/`, `static/` |
| Server-Lifecycle & TLS | `245–545` | `Start`, `RebindWeb`, `ApplyTLS`, `stopTLSServersLocked`, `Shutdown` |
| Status, Cache, Pause, Test | `550–745` | `/api/status`, `/api/cache/clear`, `/api/blocking/*`, `/api/test-domain` |
| Gruppen, Services, Geräte | `746–1130` | `/api/services`, `/api/groups/*`, `/api/devices/*` |
| Query-Log | `1131–1155` | `/api/queries` |
| Blocklisten | `1156–1315` | `/api/blocklists/*` |
| Whitelist/Blacklist/Regex | `1316–1495` | `/api/domains`, `/api/whitelist`, `/api/blacklist`, `/api/regex-blacklist` |
| Local Records & Cond. Fwd | `1496–1640` | `/api/local-records`, `/api/conditional-forwards` |
| Settings, Ports, Restart | `1641–1940` | `/api/settings`, `/api/settings/ports`, `/api/system/restart` |
| IP-Schutz Guard/GeoIP/Bans | `1941–2150` | `/api/proxy/guard/*`, `/api/proxy/geoip/*`, `/api/proxy/bans/*` |
| IP-Blocklisten (IPv64) | `2151–2500` | `/api/proxy/ipblock/*` |
| TLS & 1-Klick-Cert-Deploy | `2501–2830` | `/api/tls`, `/api/tls/obtain`, `/api/tls/deploy/*` |
| Notify & Backup | `2831–3072` | `/api/notify/*`, `/api/backup/export`, `/api/backup/import` |

## 2. `static/index.html` (~2.600 Zeilen) — Views & Modals

| View / Bereich | Zeilen (ca.) | Element-ID |
| :--- | :--- | :--- |
| Sidebar & Main-Header | `11–170` | — |
| Dashboard | `171–325` | `#view-dashboard` |
| Blocklists | `326–380` | `#view-blocklists` |
| Devices & Groups (Subtabs) | `381–522` | `#view-devices` (Groups `391`, MAC Devices `442`) |
| Query Log | `523–569` | `#view-querylog` |
| Whitelist & Blacklist | `570–626` | `#view-domains` |
| Local DNS Records | `627–722` | `#view-localrecords` |
| Unterwegs, DynDNS & IP-Schutz (4 Subtabs) | `723–1195` | `#view-remote` (Remote DNS, DynDNS, `#remote-subtab-guard`, `#remote-subtab-ipblock`) |
| Multi-Site Cluster Sync | `1196–1500` | `#view-cluster` |
| Hetzner DNS Manager | `1501–1655` | `#view-hetznerdns` |
| MikroTik RouterOS v7 | `1656–1800` | `#view-mikrotik` |
| FRITZ!Box (TR-064) | nach `#view-mikrotik` | `#view-fritzbox` |
| Diagnose-Center | `1801–1895` | `#view-diagnostics` |
| System-Log | `1896–1950` | `#view-systemlog` (inkl. Config-Audit-Log) |
| Updates (zentral für Server & Cluster) | — | `#view-updates` |
| Zertifikate (Multi-Cert, ACME, Deploy) | `1951–2220` | `#view-certificates` |
| Settings (HTTP/HTTPS, Ports, Notify) | `2221–2560` | `#view-settings` |
| QR Modal & Login Overlay | `2561–2610` | QR-Modal & Login |

## 3. `static/app.js` (~5.350 Zeilen) — Abschnitts-Index

| Abschnitt | Ab Zeile (ca.) | Kernfunktionen |
| :--- | :--- | :--- |
| Utilities & API-Helper | `58` | `toast`, `parseDomainInput`, Formatierer |
| Navigation & Subtabs | `206` | `switchView`, `switchRemoteSubtab` (4 Subtabs inkl. `guard` & `ipblock`), `switchDevicesSubtab` |
| Global Status, Pause & Charts | `285` | `loadStatus`, `renderBlockingBanner`, `renderDailyHistoryChart`, `renderHourlyChart` |
| Domain Test | `677` | `handleTestDomain` |
| Blocklists | `740` | `loadBlocklists`, `renderBlocklists`, `handleAddBlocklist` |
| Devices & Groups | `921` | `loadDevicesAndGroups`, `renderGroups`, `saveGroupUpdate`, `renderRegisteredDevices` |
| Query Log | `1316` | `loadQueries`, `renderQueries`, `handleQuickDomainAction` |
| Whitelist/Blacklist/Regex | `1421` | `loadDomains`, `renderRegexList`, `renderDomainList` |
| Local Records & Cond. Fwd | `1470` | `loadLocalRecords` |
| IP-Blocklisten (IPv64) & Attack Guard / GeoIP | `1570` | `loadIPBlock`, `renderIPBlocklists`, `renderBlockedEvents`, `loadProxyGuard`, `renderProxyGuard` |
| System-Log & Settings / Notify | `1900` | `loadSystemLogs`, `renderSystemLogs`, `loadSettings`, `loadNotify` |
| TLS / Multi-Zertifikate & Deploy | `2020` | `loadTLS`, `loadManagedCerts`, `populateCertDropdowns`, `loadDeployTargets` |
| Remote DNS & QR Modal | `2350` | `loadRemoteDNS`, `renderRemoteClients`, `openQRModal` |
| Built-in DynDNS | `2600` | `loadDynDNS`, `renderDynDNS` |
| Multi-Site Cluster Sync | `2685` | `loadCluster`, `renderCluster`, `runClusterSyncNow` |
| Hetzner DNS & MikroTik Sync | `3350` | `loadHetznerDNS`, `loadMikroTik`, `renderMikroTik` |
| Event Binding (`init`) & Diagnose | `4400` | Alle `addEventListener`-Bindings für Formulare, Buttons, Tabs |

## 4. `static/style.css` (~2.180 Zeilen) — Abschnitts-Index

- Layout & Theme-Variablen: `1–122` · Sidebar: `123–320` · Main & Pause-Popover: `321–506`
- Subtabs / Groups / Devices / Toggle: `507–850` · Cards / KPI / Charts / Health: `851–1164`
- Proxy Access Log / Distribution / Top-Lists / Blocklists: `1165–1536`
- Forms / Buttons / Tables / Badges / Domain-Listen: `1537–1845`
- Settings / Group Schedule / Toasts / Responsive: `1846–2073`
- Login Overlay / Light-Mode-Tuning / QR Modal: `2074–2180`

## Verifikation nach Änderungen

```powershell
Set-Location C:\Users\Christian\antigravity\DNS\local-dns
go test ./internal/web/...
```
