# LocalDNS — Projekt-Gedächtnis

Kompakter, als einzelne Binary gebauter **Go-1.26-Server** (`local-dns/`) mit lokalem DNS-Blocker (UDP/TCP, DoT, DoH), Geräte-/Gruppen-Richtlinien, IP-Schutz für DoT/DoH (IPv64 IP-Blocklisten, GeoIP, Rate-Limit/Auto-Ban), TLS/ACME & 1-Klick-Zertifikats-Deployment, DynDNS, Hetzner-DNS-Manager, MikroTik-RouterOS-v7-Sync, FRITZ!Box-TR-064-Sync & harter Auszeit, Multi-Site-Cluster-Sync, Push-Benachrichtigungen, System-Log und eingebettetem Vanilla-JS-Webinterface (`//go:embed static/*`).

> **Hinweis:** `local-dns/README.md` beschreibt nur einen älteren Kernstand; maßgeblich ist diese Übersicht inkl. der Skills unter `.agents/skills/`.

## Token-Spar-Regeln (für den Agenten)

1. **Keine monolithischen Dateien komplett lesen:** `app.js` (~4.800 Z.), `server.go` (~3.400 Z.), `index.html` (~2.380 Z.), `style.css` (~2.180 Z.) und `config.go` (~2.050 Z.) **niemals** vollständig einlesen. Zuerst den passenden Skill unter `.agents/skills/` laden und direkt in den relevanten Zeilenbereich springen oder gezielt suchen.
2. **Cache-Ordner ignorieren:** `cache/` (Root) und `local-dns/cache/` enthalten heruntergeladene Blocklisten & `stats-history.json` — niemals durchsuchen oder bearbeiten.
3. **Verbindliche Abschluss-Prüfung (Gedächtnis aktuell halten):** Vor der finalen Antwort nach jeder Code-Änderung kurz prüfen: Wurden neue Pakete, Dateien, API-Routen, UI-Views/Subtabs, Config-Structs, Build-Schritte oder Architektur-Entscheidungen hinzugefügt bzw. wesentlich geändert? Falls ja, `GEMINI.md` und/oder den betroffenen Skill unter `.agents/skills/` **sofort mit aktualisieren**, bevor die Aufgabe abgeschlossen wird. Kleine Bugfixes oder lokale Detailänderungen bewusst *nicht* eintragen.

## Projektlayout & Befehle

Das Go-Modul (`module local-dns`) liegt im Unterordner **`local-dns/`** — alle `go`-Befehle dort ausführen:

```powershell
Set-Location C:\Users\Christian\antigravity\DNS\local-dns
go test ./...                           # Alle Unit- & Security-Tests
go test ./internal/proxy/...            # Gezielte Paket-Tests
go build -o local-dns.exe .             # Windows-Binary bauen
.\local-dns.exe -dns :1053 -web :8080   # Lokal ohne Admin-Rechte testen
go run ./packaging/mkdeb -version X.Y.Z # Linux .deb + .tar.gz Releases bauen
```

## Paket-Landkarte (`local-dns/`)

| Pfad | Aufgabe |
| :--- | :--- |
| `main.go` | Einstiegspunkt, CLI-Flags (`-config`, `-dns`, `-web`), Verdrahtung aller Manager, Graceful Shutdown & `INVOCATION_ID` systemd-Neustart |
| `internal/config/` | Thread-sicherer, atomarer `config.json`-Store (`Store.Snapshot`, `Store.Update`, `AddOnChange`), alle Config-Structs, `Normalize*`/`Validate*`, Backup Export/Import & automatische Backup-Rotation (`backup.go`) |
| `internal/dnsserver/` | DNS-Server (UDP/TCP, Port-53-ACL, Anti-Bypass-Canaries, Split-Horizon, DNS-Rebinding-Schutz, CNAME-Cloaking, `block_mode: "page"`, `server.go`), DNS-Tunneling-/DGA-Erkennung (`threat.go`), DNS-Cache mit Min/Max-TTL-Clamping, Prefetch, Serve-Stale RFC 8767 & Cache-Inspektor (`cache.go`), Upstream-Resolver (`upstream.go`), Remote DNS DoT/DoH (`remote.go`), Diagnose-Lookup |
| `internal/blocklist/` | Blocklist-Download, Cache, Hosts/Domain/Wildcard/ABP-Parser, Regex-Blacklist, Whitelist-Vorrang, Subdomain-Matching (`manager.go`) |
| `internal/devices/` | ARP-MAC-Erkennung (`arp.go`), Offline-MAC-OUI & Zufalls-MAC-Erkennung (`oui.go`), DNS-Geräte-Fingerprinting (`fingerprint.go`), Geräte/Gruppen/Zeitpläne/Gruppen-Whitelist/Temp-Freigaben (`manager.go`), Tages-, Wochen- & Monatskontingente pro Gruppe & Dienst inkl. Persistenz (`budget.go`), eingebaute & eigene 1-Klick-Dienstsperren (`services.go`), SafeSearch/YouTube-Restrict (`safesearch.go`) |
| `internal/querylog/` | Ring-Buffer der letzten 2.000 Queries + Top-Stats + SSE-Live-Stream (`querylog.go`), tägliche JSONL-Platten-Persistenz (`store.go`) & 30-Tage-Verlauf in `stats-history.json` (`history.go`) |
| `internal/applog/` | Zentraler In-Memory-Ring-Buffer (1.000 Zeilen) für Go-`log`-Ausgaben inkl. Kategorie-/Level-Klassifizierung, Secret-Maskierung & `.log`-Export (`applog.go`) |
| `internal/proxy/` | IP-Schutz-Schicht für DoH (`:443`) & DoT (`:853`): Einstiegspunkt (`proxy.go`), Rate-Limit/Auto-Ban (`fail2ban.go`), GeoIP (`geoip.go`), IP-Firewall/IPv64-Blocklisten (`ipblocklist.go`) |
| `internal/tlsmanager/` | TLS/ACME-Manager & Auto-Renew (`manager.go`), Multi-Zertifikat-Manager mit SNI/Auto-Renew/Cluster-Sync (`multi.go`), optionale lokale Blockpage-Root-CA mit SNI-Leaf-Signierung für HTTPS-Sperrseiten (`blockpage_ca.go`), 7-Tage-LE-Rate-Limit-Schutz (`ratelimit.go`), DNS-01-Challenge (`dns01.go`), DNS-Provider Cloudflare/DuckDNS/Hetzner/Webhook (`providers.go`), PKCS#12-Exporter (`pkcs12.go`), 1-Klick-/Auto-Deploy mit Retry-Queue, Wartungsfenster, Historie, Dry-Run & HMAC-Webhook-Templates (`deploy.go`), UniFi SSH (`deploy_unifi.go`) & SSH/Linux, Unraid, QNAP, pfSense, NPM, Portainer (`deploy_targets.go`) |
| `internal/uptime/` | TCP-Erreichbarkeits-/Uptime-Monitor & Zero-Dependency Wake-on-LAN Magic-Packet-Sender (`monitor.go`) |
| `internal/license/` | Offline-Ed25519-Lizenzkey-Prüfung (`LDNS1.*`, eingebetteter Public Key, aktive Enforcement-Prüfung für Pro-Features & Free-Limits, Lifetime & Kulanzzeit `license.go`) |
| `internal/mqtt/` | Zero-Dependency MQTT 3.1.1 Client für Home Assistant Auto-Discovery, Live-Sensoren & Ad-Blocking-Schalter (`client.go`) |
| `internal/dyndns/` | Eingebauter DynDNS-Updater inkl. Smart-Failover-Trigger & Active-Active Multi-IP-Sync (`ExecuteMultiIPUpdate` für Hetzner Cloud & Cloudflare, `updater.go`) |
| `internal/hetznerdns/` | Hetzner DNS-API-Client (Cloud Console `api.hetzner.cloud/v1` & Legacy `dns.hetzner.com`) für Zonen- & Record-CRUD (`client.go`) |
| `internal/mikrotik/` | MikroTik RouterOS v7 REST-API-Sync für DHCP-Leases, ARP-Tabelle (inkl. feste IPs), LLDP/MNDP-Nachbarn & statisches DNS inkl. A/AAAA/CNAME/PTR-Auflösung im RAM & VLAN-MAC/Hostname-Import (`sync.go`) |
| `internal/fritzbox/` | AVM FRITZ!Box TR-064-Client mit HTTP Digest Auth (`tr064.go`), Host-Sync (IP/MAC/Name/Gastnetz/A+PTR-DNS) & optionale harte Auszeit per `DisallowWANAccessByIP` (`sync.go`) |
| `internal/cluster/` | Multi-Site Primary/Secondary Sync (HMAC-signiert), Sofort-Push für Pausen/Temp-Allows/Zeitbudgets (`PushImmediate`), Heartbeats, aggregierte Stats, Auto-Failover & Active-Active Multi-IP-DNS für DoT/DoH (`manager.go`) |
| `internal/notify/` | Push-Benachrichtigungen über ntfy, Telegram, Discord, Webhook (`notify.go`) |
| `internal/updater/` | GitHub-Releases Auto-Updater: Versionsprüfung inkl. Pre-Release-Kanal, SHA256-verifizierter `.deb`-Download (Public & Private Repos), 1-Klick-Rollback (`rollback/local-dns.prev`) & `local-dns -run-update` CLI-Runner (`updater.go`) |
| `internal/web/` | HTTP/HTTPS-Server & REST-API (`server.go`), Auth, TOTP-2FA (`totp.go`) & Security-Middleware inkl. Rollen (`admin`/`parent`/`viewer`, `auth.go`), Zeitbudget- & Sofort-Cluster-Sync-API (`budgets.go`), Offline-Lizenz-API (`license.go`), Sperrseite & HMAC-Freigabe-Links (`blockpage.go`), Familien-Portal (Pending-Dashboard, Eltern-PIN, Auszeit, Gutscheine/Vorlagen, Ferien-Modus, Familien-Rückblick, Gruppen-Export/Import, Bypass-Warnungen `family_portal.go`), Aufgaben gegen Medienzeit fürs Sparkonto (`chores.go`), Sparkonto-Kontoauszug, Zufalls-MAC-Wächter, eigene 1-Klick-Dienste & 4-Schritt-Einrichtungs-Assistent (`v161_features.go`), Aufnahme-Modus, Regel-Debugger, Heatmap & Benutzer-Rollen-API (`tools_ext.go`), Blockpage-CA-API & `.crt`-Download (`blockpage_ca.go`), Threat-API (`threats.go`), Cache-Inspektor-API (`cache_api.go`), Uptime-/WoL-/Wochenbericht-API (`uptime.go`), DNS-Healthcheck `/health/dns` (`health_dns.go`), Temp-Freigaben, Client-Detailstats & Query-Log-SSE (`query_features.go`), Auto-Backup-API (`backups.go`), Multi-Zertifikat-API (`tls_certs.go`), Deploy-Dry-Run/Historie/PKCS#12 & MQTT-API (`deploy_ext.go`), System-Log-API (`systemlog.go`), GitHub-Updater-API inkl. Rollback (`updater.go`), MikroTik-API (`mikrotik.go`), FRITZ!Box-TR-064-API (`fritzbox.go`), Remote-DNS/QR/Mobileconfig (`remote_dns.go`), Cluster-API (`cluster.go`), Diagnose-API (`diagnostics.go`), Hetzner-DNS-API (`hetzner_dns.go`), eingebettetes Frontend & PWA (`static/`: `manifest.webmanifest`, `sw.js`, `icon-*.png`) |
| `cmd/keygen/` | Operator-CLI zum Erzeugen des Ed25519-Schlüsselpaars (`init`), Signieren (`sign`), 500er-Pool-Export (`batch`) & Prüfen (`verify`) |
| `packaging/` | `mkdeb/` (Cross-Build für `.deb` & `.tar.gz`), `install.sh`, `local-dns.service`, `local-dns-updater.service` & `local-dns-updater.path` |
| `../android-app/` | Native Android-App (Kotlin + Jetpack Compose, API 26–35): Multi-Server-Profile, Dashboard (inkl. Fokus 2h, Uptime-Monitor & WoL), Live-Query-Log, Geräte/15m-Freigabe/WoL, Quick-Settings-Tile, Homescreen-Widget & optionaler DoH-over-HTTPS VPN-Tunnel (inkl. Split-Tunneling & Heim-WLAN-Automatik); APK-Build-Workflow in `.github/workflows/android-apk.yml` |

## Konventionen & Architektur-Regeln

- **Config-Änderungen** immer über `store.Update(func(c *config.Config) error { ... })` ausführen; Validierungen gehören zentral in `internal/config/config.go` (`Validate*` / `Normalize*`).
- **Frontend ohne Build-Step:** Reines HTML/CSS/Vanilla-JS in `internal/web/static/`, eingebettet per `//go:embed`. Nach Frontend-Änderungen reicht `go build` / `go test`.
- **Sicherheit:** Neue HTTP-Routen laufen automatisch durch `securityMiddleware` (`internal/web/auth.go`). Ausnahmen (z. B. `/dns-query/{token}`, `/setup/`, HMAC-signierte Cluster-Endpunkte) dort explizit prüfen und in `internal/web/security_test.go` absichern.
- **Verifikation:** Nach Code-Änderungen mindestens die betroffenen Pakete (oder `go test ./...`) testen.

## On-Demand-Skills (`.agents/skills/`)

Detail-Landkarten mit exakten Zeilenbereichen — werden nur bei Bedarf geladen:
- **`localdns-web-ui`** — Zeilen-Index für `server.go`, `index.html`, `app.js`, `style.css` sowie Auth-, Remote-DNS-, Cluster- & Diagnose-Endpunkte.
- **`localdns-backend-map`** — `config.go`-Structs & Validatoren, Verkabelung aus `main.go` und Kern-Einstiegspunkte aller Backend-Pakete.
- **`localdns-packaging`** — Linux-Release-Build (`mkdeb`), `install.sh`, `local-dns.service` und systemd-Besonderheiten.
