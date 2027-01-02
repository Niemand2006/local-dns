![Built with Google Antigravity](https://img.shields.io/badge/Built%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)

# LocalDNS — Lokaler DNS-Server, Werbeblocker, Familien-Portal & Network Control

Kompakter, als einzelne **Go-Binary** gebauter DNS-Server mit eingebettetem Dark-/Light-Webinterface (inkl. installierbarer Mobile-PWA & **4-Schritt-Einrichtungs-Assistent**), **Familien-Portal (`/blocked`)**, **Medienzeit-Sparkonto** & **Eltern-Ansicht (`/parent`)**, Klick-Blocklisten, Geräte-/Gruppen-Richtlinien, Remote-DNS (**DoT / DoH**), **IP-Schutz**, **TLS/ACME-Multi-Zertifikaten** inkl. 1-Klick-Auto-Deploy & lokaler **Blockpage-CA**, **MikroTik RouterOS v7 & FRITZ!Box TR-064 Sync**, **Hetzner-DNS-Manager**, **Multi-Site-Cluster (inkl. Active-Active DoT/DoH & HA-Assistent)**, **Home Assistant MQTT**, **Uptime-Monitor & WoL**, **Benutzer-Rollen**, automatischen Backups, **Offline-Ed25519-Lizenzsystem** und **GitHub-Auto-Updater mit Rollback**.

---

## 1-Klick-Installation

### Linux (Debian, Ubuntu, Raspberry Pi OS, Proxmox LXC/VM)
```bash
curl -fsSL https://raw.githubusercontent.com/Niemand2006/local-dns/main/install.sh | sudo bash
```
- Erkennt automatisch `amd64` / `arm64`, lädt das neueste `.deb` inkl. `SHA256SUMS.txt`, prüft die Prüfsumme, gibt ggf. Port 53 (`systemd-resolved`) frei und aktiviert `local-dns.service` sowie `local-dns-updater.path`.
- Webinterface anschließend direkt erreichbar unter `http://<SERVER-IP>:8080`.

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/Niemand2006/local-dns/main/install.ps1 | iex
```
*(Als Administrator ausführen, damit LocalDNS direkt auf Port `53` lauscht — ohne Admin-Rechte startet es automatisch auf Port `1053` und Webinterface `http://localhost:8080`.)*

### Android-App
Die fertige `.apk` liegt in jedem [GitHub Release](https://github.com/Niemand2006/local-dns/releases) (`LocalDNS-Android_*.apk`) — Multi-Server-Profile, Live-Query-Log, Fokus-Modus, Uptime/WoL, Quick-Settings-Tile, Widget & optionaler DoH-VPN-Tunnel (inkl. Split-Tunneling & Heim-WLAN-Automatik).

---

## Alle Hauptfunktionen

### DNS-Blocker & Performance
- **Protokolle:** UDP/TCP (`:53`), **DoT** (`:853`) & **DoH** (`:443`) mit Token-Auth für unterwegs (inkl. QR-Code & iOS-`.mobileconfig`).
- **Blocklisten:** Vorkonfigurierte 1-Klick-Listen (StevenBlack, OISD Small/Big/NSFW, **HaGeZi Encrypted DNS / DoH Bypass** automatisch aktiv, WindowsSpyBlocker u. a.), eigene URLs, Hosts/Domain/Wildcard/ABP-Parser, Regex-Blacklist & Whitelist-Vorrang.
- **Sicherheit:** DNS-Rebinding-Schutz, CNAME-Cloaking-Erkennung, Anti-Bypass-Canaries (Firefox DoH, Apple Private Relay, RFC 9462 DDR), heuristische **DNS-Tunneling- & Malware-DGA-Erkennung**, Port-53-ACL & **DoH-/VPN-Bypass-Warnungen**.
- **DNS-Engine:** Split-Horizon-Local-Records (`A`, `AAAA`, `CNAME`, automatisches `PTR`), Smart-Fastest-Upstream, eigene **Gruppen-Upstreams**, Warm-Cache mit Min/Max-TTL-Clamping, Prefetch, **Serve-Stale (RFC 8767)** & **Cache-Inspektor**.

### Geräte, Gruppen & Familie
- **Geräte-Erkennung:** ARP-/MAC-Erkennung, Offline-MAC-Hersteller & Zufalls-MAC-Erkennung, **Zufalls-MAC-Wächter** (Warn-Banner & Push bei neuen/privaten MACs inkl. 1-Klick-Gruppenzuordnung), DNS-Fingerprinting & **Geräte-Typ-Profile** (Smart-TV, Spielekonsole, IoT/Smart-Home, Kinder-Tablet, Arbeits-Laptop).
- **1-Klick-Dienstsperren:** Social Media, Streaming, Gaming, Messenger u. v. m. — inkl. getrennter Regeln für **YouTube (komplett)**, **YouTube (nur normal — Kids bleibt frei)** und **YouTube Kids** sowie **eigener 1-Klick-Dienste (Custom Services)** für selbst definierte Domain-Pakete (auch in Budgets & Gutscheinen nutzbar).
- **Zeitsteuerung:** Wiederkehrende **Zeitpläne**, **Tages-, Wochen- & Monatskontingente (Zeitbudgets)** mit Bonusminuten, **Fokus-/Lernmodus**, **Familien-Auszeit / Essenszeit** mit Live-Restzeit (und optionaler **Harter WAN-Auszeit** via FRITZ!Box TR-064), **einmalige Schlafenszeit-Verlängerung** (Abend-Ausnahme) & globaler **Wochenend-/Ferien-Modus**.
- **Medienzeit-Sparkonto & Aufgaben:** Gruppen-Sparkonto für angesparte Bonusminuten (Einlösen auf `/blocked` & `/parent`) inkl. **Kontoauszug** sowie **Aufgaben gegen Medienzeit** (Belohnungs-Checkliste auf `/blocked`, Eltern-Bestätigung schreibt Minuten automatisch gut).
- **Freigabe-Portal (`/blocked`, eigene PWA):** Live-Status & Countdown, **Genehmigen / Ablehnen + Eltern-Antwort** (wer zuerst klickt, entscheidet!), 1-Klick-Begründung (*Hausaufgaben*, *Schule* …), Dienst-Kacheln, „Gerade blockiert“-Banner, Zeitplan-Anzeige, **Eltern-PIN**, **Zeit-Gutscheine & wiederkehrende Vorlagen (Batch-Codes + Ablaufdatum)**, **druckbare QR-Gutschein-Kärtchen (`/vouchers/print`)** inkl. automatischer Dauer-Erkennung beim QR-Scan & Live-Status (*Offen / Läuft / Eingelöst / Abgelaufen*) sowie eigenes Portal-Design (Titel & Hell/Dunkel).
- **Mobile Eltern-Ansicht (`/parent`) & Familie-Menü:** Aufgeräumte Ein-Seiten-Oberfläche speziell für Eltern ohne Technik-Tabs (inkl. automatischer Weiterleitung für die Rolle `Eltern`) sowie eigener Menüpunkt **Familie & Portal** im Webinterface.
- **Berichte & Portabilität:** Wöchentlicher **Familien-Rückblick** (Opt-in), **Gruppen-Export/Import (`.json`)**, **Top-Seiten pro Gerät (24h / 7 / 30 Tage)** mit Geräte-Auswahl inkl. manueller Eingabe.

### Diagnose, Query-Log & Rollen
- **Live Query-Log:** Ring-Buffer (2.000 Queries) + SSE-Live-Stream + tägliche JSONL-Platten-Persistenz & 30-Tage-Verlauf, 1-Klick-Sperre/15m-Freigabe.
- **Aufnahme-Modus (App-Whitelisting-Assistent):** Blockierte Domains eines Geräts der letzten 60s/2m/5m per Checkbox global oder für die Gruppe freigeben.
- **Regel-Debugger:** Zeigt jede Prüf-Ebene in exakter Prioritätsreihenfolge inkl. gewinnender Regel.
- **24h × 7d Aktivitäts-Heatmap:** Visueller Aktivitäts- & Sperr-Zeitstrahl pro Gerät oder fürs ganze Netzwerk.
- **Sicherheit & Benutzer:** Passwort-Login (`bcrypt`), **TOTP-2FA** (Haupt-Admin), **Scoped API-Tokens**, **Audit-/System-Log** & **Benutzer-Rollen** (`Admin`, `Eltern`, `Lesen`).

### TLS, Auto-Deploy & Homelab-Integrationen
- **Multi-Zertifikats-Manager (SNI):** ACME HTTP-01 & DNS-01 (Cloudflare, DuckDNS, Hetzner Cloud/Legacy, Webhook), 7-Tage-LE-Rate-Limit-Schutz, PKCS#12-Exporter (`.p12`) & optionale **lokale Blockpage-Root-CA** für HTTPS-Sperrseiten.
- **1-Klick- & Auto-Deploy:** Retry-Queue, Wartungsfenster, Dry-Run, Historie & HMAC-Webhooks — für **FRITZ!Box, OPNsense/Caddy, UniFi (SSH), Synology, Proxmox VE, TrueNAS, SSH/Linux, Unraid, QNAP, pfSense, Nginx Proxy Manager, Portainer & Webhooks**.
- **IP-Schutz (DoT/DoH):** IPv64.net IP-Blocklisten, GeoIP-Ländersperre & Rate-Limit / Auto-Ban (Fail2Ban).
- **Router-Integrationen:** **MikroTik RouterOS v7 Sync** (DHCP, ARP, Nachbarn, lokales DNS & Kommentar-Rückschreibung) sowie **FRITZ!Box TR-064 Sync** (Geräte, IPs, MACs, Gastnetz, lokales A/PTR-DNS & optionale **Harte WAN-Auszeit** via `DisallowWANAccessByIP`).
- **Hochverfügbarkeit & Multi-Site-Cluster:** HMAC-signierter Primary/Secondary-Sync (Sofort-Push für Pausen/Budgets/Freigaben), Auto-Failover, **Active-Active Multi-IP-DNS für DoT & DoH** (Hetzner Cloud & Cloudflare), **Live DNS-Healthcheck (`/health/dns`)** & **Multi-Site HA-Assistent** mit fertigen Failover-/Loadbalance-Vorlagen für **MikroTik RouterOS v7 (Netwatch)** & **OPNsense**.
- **Homelab & Betrieb:** **DynDNS**, **Hetzner-DNS-Manager**, **Home Assistant MQTT** (Auto-Discovery), **Uptime-Monitor & Wake-on-LAN**, **Benachrichtigungen** (ntfy, Telegram, Discord, Webhook), **Header Health-Watchdog-Ampel**, **4-Schritt-Einrichtungs-Assistent**, automatische Backup-Rotation, **Offline-Ed25519-Lizenzsystem** (`LDNS1.*` inkl. Pro-Upgrade-Dialog) & **GitHub Auto-Updater** mit Pre-Release-Kanal und 1-Klick-Rollback.
