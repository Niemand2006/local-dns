![Built with Google Antigravity](https://img.shields.io/badge/Built%20with-Google%20Antigravity-4285F4?logo=google&logoColor=white)

# LocalDNS — Lokaler DNS-Server, Werbeblocker & Network Control

Kompakter, als einzelne Go-Binary gebauter DNS-Server mit eingebettetem Webinterface (inkl. installierbarer Mobile-PWA), Klick-Blocklisten, Geräte-/Gruppen-Richtlinien, Remote-DNS (DoT/DoH), TLS/ACME-Multi-Zertifikatsverwaltung inkl. 1-Klick-Deploy (FRITZ!Box, OPNsense/Caddy, UniFi Cloud Key, Synology, Proxmox, TrueNAS, Webhook), MikroTik RouterOS v7 Sync, Hetzner-DNS-Manager, Multi-Site-Cluster, automatischen Backups und **GitHub-Auto-Updater**.

---

## 1-Klick-Installation auf einem neuen PC / Server

### Linux (Debian, Ubuntu, Raspberry Pi OS, Proxmox LXC/VM)
```bash
curl -fsSL https://raw.githubusercontent.com/Niemand2006/local-dns/main/install.sh | sudo bash
```
- Erkennt automatisch `amd64` / `arm64`, lädt das neueste `.deb` inkl. `SHA256SUMS.txt`, prüft die Prüfsumme, gibt ggf. Port 53 (`systemd-resolved`) frei und aktiviert `local-dns.service` sowie den automatischen `local-dns-updater.path`.
- Webinterface anschließend direkt erreichbar unter `http://<SERVER-IP>:8080`.

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/Niemand2006/local-dns/main/install.ps1 | iex
```
*(Als Administrator ausführen, damit LocalDNS direkt auf Port `53` lauscht — ohne Admin-Rechte startet es automatisch auf Port `1053` und Webinterface `http://localhost:8080`.)*

### Android-App
Die fertige `.apk` liegt in jedem [GitHub Release](https://github.com/Niemand2006/local-dns/releases) (`LocalDNS-Android_*.apk`) — alternativ kann das Webinterface direkt in Chrome als **PWA** installiert werden.

---

## Hauptfunktionen
- **DNS-Blocker (UDP/TCP, DoT `:853`, DoH `:443`):** Klick-Blocklisten, Regex-Filter, Whitelist, 15-Min.-Temp-Freigaben, DNS-Rebinding- & CNAME-Cloaking-Schutz, Anti-Bypass-Canaries, Split-Horizon-Local-Records inkl. automatischem Reverse-DNS (`PTR`), Warm-Cache mit Prefetch & Serve-Stale (RFC 8767).
- **Geräte & Gruppen:** ARP-/MikroTik-Erkennung, Offline-MAC-Hersteller & Zufalls-MAC-Erkennung, DNS-Fingerprinting, „Zuletzt aktiv“-Anzeige, Zeitpläne, SafeSearch & 1-Klick-Dienstsperren.
- **MikroTik RouterOS v7 Sync:** DHCP-Leases, ARP-Tabelle (inkl. feste IPs), LLDP/MNDP-Nachbarn & statisches DNS.
- **TLS / ACME & 1-Klick-Cert-Deploy:** Multi-Zertifikate (DNS-01 für Cloudflare, DuckDNS, Hetzner Cloud/Legacy, Webhook) mit automatischer Verlängerung & Auto-Deploy an FRITZ!Box, OPNsense (+ Caddy Reload), UniFi Cloud Key/UniFi OS (SSH), Synology, Proxmox VE, TrueNAS & Webhooks.
- **GitHub Auto-Updater:** Integrierte Update-Prüfung, 1-Klick-Upgrade & optionales Voll-Auto-Update mit zwingender SHA256-Verifikation.
