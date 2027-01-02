# LocalDNS

Kompakter, thread-sicherer lokaler DNS-Server im Stil von Pi-hole – geschrieben in **Go 1.26** mit eingebettetem Webinterface (`//go:embed static/*`), als einzelne Binary kompilierbar und ohne Node.js-Build-Step.

Eine vollständige Feature-Übersicht inkl. 1-Klick-Installation (Linux & Windows) und Android-App findest du in der [Haupt-README](../README.md).

## Kompilieren & Starten

Voraussetzung: **Go 1.26+**

```bash
cd local-dns
go mod tidy
go build -o local-dns .
```

### Starten (Standardports `:53` für DNS, `:8080` für Webinterface)

```bash
# Linux / macOS (Port 53 benötigt Root oder CAP_NET_BIND_SERVICE)
sudo ./local-dns

# Windows (Administrator-Terminal für Port 53)
.\local-dns.exe
```

### Testen ohne Admin-/Root-Rechte

```bash
./local-dns -dns :1053 -web :8080
```

Danach im Browser öffnen: `http://localhost:8080` (Eltern-Ansicht: `/parent`, Freigabe-Portal: `/blocked`).

## Tests ausführen

```bash
go test ./...
```

## Projektstruktur

```text
local-dns/
├── main.go                 # Einstiegspunkt, CLI-Flags, Verdrahtung & Graceful Shutdown
├── cmd/keygen/             # Lokales Ed25519-Lizenzkey-CLI & PowerShell-Tool
├── packaging/              # Linux-Releases (.deb, .tar.gz), install.sh & systemd-Units
└── internal/
    ├── config/             # Thread-sicherer config.json-Store, Validatoren & Backups
    ├── dnsserver/          # DNS (UDP/TCP, DoT/DoH), Cache, Split-Horizon, Threat/DGA & HealthProbe
    ├── blocklist/          # Blocklisten, Parser (Hosts/Domain/Wildcard/ABP), Regex, Whitelist
    ├── devices/            # ARP/OUI, Gruppen, Zeitpläne, Tages-/Wochen-/Monatsbudgets, eigene Dienste, YT vs. YT Kids
    ├── querylog/           # Ring-Buffer, SSE-Live-Stream, JSONL-Persistenz & 30d-Verlauf
    ├── applog/             # In-Memory System-Log mit Secret-Maskierung
    ├── proxy/              # IP-Schutz für DoH/DoT (IPv64, GeoIP, Auto-Ban)
    ├── tlsmanager/         # ACME/Multi-Cert, Blockpage-CA, PKCS#12 & 1-Klick-Auto-Deploy
    ├── uptime/             # TCP-Uptime-Monitor & Wake-on-LAN
    ├── license/            # Offline-Ed25519-Lizenzprüfung
    ├── mqtt/               # Home Assistant MQTT Auto-Discovery
    ├── dyndns/             # DynDNS-Updater, Failover & Active-Active Multi-IP-DNS (Hetzner/Cloudflare)
    ├── hetznerdns/         # Hetzner DNS-API-Client
    ├── mikrotik/           # RouterOS v7 REST-Sync
    ├── fritzbox/           # AVM FRITZ!Box TR-064 Host-Sync & Harte WAN-Auszeit
    ├── cluster/            # Multi-Site Primary/Secondary Sync, Sofort-Push & Active-Active Failover
    ├── notify/             # ntfy, Telegram, Discord & Webhook
    ├── updater/            # GitHub-Releases Auto-Updater inkl. Rollback
    └── web/                # HTTP/HTTPS-API, Auth/2FA/RBAC, /blocked, /parent, /health/dns & static/
```
