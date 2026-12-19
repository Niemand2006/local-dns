# LocalDNS

Kompakter, thread-sicherer lokaler DNS-Server im Stil von Pi-hole – geschrieben in Go mit eingebettetem Dark-Mode-Webinterface (`//go:embed`) und als einzelne Binary kompilierbar.

## Features

- **DNS-Server (UDP + TCP)** auf Basis von `github.com/miekg/dns` mit automatischem TCP-Fallback bei abgeschnittenen UDP-Antworten (`TC`-Flag)
- **NULL-Blocking (`0.0.0.0` / `::`)** oder optional `NXDOMAIN`
- **Klick-Blocklisten** im Webinterface (vorkonfigurierte Listen wie StevenBlack, OISD Small, HaGeZi, AdGuard, URLHaus, Phishing Army, Telemetrie & TikTok + eigene URLs)
- **Vielseitiger Parser** für Hosts-Dateien, Domain-Listen, Wildcard-Listen (`*.example.com`) und AdGuard/ABP-Regeln (`||example.com^`)
- **Subdomain-Matching & Whitelist-Vorrang** mit Zero-Allocation-Lookup
- **Lokaler Cache (`cache/`)** für sofortige Neustarts ohne Download-Wartezeit
- **Zeitgesteuerte Blocklist-Pause** (5/15/30 Min, 1–4 Std oder eigene Minutenzahl mit Live-Countdown und automatischem Wieder-Aktivieren)
- **Geräte-Erkennung per MAC-Adresse (ARP) & Gruppen-Dienstsperren** — LAN-Geräte automatisch über die ARP-Tabelle erkennen, benennen, in Gruppen einsortieren und dort gezielt Dienste (YouTube, TikTok, Instagram, WhatsApp, Roblox, Netflix, KI-Chatbots u. v. m.) per Klick deaktivieren
- **Lokale DNS-Einträge (`A`, `AAAA`, `CNAME`)** ohne Leak an öffentliche Upstream-Server
- **Live Query-Log** (thread-sicherer Ring-Buffer der letzten 200 Anfragen) inkl. 1-Klick-Freigabe/Sperrung und Top-Statistiken
- **Einzelne Binary** – Frontend (HTML/CSS/JS) vollständig eingebettet, kein Node.js-Build nötig

## Kompilieren & Starten

Voraussetzung: **Go 1.22+**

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

### Testen ohne Admin-/Root-Rechte (alternativer DNS-Port)

```bash
./local-dns -dns :1053 -web :8080
```

Danach im Browser öffnen: `http://localhost:8080`

Testabfrage im Terminal:

```bash
# Port 53
nslookup doubleclick.net 127.0.0.1

# Port 1053
dig @127.0.0.1 -p 1053 doubleclick.net
```

## Tests ausführen

```bash
go test ./...
```

## Projektstruktur

```text
local-dns/
├── main.go                 # Einstiegspunkt, Start von DNS- & HTTP-Server, Graceful Shutdown
├── go.mod
├── internal/
│   ├── config/             # Laden & Speichern von config.json (thread-sicher, atomar)
│   ├── devices/            # ARP-MAC-Erkennung, Geräte, Gruppen & 1-Klick-Dienstsperren
│   ├── dnsserver/          # DNS-Handler (UDP + TCP), Upstream-Forwarding, lokale Records, NULL-Blocking
│   ├── blocklist/          # Blocklist-Manager (Download, Cache, Hosts/Domain/ABP-Parser, Subdomain-Matching)
│   ├── querylog/           # Thread-sicherer Ring-Buffer (letzte 200 Anfragen) + Statistiken
│   └── web/                # HTTP-API + eingebettetes Frontend (//go:embed static/*)
│       └── static/
│           ├── index.html
│           ├── style.css
│           └── app.js
```
