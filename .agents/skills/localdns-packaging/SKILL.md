---
name: localdns-packaging
description: >-
  Use this skill when building Linux release packages (.deb, .tar.gz,
  checksums) with packaging/mkdeb or editing packaging/install.sh and
  packaging/local-dns.service.
---

# LocalDNS Linux-Packaging & Deployment

Alle Pfade relativ zu `C:\Users\Christian\antigravity\DNS\local-dns\`.

## Release-Pakete bauen (`packaging/mkdeb`)

`packaging/mkdeb/main.go` (~385 Z.) kompiliert Linux-Binaries cross-platform direkt aus Go (auch unter Windows ohne `dpkg-deb`) und erzeugt `.deb`-, `.tar.gz`-Archive sowie SHA256-Checksummen:

```powershell
Set-Location C:\Users\Christian\antigravity\DNS\local-dns
go run ./packaging/mkdeb -version 1.0.0 -out dist -arch amd64,arm64
```

- **Flags:** `-version` (Default `1.0.0`), `-out` (Default `dist`), `-arch` (kommagetrennt: `amd64`, `arm64`, `armhf`).
- **LF-Normalisierung:** `readLF(...)` sorgt dafür, dass Skripte/Service-Dateien unter Windows sauber mit Unix-LF ins Archiv gelangen.

## Zielpfade & Berechtigungen unter Linux (`install.sh` & `.deb`)

- System-User/Gruppe: `local-dns` (`--system --no-create-home --shell /usr/sbin/nologin`)
- Binary: `/usr/bin/local-dns` (`0755`)
- Systemd-Unit: `/lib/systemd/system/local-dns.service` (`0644`)
- Konfiguration: `/etc/local-dns/config.json` (Dir `0750`, Datei `0600`)
- Daten/Cache/Zertifikate: `/var/lib/local-dns/`, `/var/lib/local-dns/cache`, `/var/lib/local-dns/certs` (`0700`)

## Systemd-Besonderheiten (`packaging/local-dns.service`)

- Läuft als `local-dns:local-dns` mit `AmbientCapabilities=CAP_NET_BIND_SERVICE` (Port 53/80/443/853 ohne Root).
- Hardening: `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ReadWritePaths=/etc/local-dns /var/lib/local-dns`, `PrivateTmp=true`.
- **Port-53-Konflikt mit `systemd-resolved`:** `install.sh` legt bei aktivem `systemd-resolved` automatisch `/etc/systemd/resolved.conf.d/99-local-dns.conf` (`DNSStubListener=no`) an und biegt `/etc/resolv.conf` bei Bedarf von `stub-resolv.conf` auf `/run/systemd/resolve/resolv.conf` um.
- **Web-UI-Neustart:** `main.go` erkennt systemd über `INVOCATION_ID` und fährt bei `/api/system/restart` sauber herunter, damit `Restart=always` den Dienst neu startet.

## Verifikation

```powershell
Set-Location C:\Users\Christian\antigravity\DNS\local-dns
go test ./packaging/mkdeb/...
```
