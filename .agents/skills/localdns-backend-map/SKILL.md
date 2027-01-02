---
name: localdns-backend-map
description: >-
  Use this skill when modifying or investigating LocalDNS backend packages
  (config, dnsserver, blocklist, devices, querylog, proxy, tlsmanager, cluster,
  dyndns, notify) or main.go wiring. Provides config.go line ranges, dependency
  wiring, and package entry points to avoid scanning large files.
---

# LocalDNS Backend & Config Landkarte

Alle Pfade relativ zu `C:\Users\Christian\antigravity\DNS\local-dns\`.

## 1. Verkabelung in `main.go` (Start-Reihenfolge & Callbacks)

1. `applog.InstallStandardLogger(DefaultCapacity)` → zentraler In-Memory-System-Log-Puffer (`stderr` + Ring-Buffer)
2. `config.Load(*configPath)` → `store` (übernimmt ggf. `-dns` / `-web` Flags)
2. `querylog.New(DefaultCapacity)` + `EnablePersistence(ctx, <CacheDir>/stats-history.json)`
3. `blocklist.NewManager(store)` → `Startup(ctx)` (lädt Cache sofort, synchronisiert fehlende Listen im Hintergrund)
4. `devices.NewManager(store)` → `Start(ctx)` (ARP-Scan & Gruppen-Policies)
5. `dnsserver.New(cfg.DNSAddr, store, blManager, devManager, qlog)` → `Start()` (UDP + TCP)
6. `notify.New(store)` → `dyndns.New(store, notifier)` → `tlsmanager.New(store)` (`SetNotifier`)
7. `cluster.New(store, tlsMgr, notifier)` (`SetQueryLog`, `SetDynDNS`)
   - **Wichtige Callbacks:** `store.AddOnChange(clusterMgr.NotifyConfigChanged)` und `tlsMgr.SetOnCertUpdated(clusterMgr.NotifyConfigChanged)`
8. `proxy.New(store, notifier)` → `Start(ctx)` (lädt Proxy-IP-Blocklisten)
9. `web.New(...)` (`SetDynDNS`, `SetCluster`) → `clusterMgr.Start(ctx)` → `webSrv.ApplyTLS(ctx)` → `webSrv.Start()`
10. **Systemd-Restart:** Bei `os.Getenv("INVOCATION_ID") != ""` registriert `main.go` `webSrv.SetRestartFunc(...)` für sauberen Exit + systemd-Neustart.

## 2. `internal/config/config.go` (~2.050 Zeilen) — Index

### Structs (Zeilen `52–505`)
- `AuthConfig` (`52`), `RemoteDNSClient` (`59`), `RemoteDNSConfig` (`70`)
- `HetznerDNSConfig` (`80`), `MikroTikConfig`, `FritzBoxConfig`, `DynDNSConfig`, `NotifyConfig`
- `CertDeployTarget` (`119`, inkl. `CertID`), `ManagedCertificate` (`139`), `TLSConfig` (`155`, inkl. `DefaultCertID`, `Certificates`, `EffectiveDefaultCert()`, `PrimaryHost()` + Auto-Migration in `normalizeConfig`)
- `BlocklistEntry` (`236`), `LocalRecord` (`265`, inkl. Split-Horizon `Scope`), `TempAllowRule` (`275`), `ConditionalForward` (`315`)
- `GroupSchedule` (`320`, inkl. `IsActiveAt`, `ValidateSchedule`), `GroupTimeBudget` (Tag/Woche/Monat), `ChoreTask`/`ChoreClaim`, `Group` (`430`, inkl. `CustomBlocked` & `CustomAllowed`), `Device` (`445`)
- `ProxyRoute` (`311`), `IPBlocklistEntry` (`333`), `ProxyConfig` (`348`)
- `ClusterSyncScopes` (`374`), `ClusterPeerConfig` (`402`), `ClusterFailoverConfig` (`411`), `ClusterConfig` (`424`)
- Root-`Config` (`440`, inkl. `IsBlockingActive`, `PauseStatus`) & `Store` (`501`)

### Defaults, Store-IO & Validatoren (Zeilen `525–2050`)
- Defaults: `DefaultConfig` (`525`), `DefaultIPBlocklists` (`709`)
- Store-API: `Load` (`778`), `ExportJSON` (`811`), `ImportJSON` (`823`), `Snapshot` (`885`), `Update` (`892`), `saveLocked` (`1631`)
- Validatoren: `ValidateSafePath` (`863`), `NormalizeDomain`/`ValidateDomain` (`916–954`), `NormalizeUpstream` (`955`), `NormalizeMAC` (`999`), `ValidateLocalRecord` (`1012`), `ValidateConditionalForward` (`1057`), `NormalizeIPOrCIDR` (`1086`), `ValidateNotifyConfig` (`1111`), `ValidateProxyRoute` (`1180`), `ValidateTLSConfig` (`1233`), `ValidateManagedCertificate` (`1390`), `ValidateClusterConfig` (`1416`), `ValidateDynDNSConfig` (`1507`), `ValidateDeployTarget` (`1547`), `ValidateRegex` (`1617`)
- Normalisierung & Deep-Copy: `normalizeConfig` (`1662`), `cloneConfig` (`2013`)

## 3. Paket-Einstiegspunkte

### `internal/dnsserver/`
- `server.go` (~1.250 Z.): `Server`, UDP/TCP-Handler (inkl. Port-53-ACL), Anti-Bypass-Canaries (Firefox DoH, Apple Private Relay, RFC 9462 DDR), Split-Horizon-Local-Records, Temp-Allows, Gruppen-Whitelist, DNS-Rebinding-Schutz (`FindRebindingIP` + Push-Alerts), CNAME-Cloaking (auch auf Cache-Hits), Conditional Forwarding, Blocking (NULL/`NXDOMAIN`), `DiagnosticLookup`
- `remote.go` (~400 Z.): DoT-Server (Port 853, max. 512 Conns, Fail2Ban-Hooks) & `ServeDoH` (RFC 8484 mit Token-Auth, `isRemote=true`), `RemoteClientStats`
- `cache.go` (~440 Z.): `dnsCache` mit Min/Max-TTL-Clamping, Single-Flight-Background-Prefetch, Clear-Generation, RFC 8767 Serve-Stale, 3-Tier-Eviction & `CacheStats`
- `upstream.go` (~490 Z.): `upstreamResolver` (UDP/TCP, DoT, DoH inkl. Bootstrap-Cache), EWMA-Latenz-Monitor & Smart-Fastest-Upstream (`ExchangeSmart`, `HealthStats`, `ProbeAll`)

### `internal/blocklist/`
- `manager.go` (~670 Z.): `Manager`, `Startup`, `IsWhitelisted`, `IsBlocked`, `CheckDomain`, `ParseDomains` (Hosts, Domains, Wildcards, ABP `||domain^`), Regex-Matching, Parent-Domain-Lookup (`matchParentSet`/`matchParentMap`)

### `internal/devices/`
- `manager.go` (~940 Z.): `Manager`, `ClientIdentity`, `PolicyDecision`, kompilierte Gruppen-/MAC-Policies inkl. Zeitplänen & Zeitbudgets
- `budget.go`: Tages-, Wochen- & Monatskontingente (`GroupTimeBudget`) mit 5-Min.-Sitzungsfenster, `budget-usage.json`-Persistenz (inkl. ISO-Woche/Monat-Rollover), Bonusminuten, `ResetBudgetUsageScope` & Erschöpfungs-Callback (`EventBudgetExhausted`)
- `arp.go` (~220 Z.): Plattformabhängiger ARP-Tabellen-Parser (Windows/Linux)
- `oui.go` (~440 Z.): Offline-MAC-Hersteller-Lookup (OUI-Tabelle) & IEEE-802.3-LAA-Zufalls-MAC-Erkennung (exkl. Docker/Proxmox/KVM/VirtualBox)
- `fingerprint.go` (~165 Z.): Regelbasiertes DNS-Geräte-Fingerprinting (`GuessDeviceFromDomains`)
- `services.go`: Vorkonfigurierte & benutzerdefinierte 1-Klick-Dienstsperren (`SetCustomServices`, `Catalog`, `ServiceByID`)
- `safesearch.go` (~72 Z.): SafeSearch- & YouTube-Restrict-CNAME/IP-Rewrites

### `internal/proxy/` (reiner IP-Schutz für DoH/DoT, kein Reverse Proxy mehr)
- `proxy.go` (~195 Z.): `Router` (`CheckIPBlocked`, `CheckAndBlock`, `Blocker`, `Fail2Ban`, `GeoIP`, `DetectLocalIP`)
- `ipblocklist.go` (~711 Z.): `IPBlocker` (IPv64 & eigene IP/CIDR-Listen, manuelle Listen, `BlockedEvent`)
- `fail2ban.go` (~322 Z.): `Fail2Ban` (Rate-Limit, Strike-Counter, Auto-Ban, manuelles Entbannen)
- `geoip.go` (~308 Z.): `GeoIPFilter` (Länder-Allow-/Blocklisten & Test)

### `internal/tlsmanager/`
- `manager.go` (~550 Z.): `Manager`, `GetCertificate` (delegiert an SNI/Multi-Cert-Selector), `ObtainNow`, `checkAutoRenew`, Cluster-Cert-Export/-Import (`ExportClusterCert`, `InstallSyncedCertificate`)
- `multi.go` (~800 Z.): `ManagedCertStatus`, `ClusterManagedCert`, Multi-Zertifikat-Auswahl per Exact-SAN / längstem Wildcard / Default-Cert, `ObtainManaged`, `checkAutoRenewManaged`, `ExportBundleForCert`, `ExportAllClusterManagedCerts`, `InstallSyncedManagedCerts`
- `dns01.go` (~255 Z.): ACME DNS-01-Flow, Account-Key, TXT-Propagation-Wait
- `providers.go` (~525 Z.): `DNSProvider` für Cloudflare, DuckDNS, Hetzner Cloud, Hetzner DNS, Webhook
- `deploy.go` (~1.270 Z.) & `deploy_unifi.go` (~260 Z.): 1-Klick-Deployment (`DeployToTarget`, `DeployAutoForCert`) an FRITZ!Box, OPNsense (Trust REST-API In-Place + Caddy Reload), UniFi Cloud Key / UniFi OS (SSH + SHA256-Host-Key-Pinning + `activeCertId`/`unifi-core.crt` Auto-Erkennung), Synology DSM, Proxmox VE, TrueNAS und Webhook pro zugeordnetem Zertifikat

### `internal/cluster/`
- `manager.go` (~1.820 Z.): Primary/Secondary-Sync über HMAC-SHA256 (`VerifyRequest`, `HandlePrimarySync`, `HandleSecondaryPush`, `PullNow`, `PushAllNow`, `PushImmediate` für sofortigen Pause-/Focus-/TempAllow-/Budget-Push, `ApplyBundle` inkl. stets synchronisierter globaler `PauseUntil` & aktiver `TempAllows`), Pull-Intervall ab 5s, Node-Heartbeats, `ClusterDailyHistory` & Smart-DynDNS-Auto-Failover (`TriggerFailover`)

### `internal/dyndns/`, `internal/hetznerdns/`, `internal/mikrotik/`, `internal/notify/`, `internal/querylog/`, `internal/applog/`
- `applog/applog.go` (~255 Z.): `Buffer`, `InstallStandardLogger`, Ring-Buffer mit `[tag]`-Kategorie-/Level-Erkennung, Secret-Sanitizer, `Recent` & `ExportText`
- `mikrotik/sync.go` (~1.080 Z.): `Manager`, RouterOS v7 REST-API Pull (`/rest/ip/dhcp-server/lease`, `/rest/ip/arp`, `/rest/ip/neighbor`, `/rest/ip/dns/static`), OUI-/Zufalls-MAC-Anreicherung, `ResolveDNS` (A/AAAA/CNAME/PTR) & `SetOnSynced` → `devices.MergeExternalHosts`
- `fritzbox/tr064.go` & `sync.go`: `Manager`, TR-064 HTTP-Digest-SOAP-Client (`X_AVM-DE_GetHostListPath` + `GetGenericHostEntry`-Fallback), `ResolveDNS` (A/PTR), `SetOnSynced` → `devices.MergeExternalHosts` & optionale harte Auszeit per `X_AVM-DE_HostFilter:1` `DisallowWANAccessByIP`
- `dyndns/updater.go`: `Updater`, periodisches IP-Checking, Provider-Updates & `ExecuteMultiIPUpdate` (Active-Active Hetzner Cloud / Cloudflare)
- `hetznerdns/client.go` (~475 Z.): `Client`, Zonen- & RRSet-CRUD für Hetzner Cloud Console DNS & Legacy DNS (inkl. Auto-TXT-Quoting)
- `config/backup.go` (~295 Z.): `BackupManager` für geplante `config.json`-Snapshots (`0600`) mit Rotation & 1-Klick-Restore inkl. Sicherheits-Snapshot
- `notify/notify.go` (~375 Z.): `Manager`, `Message`, `NotifyRateLimited` (Cooldown-Dedup), Delivery-Historie für ntfy/Telegram/Discord/Webhook inkl. DNS-Rebinding-, Sync-Fehler- & Backup-Events
- `querylog/querylog.go` (~475 Z.), `store.go` (~630 Z.) & `history.go` (~274 Z.): 2.000er RAM-Ring-Buffer, tägliche JSONL-Platten-Rotation (`<CacheDir>/querylog/YYYY-MM-DD.jsonl`) mit Reverse-Chunk-Suche, `ClientStats` („Wer funkt wohin?“), SSE-Subscribe-Hub & 30-Tage-Statistik-Persistenz

## Verifikation nach Änderungen

```powershell
Set-Location C:\Users\Christian\antigravity\DNS\local-dns
go test ./internal/<paket>/...
go test ./...
```
