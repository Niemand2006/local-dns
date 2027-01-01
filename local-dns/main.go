package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/applog"
	"local-dns/internal/blocklist"
	"local-dns/internal/cluster"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/dnsserver"
	"local-dns/internal/dyndns"
	"local-dns/internal/fritzbox"
	"local-dns/internal/mikrotik"
	"local-dns/internal/mqtt"
	"local-dns/internal/notify"
	"local-dns/internal/proxy"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
	"local-dns/internal/updater"
	"local-dns/internal/uptime"
	"local-dns/internal/web"
)

func main() {
	configPath := flag.String("config", "config.json", "Pfad zur Konfigurationsdatei")
	dnsAddrFlag := flag.String("dns", "", "DNS-Listen-Adresse überschreiben (z. B. :53 oder :1053)")
	webAddrFlag := flag.String("web", "", "Webinterface-Adresse überschreiben (z. B. :8080)")
	runUpdateFlag := flag.Bool("run-update", false, "Ausstehendes GitHub-Release-Update verifizieren und installieren (für local-dns-updater.service)")
	flag.Parse()

	log.SetFlags(log.Ldate | log.Ltime)
	if *runUpdateFlag {
		store, err := config.Load(*configPath)
		if err != nil {
			log.Fatalf("[updater] Konfiguration konnte nicht geladen werden: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := updater.RunPendingUpdate(ctx, store.Snapshot(), cluster.AppVersion); err != nil {
			log.Fatalf("[updater] Update fehlgeschlagen: %v", err)
		}
		log.Printf("[updater] Update-Lauf erfolgreich abgeschlossen.")
		return
	}

	appLog := applog.InstallStandardLogger(applog.DefaultCapacity)

	// 1. Load persistent configuration (creates config.json on first start).
	store, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("[main] Konfiguration konnte nicht geladen werden: %v", err)
	}

	if *dnsAddrFlag != "" || *webAddrFlag != "" {
		if err := store.Update(func(c *config.Config) error {
			if *dnsAddrFlag != "" {
				c.DNSAddr = strings.TrimSpace(*dnsAddrFlag)
			}
			if *webAddrFlag != "" {
				c.WebAddr = strings.TrimSpace(*webAddrFlag)
			}
			return nil
		}); err != nil {
			log.Fatalf("[main] CLI-Flags konnten nicht gespeichert werden: %v", err)
		}
	}

	cfg := store.Snapshot()

	// 2. Initialize query log ring buffer (last 200 queries + persistent 30-day stats history).
	rootCtx, cancelRoot := context.WithCancel(context.Background())
	defer cancelRoot()

	qlog := querylog.New(querylog.DefaultCapacity)
	qlog.EnablePersistence(rootCtx, filepath.Join(cfg.CacheDir, "stats-history.json"))
	qlog.EnableDiskLog(rootCtx, filepath.Join(cfg.CacheDir, "querylog"), cfg.QueryLogRetentionDays)
	store.AddOnChange(func() {
		qlog.SetRetentionDays(store.Snapshot().QueryLogRetentionDays)
	})

	// 3. Initialize blocklist manager (loads cache immediately, syncs missing lists in background).

	blManager := blocklist.NewManager(store)
	if err := blManager.Startup(rootCtx); err != nil {
		log.Fatalf("[main] Blocklist-Manager konnte nicht initialisiert werden: %v", err)
	}

	// 4. Initialize MAC device & group policy manager (ARP table + group service blocking).
	devManager := devices.NewManager(store)
	devManager.Start(rootCtx)

	// 5. Start DNS server (UDP + TCP) and restore persisted warm cache & hit/miss counters.
	dnsSrv := dnsserver.New(cfg.DNSAddr, store, blManager, devManager, qlog)
	dnsSrv.SeedCacheStats(qlog.PersistedCacheCounters())
	qlog.SetCacheCountersProvider(dnsSrv.CacheCounters)
	dnsCachePath := filepath.Join(cfg.CacheDir, "dns-cache.json")
	if n, err := dnsSrv.LoadCache(dnsCachePath); err != nil {
		log.Printf("[main] Warnung beim Laden des DNS-Caches: %v", err)
	} else if n > 0 {
		log.Printf("[main] %d gespeicherte DNS-Cache-Einträge wiederhergestellt.", n)
	}
	if err := dnsSrv.Start(); err != nil {
		log.Fatalf("[main] %v\nTipp: Für den Test ohne Root/Admin-Rechte z. B. mit `-dns :1053` starten.", err)
	}

	// 6. Initialize Push Notifier, DynDNS updater, MikroTik sync, TLS / Let's Encrypt manager, IP Protection, and web server(s).
	notifier := notify.New(store)
	dnsSrv.SetNotifier(notifier)
	dynUpdater := dyndns.New(store, notifier)
	dynUpdater.Start(rootCtx)
	mtMgr := mikrotik.New(store)
	mtMgr.SetNotifier(notifier)
	mtMgr.SetOnSynced(func(hosts []mikrotik.HostMapping) {
		ext := make([]devices.ExternalHost, 0, len(hosts))
		for _, h := range hosts {
			ext = append(ext, devices.ExternalHost{
				IP:       h.IP,
				MAC:      h.MAC,
				Hostname: h.Hostname,
			})
		}
		devManager.MergeExternalHosts(ext)
	})
	fbMgr := fritzbox.New(store)
	fbMgr.SetNotifier(notifier)
	fbMgr.SetOnSynced(func(hosts []fritzbox.HostMapping) {
		ext := make([]devices.ExternalHost, 0, len(hosts))
		for _, h := range hosts {
			ext = append(ext, devices.ExternalHost{
				IP:       h.IP,
				MAC:      h.MAC,
				Hostname: h.Hostname,
			})
		}
		devManager.MergeExternalHosts(ext)
	})
	dnsSrv.SetDynamicResolver(func(r *dns.Msg, q dns.Question, domain string) (*dns.Msg, string, string, bool) {
		if resp, reason, src, ok := mtMgr.ResolveDNS(r, q, domain); ok {
			return resp, reason, src, true
		}
		return fbMgr.ResolveDNS(r, q, domain)
	})
	mtMgr.Start(rootCtx)
	fbMgr.Start(rootCtx)
	store.AddOnChange(fbMgr.NotifyConfigChanged)
	tlsMgr := tlsmanager.New(store)
	tlsMgr.SetNotifier(notifier)
	tlsMgr.Start(rootCtx)
	clusterMgr := cluster.New(store, tlsMgr, notifier)
	clusterMgr.SetQueryLog(qlog)
	clusterMgr.SetDynDNS(dynUpdater)
	store.AddOnChange(clusterMgr.NotifyConfigChanged)
	tlsMgr.SetOnCertUpdated(clusterMgr.NotifyConfigChanged)
	tlsMgr.StartRetryLoop(rootCtx)
	devManager.EnableBudgetPersistence(rootCtx, filepath.Join(cfg.CacheDir, "budget-usage.json"))
	devManager.SetOnBudgetExhausted(func(groupName, budgetName string, usedMin, limitMin int) {
		notifier.NotifyRateLimited("budget:"+groupName+":"+budgetName, 60*time.Minute, notify.Message{
			Event: notify.EventBudgetExhausted,
			Level: notify.LevelWarning,
			Title: fmt.Sprintf("Tageskontingent aufgebraucht: %s", budgetName),
			Body:  fmt.Sprintf("Gruppe %q hat das Limit von %d Min. erreicht (%d Min. genutzt).", groupName, limitMin, usedMin),
		})
	})
	devManager.SetOnNewDevice(func(mac, ip, vendor, hostname string) {
		if !store.Snapshot().Notify.OnNewDevice {
			return
		}
		mi := devices.LookupMACInfo(mac)
		label := hostname
		if label == "" {
			label = ip
		}
		if vendor != "" {
			label += " (" + vendor + ")"
		}
		title := "Neues Gerät im Netzwerk erkannt"
		level := notify.LevelInfo
		body := fmt.Sprintf("%s — MAC %s", label, mac)
		if mi.RandomMAC {
			title = "⚠️ Zufalls-MAC im WLAN erkannt"
			level = notify.LevelWarning
			body = fmt.Sprintf("%s — MAC %s (Private WLAN-Adresse könnte Gruppenregeln umgehen — unter Familie & Portal zuordnen)", label, mac)
		}
		notifier.NotifyRateLimited("newdev:"+mac, 30*time.Minute, notify.Message{
			Event: notify.EventNewDevice,
			Level: level,
			Title: title,
			Body:  body,
		})
	})
	go func() {
		prevCounts := map[string]uint64{}
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				nc := store.Snapshot().Notify
				threshold := nc.AnomalyQPM
				if threshold <= 0 {
					threshold = 300
				}
				st := qlog.Stats(50)
				for _, cl := range st.TopClients {
					prev, seen := prevCounts[cl.Client]
					prevCounts[cl.Client] = cl.Count
					if !seen || !nc.OnAnomaly || cl.Count <= prev {
						continue
					}
					delta := int(cl.Count - prev)
					if delta >= threshold {
						notifier.NotifyRateLimited("anomaly:"+cl.Client, 15*time.Minute, notify.Message{
							Event: notify.EventAnomaly,
							Level: notify.LevelWarning,
							Title: fmt.Sprintf("Ungewöhnliche DNS-Aktivität (%s)", cl.Client),
							Body:  fmt.Sprintf("%d Anfragen in der letzten Minute (Schwellwert: %d/Min, Client: %s)", delta, threshold, cl.Client),
						})
					}
				}
			}
		}
	}()
	proxyRouter := proxy.New(store, notifier)
	if err := proxyRouter.Start(rootCtx); err != nil {
		log.Printf("[main] Warnung beim Initialisieren der Proxy-IP-Blocklisten: %v", err)
	}

	webSrv, err := web.New(cfg.WebAddr, store, blManager, devManager, dnsSrv, tlsMgr, proxyRouter, notifier, qlog)
	if err != nil {
		_ = dnsSrv.Shutdown(context.Background())
		log.Fatalf("[main] Webserver konnte nicht initialisiert werden: %v", err)
	}
	webSrv.SetAppLog(appLog)
	backupMgr := config.NewBackupManager(store)
	backupMgr.SetOnCreated(func(info config.BackupInfo, reason string) {
		if store.Snapshot().Backup.NotifyOnBackup {
			notifier.NotifyAsync(notify.Message{
				Event: notify.EventBackup,
				Level: notify.LevelInfo,
				Title: "LocalDNS Config-Backup erstellt",
				Body:  fmt.Sprintf("%s (%d Bytes) — %s", info.Filename, info.SizeBytes, reason),
			})
		}
	})
	backupMgr.Start(rootCtx)
	webSrv.SetBackupManager(backupMgr)
	updMgr := updater.New(store, cluster.AppVersion, notifier)
	updMgr.Start(rootCtx)
	webSrv.SetUpdater(updMgr)
	mqttMgr := mqtt.New(store, func() mqtt.StatsSnapshot {
		snap := store.Snapshot()
		paused, _, _ := snap.PauseStatus(time.Now())
		st := qlog.Stats(50)
		cs := dnsSrv.CacheStats()
		certDays := tlsMgr.Status().DaysLeft
		var blockPct float64
		if st.TotalQueries > 0 {
			blockPct = float64(st.BlockedQueries) * 100 / float64(st.TotalQueries)
		}
		var hitPct float64
		if cs.Hits+cs.Misses > 0 {
			hitPct = float64(cs.Hits) * 100 / float64(cs.Hits+cs.Misses)
		}
		return mqtt.StatsSnapshot{
			TotalQueries:  int64(st.TotalQueries),
			BlockedTotal:  int64(st.BlockedQueries),
			BlockRatePct:  float64(int(blockPct*10)) / 10,
			ActiveClients: len(st.TopClients),
			CacheHitPct:   float64(int(hitPct*10)) / 10,
			CertDaysLeft:  certDays,
			BlockingOn:    snap.BlockingEnabled,
			Paused:        paused,
		}
	}, func(on bool) error {
		return store.Update(func(c *config.Config) error {
			c.BlockingEnabled = on
			if on {
				c.PauseUntil = ""
			}
			return nil
		})
	})
	mqttMgr.Start(rootCtx)
	store.AddOnChange(mqttMgr.NotifyConfigChanged)
	webSrv.SetMQTT(mqttMgr)
	uptimeMgr := uptime.New(store, notifier)
	uptimeMgr.Start(rootCtx)
	store.AddOnChange(uptimeMgr.NotifyConfigChanged)
	dnsserver.SetBlockPageIP(store.Snapshot().BlockPageIP)
	store.AddOnChange(func() {
		dnsserver.SetBlockPageIP(store.Snapshot().BlockPageIP)
	})
	webSrv.SetUptime(uptimeMgr)
	// Optional weekly DNS report scheduler (strictly opt-in, default false — never sends to Discord unless enabled).
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				snap := store.Snapshot()
				nc := snap.Notify
				if !nc.WeeklyReportEnabled {
					continue
				}
				now := time.Now()
				if int(now.Weekday()) != nc.WeeklyReportDay || now.Hour() != nc.WeeklyReportHour {
					continue
				}
				if nc.LastWeeklyReport != "" {
					if last, err := time.Parse(time.RFC3339, nc.LastWeeklyReport); err == nil && time.Since(last) < 6*24*time.Hour {
						continue
					}
				}
				st := qlog.Stats(5)
				var pct float64
				if st.TotalQueries > 0 {
					pct = float64(st.BlockedQueries) * 100 / float64(st.TotalQueries)
				}
				top := make([]string, 0, 3)
				for i, d := range st.TopBlocked {
					if i >= 3 {
						break
					}
					top = append(top, fmt.Sprintf("%s (%d)", d.Domain, d.Count))
				}
				notifier.NotifyAsync(notify.Message{
					Event: notify.EventWeeklyReport,
					Level: notify.LevelInfo,
					Title: "LocalDNS Wochenbericht",
					Body:  fmt.Sprintf("Anfragen: %d | Geblockt: %d (%.1f%%)\nTop-Tracker: %s\nTLS-Restlaufzeit: %d Tage", st.TotalQueries, st.BlockedQueries, pct, strings.Join(top, ", "), tlsMgr.Status().DaysLeft),
				})
				_ = store.Update(func(c *config.Config) error {
					c.Notify.LastWeeklyReport = now.UTC().Format(time.RFC3339)
					return nil
				})
			}
		}
	}()
	webSrv.SetDynDNS(dynUpdater)
	webSrv.SetMikroTik(mtMgr)
	webSrv.SetFritzBox(fbMgr)
	webSrv.SetCluster(clusterMgr)
	clusterMgr.Start(rootCtx)
	clusterMgr.StartHealthMonitor(rootCtx)
	if updMgr.CheckPostUpdatePeerCascade() {
		go func() {
			time.Sleep(5 * time.Second)
			log.Printf("[updater] Auto-Update-Kaskade: aktualisiere Cluster-Nodes auf v%s...", cluster.AppVersion)
			results := clusterMgr.TriggerPeerUpdates(rootCtx, "v"+cluster.AppVersion)
			for _, r := range results {
				log.Printf("[updater] Cluster-Peer %s: success=%v msg=%s", r.PeerName, r.Success, r.Message)
			}
		}()
	}

	if err := webSrv.ApplyTLS(rootCtx); err != nil {
		log.Printf("[main] Warnung beim Starten von HTTPS/Proxy-Listener: %v (HTTP-Fallback auf %s bleibt aktiv)", err, cfg.WebAddr)
	}

	if err := webSrv.Start(); err != nil {
		_ = dnsSrv.Shutdown(context.Background())
		log.Fatalf("[main] %v", err)
	}

	restartCh := make(chan struct{}, 1)
	if os.Getenv("INVOCATION_ID") != "" {
		// Running under systemd: trigger clean shutdown so systemd restarts the service cleanly.
		webSrv.SetRestartFunc(func() {
			select {
			case restartCh <- struct{}{}:
			default:
			}
		})
	}

	log.Printf("============================================================")
	log.Printf(" LocalDNS gestartet")
	log.Printf(" DNS-Server (UDP + TCP): %s", cfg.DNSAddr)
	log.Printf(" Webinterface (HTTP):    http://localhost%s", displayAddr(cfg.WebAddr))
	if cfg.TLS.Enabled {
		tlsHost := cfg.TLS.PrimaryHost()
		if tlsHost == "" {
			tlsHost = "localhost"
		}
		log.Printf(" Webinterface (HTTPS):   https://%s (%s, %d Zertifikat(e))", tlsHost, cfg.TLS.HTTPSAddr, len(cfg.TLS.Certificates))
	}
	log.Printf(" Konfiguration:          %s", store.Path())
	log.Printf(" Gecachte Domains aktiv: %d", blManager.BlockedCount())
	log.Printf("============================================================")

	// 7. Wait for termination signal or explicit service restart request, then shut down gracefully.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("[main] Signal %v empfangen, fahre Server sauber herunter...", sig)
	case <-restartCh:
		log.Printf("[main] Dienst-Neustart angefordert — fahre sauber herunter (systemd startet neu)...")
	}

	cancelRoot()

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()

	if err := webSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[main] Fehler beim Beenden des Webservers: %v", err)
	}
	if err := dnsSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[main] Fehler beim Beenden des DNS-Servers: %v", err)
	}
	if err := devManager.FlushBudgetUsage(); err != nil {
		log.Printf("[main] Fehler beim Speichern der Zeitbudget-Nutzung: %v", err)
	}
	if err := dnsSrv.SaveCache(dnsCachePath); err != nil {
		log.Printf("[main] Fehler beim Speichern des DNS-Caches: %v", err)
	}
	if err := qlog.Flush(); err != nil {
		log.Printf("[main] Fehler beim Speichern der Langzeit-Statistik: %v", err)
	}
	qlog.WaitDiskStopped()

	log.Printf("[main] LocalDNS sauber beendet.")
}

func displayAddr(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return addr
	}
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		return addr[idx:]
	}
	return addr
}
