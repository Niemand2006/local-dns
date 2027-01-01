package web

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
	"local-dns/internal/devices"
)

const maxBankHistoryEntries = 40

func appendBankTx(g *config.Group, delta int, reason, actor string) {
	if g == nil || delta == 0 {
		return
	}
	rsn := strings.TrimSpace(reason)
	if rsn == "" {
		if delta > 0 {
			rsn = "Gutschrift"
		} else {
			rsn = "Eingelöst"
		}
	}
	if len([]rune(rsn)) > 80 {
		rsn = string([]rune(rsn)[:80])
	}
	tx := config.BankTransaction{
		ID:           randomChoreID("tx"),
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
		DeltaMinutes: delta,
		BalanceAfter: g.BankMinutes,
		Reason:       rsn,
		Actor:        strings.TrimSpace(actor),
	}
	g.BankHistory = append(g.BankHistory, tx)
	if len(g.BankHistory) > maxBankHistoryEntries {
		g.BankHistory = g.BankHistory[len(g.BankHistory)-maxBankHistoryEntries:]
	}
}

// --- #3 Sparkonto-Kontoauszug ---

func (s *Server) handleGetGroupBankHistory(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	snap := s.store.Snapshot()
	for _, g := range snap.Groups {
		if g.ID != id {
			continue
		}
		maxMin := g.BankMaxMinutes
		if maxMin <= 0 {
			maxMin = 240
		}
		hist := make([]config.BankTransaction, 0, len(g.BankHistory))
		for i := len(g.BankHistory) - 1; i >= 0; i-- {
			hist = append(hist, g.BankHistory[i])
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"group_id":         g.ID,
			"group_name":       g.Name,
			"bank_minutes":     g.BankMinutes,
			"bank_max_minutes": maxMin,
			"history":          hist,
		})
		return
	}
	writeError(w, http.StatusNotFound, fmt.Sprintf("Gruppe %q nicht gefunden", id))
}

// --- #4 Zufalls-MAC-Wächter & Unbekannte Geräte ---

func (s *Server) handleGetUnknownDevices(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	dismissed := make(map[string]struct{}, len(snap.DismissedMACs))
	for _, dm := range snap.DismissedMACs {
		if norm, err := config.NormalizeMAC(dm); err == nil {
			dismissed[norm] = struct{}{}
		}
	}

	var discovered []devices.DiscoveredClient
	if s.devices != nil {
		discovered = s.enrichDiscoveredClients(s.devices.DiscoveredClients())
	}

	items := make([]devices.DiscoveredClient, 0)
	randomCount := 0
	for _, d := range discovered {
		if d.MAC == "" || d.Registered {
			continue
		}
		normMAC, err := config.NormalizeMAC(d.MAC)
		if err != nil {
			continue
		}
		if _, skip := dismissed[normMAC]; skip {
			continue
		}
		if d.RandomMAC {
			randomCount++
		}
		items = append(items, d)
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].RandomMAC != items[j].RandomMAC {
			return items[i].RandomMAC
		}
		return items[i].LastSeen.After(items[j].LastSeen)
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"items":            items,
		"random_mac_count": randomCount,
		"total_count":      len(items),
		"groups":           snap.Groups,
	})
}

func (s *Server) handleDismissUnknownDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MAC  string `json:"mac"`
		Undo bool   `json:"undo,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	normMAC, err := config.NormalizeMAC(body.MAC)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige MAC-Adresse")
		return
	}

	var out []string
	if err := s.store.Update(func(c *config.Config) error {
		seen := make(map[string]struct{}, len(c.DismissedMACs)+1)
		next := make([]string, 0, len(c.DismissedMACs)+1)
		for _, raw := range c.DismissedMACs {
			m, merr := config.NormalizeMAC(raw)
			if merr != nil {
				continue
			}
			if body.Undo && m == normMAC {
				continue
			}
			if _, dup := seen[m]; dup {
				continue
			}
			seen[m] = struct{}{}
			next = append(next, m)
		}
		if !body.Undo {
			if _, exists := seen[normMAC]; !exists {
				next = append(next, normMAC)
			}
		}
		sort.Strings(next)
		c.DismissedMACs = next
		out = append([]string(nil), next...)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"dismissed_macs": out,
	})
}

// --- #5 Eigene 1-Klick-Dienste (Custom Services) ---

func (s *Server) handleGetCustomServices(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	cs := snap.CustomServices
	if cs == nil {
		cs = []config.CustomService{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"custom_services": cs,
		"services":        devices.Catalog(),
	})
}

func (s *Server) handleUpsertCustomService(w http.ResponseWriter, r *http.Request) {
	var body config.CustomService
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.ValidateCustomService(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if svc, exists := devices.ServiceByID(body.ID); exists && !svc.Custom {
		writeError(w, http.StatusBadRequest, "Diese Dienst-ID ist bereits durch einen Standard-Dienst belegt")
		return
	}

	var out []config.CustomService
	err := s.store.Update(func(c *config.Config) error {
		updated := false
		for i := range c.CustomServices {
			if c.CustomServices[i].ID == body.ID {
				c.CustomServices[i] = body
				updated = true
				break
			}
		}
		if !updated {
			if len(c.CustomServices) >= 64 {
				return fmt.Errorf("maximal 64 eigene Dienste erlaubt")
			}
			c.CustomServices = append(c.CustomServices, body)
		}
		out = append([]config.CustomService(nil), c.CustomServices...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"service":         body,
		"custom_services": out,
		"services":        devices.Catalog(),
	})
}

func (s *Server) handleDeleteCustomService(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Dienst-ID fehlt")
		return
	}

	var out []config.CustomService
	err := s.store.Update(func(c *config.Config) error {
		next := make([]config.CustomService, 0, len(c.CustomServices))
		found := false
		for _, cs := range c.CustomServices {
			if strings.EqualFold(cs.ID, id) {
				found = true
				continue
			}
			next = append(next, cs)
		}
		if !found {
			return fmt.Errorf("Eigener Dienst %q nicht gefunden", id)
		}
		c.CustomServices = next
		// Clean up dangling references in groups and time budgets.
		for i := range c.Groups {
			if len(c.Groups[i].BlockedServices) > 0 {
				filtered := make([]string, 0, len(c.Groups[i].BlockedServices))
				for _, sid := range c.Groups[i].BlockedServices {
					if !strings.EqualFold(sid, id) {
						filtered = append(filtered, sid)
					}
				}
				c.Groups[i].BlockedServices = filtered
			}
			for j := range c.Groups[i].TimeBudgets {
				if len(c.Groups[i].TimeBudgets[j].Services) > 0 {
					filtered := make([]string, 0, len(c.Groups[i].TimeBudgets[j].Services))
					for _, sid := range c.Groups[i].TimeBudgets[j].Services {
						if !strings.EqualFold(sid, id) {
							filtered = append(filtered, sid)
						}
					}
					c.Groups[i].TimeBudgets[j].Services = filtered
				}
			}
		}
		out = append([]config.CustomService(nil), next...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"custom_services": out,
		"services":        devices.Catalog(),
	})
}

// --- #7 Geführter 4-Schritt-Einrichtungs-Assistent (First-Run-Wizard) ---

func (s *Server) handleGetOnboardingStatus(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	hasAuth := snap.Auth.Enabled && snap.Auth.PasswordHash != ""
	hasRouter := snap.FritzBox.Enabled || snap.MikroTik.Enabled
	hasDevices := len(snap.Devices) > 0
	writeJSON(w, http.StatusOK, map[string]any{
		"completed":     snap.OnboardingCompleted,
		"should_show":   !snap.OnboardingCompleted,
		"has_auth":      hasAuth,
		"has_router":    hasRouter,
		"has_devices":   hasDevices,
		"fritzbox_host": snap.FritzBox.Host,
		"mikrotik_url":  snap.MikroTik.URL,
	})
}

func (s *Server) handleApplyOnboarding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Skip bool `json:"skip,omitempty"`

		// Step 1: Security & optional parent account
		AdminPassword  string `json:"admin_password,omitempty"`
		ParentUsername string `json:"parent_username,omitempty"`
		ParentPassword string `json:"parent_password,omitempty"`

		// Step 2: Router ("none" | "fritzbox" | "mikrotik")
		RouterType       string `json:"router_type,omitempty"`
		FritzBoxHost     string `json:"fritzbox_host,omitempty"`
		FritzBoxUsername string `json:"fritzbox_username,omitempty"`
		FritzBoxPassword string `json:"fritzbox_password,omitempty"`
		FritzBoxHardTO   bool   `json:"fritzbox_hard_timeout,omitempty"`
		MikroTikURL      string `json:"mikrotik_url,omitempty"`
		MikroTikUsername string `json:"mikrotik_username,omitempty"`
		MikroTikPassword string `json:"mikrotik_password,omitempty"`

		// Step 3: Blocklist preset ("gentle" | "recommended" | "strict")
		BlocklistPreset string `json:"blocklist_preset,omitempty"`

		// Step 4: Kids group & starter chores
		CreateKidsGroup  bool   `json:"create_kids_group,omitempty"`
		KidsGroupName    string `json:"kids_group_name,omitempty"`
		KidsBedtimeStart string `json:"kids_bedtime_start,omitempty"`
		KidsBedtimeEnd   string `json:"kids_bedtime_end,omitempty"`
		KidsDailyBudget  int    `json:"kids_daily_budget,omitempty"`
		SeedChores       bool   `json:"seed_chores,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if body.Skip {
		if err := s.store.Update(func(c *config.Config) error {
			c.OnboardingCompleted = true
			return nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "completed": true, "skipped": true})
		return
	}

	// Validate optional admin/parent passwords before mutating state.
	var adminHash, parentHash string
	if pw := strings.TrimSpace(body.AdminPassword); pw != "" {
		if len(pw) < minPasswordLen || len(pw) > 72 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Admin-Passwort muss zwischen %d und 72 Zeichen lang sein", minPasswordLen))
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Admin-Passwort konnte nicht gehasht werden")
			return
		}
		adminHash = string(h)
	}
	pUser := strings.TrimSpace(body.ParentUsername)
	pPass := strings.TrimSpace(body.ParentPassword)
	if pUser != "" && pPass != "" {
		if len(pPass) < minPasswordLen || len(pPass) > 72 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Eltern-Passwort muss zwischen %d und 72 Zeichen lang sein", minPasswordLen))
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pPass), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Eltern-Passwort konnte nicht gehasht werden")
			return
		}
		parentHash = string(h)
	}

	routerType := strings.ToLower(strings.TrimSpace(body.RouterType))
	var fbCand config.FritzBoxConfig
	var mtCand config.MikroTikConfig
	if routerType == "fritzbox" {
		fbCand = s.store.Snapshot().FritzBox
		fbCand.Enabled = true
		if h := strings.TrimSpace(body.FritzBoxHost); h != "" {
			fbCand.Host = h
		}
		fbCand.Username = strings.TrimSpace(body.FritzBoxUsername)
		if body.FritzBoxPassword != "" {
			fbCand.Password = body.FritzBoxPassword
		}
		fbCand.UseHTTPS = true
		fbCand.InsecureSkipVerify = true
		fbCand.RegisterDNS = true
		fbCand.IncludeInactive = true
		fbCand.HardTimeoutEnabled = body.FritzBoxHardTO
		if err := config.ValidateFritzBoxConfig(&fbCand); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if routerType == "mikrotik" {
		mtCand = s.store.Snapshot().MikroTik
		mtCand.Enabled = true
		if u := strings.TrimSpace(body.MikroTikURL); u != "" {
			mtCand.URL = u
		}
		mtCand.Username = strings.TrimSpace(body.MikroTikUsername)
		if body.MikroTikPassword != "" {
			mtCand.Password = body.MikroTikPassword
		}
		mtCand.SyncDHCPLeases = true
		mtCand.RegisterDNS = true
		if err := config.ValidateMikroTikConfig(&mtCand); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	preset := strings.ToLower(strings.TrimSpace(body.BlocklistPreset))
	shouldRefreshBlocklists := false

	err := s.store.Update(func(c *config.Config) error {
		if adminHash != "" {
			c.Auth.Enabled = true
			if strings.TrimSpace(c.Auth.Username) == "" {
				c.Auth.Username = "admin"
			}
			c.Auth.PasswordHash = adminHash
		}
		if parentHash != "" && pUser != "" {
			found := false
			for i := range c.Auth.Users {
				if strings.EqualFold(c.Auth.Users[i].Username, pUser) {
					c.Auth.Users[i].PasswordHash = parentHash
					c.Auth.Users[i].Role = "parent"
					found = true
					break
				}
			}
			if !found {
				c.Auth.Users = append(c.Auth.Users, config.UserAccount{
					Username:     pUser,
					PasswordHash: parentHash,
					Role:         "parent",
				})
			}
		}

		if routerType == "fritzbox" {
			c.FritzBox = fbCand
		} else if routerType == "mikrotik" {
			c.MikroTik = mtCand
		}

		switch preset {
		case "gentle":
			for i := range c.Blocklists {
				id := strings.ToLower(c.Blocklists[i].ID)
				cat := strings.ToLower(c.Blocklists[i].Category)
				c.Blocklists[i].Enabled = id == "stevenblack" || id == "oisd-big" || id == "oisd-small" || id == "doh-bypass" || strings.Contains(cat, "basis")
			}
			shouldRefreshBlocklists = true
		case "strict":
			for i := range c.Blocklists {
				if c.Blocklists[i].Builtin {
					c.Blocklists[i].Enabled = true
				}
			}
			shouldRefreshBlocklists = true
		case "recommended":
			shouldRefreshBlocklists = true
		}

		if body.CreateKidsGroup {
			gName := strings.TrimSpace(body.KidsGroupName)
			if gName == "" {
				gName = "Kinder"
			}
			var sched *config.GroupSchedule
			if strings.TrimSpace(body.KidsBedtimeStart) != "" && strings.TrimSpace(body.KidsBedtimeEnd) != "" {
				sched = &config.GroupSchedule{
					Enabled:   true,
					StartTime: strings.TrimSpace(body.KidsBedtimeStart),
					EndTime:   strings.TrimSpace(body.KidsBedtimeEnd),
				}
			}
			var budgets []config.GroupTimeBudget
			if body.KidsDailyBudget > 0 {
				mins := body.KidsDailyBudget
				if mins > 1440 {
					mins = 1440
				}
				budgets = []config.GroupTimeBudget{{
					ID:                "tb-kids-daily",
					Name:              "Video & Social",
					Services:          []string{"youtube_main", "tiktok"},
					DailyMinutes:      mins,
					Enabled:           true,
					NotifyOnExhausted: true,
				}}
			}
			idx := -1
			for i := range c.Groups {
				if strings.EqualFold(c.Groups[i].Name, gName) {
					idx = i
					break
				}
			}
			if idx >= 0 {
				c.Groups[idx].SafeSearch = true
				c.Groups[idx].YouTubeRestricted = config.YouTubeRestrictStrict
				if sched != nil {
					c.Groups[idx].Schedule = sched
				}
				if len(budgets) > 0 && len(c.Groups[idx].TimeBudgets) == 0 {
					c.Groups[idx].TimeBudgets = budgets
				}
			} else {
				gid := makeUniqueGroupID(gName, c.Groups)
				c.Groups = append(c.Groups, config.Group{
					ID:                gid,
					Name:              gName,
					Description:       "Per Einrichtungs-Assistent angelegt",
					BlockedServices:   []string{"youtube_main", "tiktok", "snapchat"},
					SafeSearch:        true,
					YouTubeRestricted: config.YouTubeRestrictStrict,
					Schedule:          sched,
					TimeBudgets:       budgets,
				})
			}
		}

		if body.SeedChores {
			existing := make(map[string]struct{}, len(c.ChoreTasks))
			for _, t := range c.ChoreTasks {
				existing[t.ID] = struct{}{}
				existing[strings.ToLower(t.Title)] = struct{}{}
			}
			for _, p := range defaultChorePresets() {
				if _, ok := existing[p.ID]; ok {
					continue
				}
				if _, ok := existing[strings.ToLower(p.Title)]; ok {
					continue
				}
				c.ChoreTasks = append(c.ChoreTasks, p)
			}
		}

		c.OnboardingCompleted = true
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if adminHash != "" {
		user := s.store.Snapshot().Auth.Username
		if user == "" {
			user = "admin"
		}
		if tok, exp, serr := s.auth.CreateSessionWithRole(user, "admin"); serr == nil {
			setSessionCookie(w, r, tok, exp)
		}
	}
	if routerType == "fritzbox" && s.fritzbox != nil {
		s.fritzbox.NotifyConfigChanged()
	}
	if routerType == "mikrotik" && s.mikrotik != nil {
		s.mikrotik.NotifyConfigChanged()
	}
	if shouldRefreshBlocklists && s.blocklist != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_ = s.blocklist.RefreshAllEnabled(ctx)
		}()
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"completed": true,
		"message":   "Einrichtung abgeschlossen — LocalDNS ist startklar!",
	})
}
