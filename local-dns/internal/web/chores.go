package web

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

var errChoreConflict = errors.New("chore_conflict")

func randomChoreID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func defaultChorePresets() []config.ChoreTask {
	return []config.ChoreTask{
		{ID: "preset-homework", Title: "Hausaufgaben erledigt", Icon: "📚", Minutes: 20, MaxPerDay: 1, Enabled: true},
		{ID: "preset-room", Title: "Zimmer aufräumen", Icon: "🧹", Minutes: 15, MaxPerDay: 1, Enabled: true},
		{ID: "preset-dishwasher", Title: "Spülmaschine ausräumen", Icon: "🍽️", Minutes: 10, MaxPerDay: 1, Enabled: true},
		{ID: "preset-reading", Title: "30 Min. lesen", Icon: "📖", Minutes: 30, MaxPerDay: 1, Enabled: true},
	}
}

func (s *Server) currentActorName(r *http.Request) string {
	if s.auth != nil {
		if u, _, ok := s.auth.ValidateSessionWithRole(readSessionCookie(r)); ok && strings.TrimSpace(u) != "" {
			return strings.TrimSpace(u)
		}
	}
	return "Heimnetz-Admin"
}

func (s *Server) handleGetChores(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	tasks := snap.ChoreTasks
	if tasks == nil {
		tasks = []config.ChoreTask{}
	}
	claims := make([]config.ChoreClaim, len(snap.ChoreClaims))
	copy(claims, snap.ChoreClaims)
	sort.Slice(claims, func(i, j int) bool {
		if claims[i].Status != claims[j].Status {
			return claims[i].Status == "pending"
		}
		return claims[i].CreatedAt > claims[j].CreatedAt
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks":  tasks,
		"claims": claims,
		"groups": snap.Groups,
	})
}

func (s *Server) handleUpsertChore(w http.ResponseWriter, r *http.Request) {
	var body config.ChoreTask
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	title := strings.TrimSpace(body.Title)
	if title == "" {
		writeError(w, http.StatusBadRequest, "Bitte einen Titel für die Aufgabe angeben")
		return
	}
	if len([]rune(title)) > 80 {
		title = string([]rune(title)[:80])
	}
	icon := strings.TrimSpace(body.Icon)
	if icon == "" {
		icon = "⭐"
	}
	if len([]rune(icon)) > 8 {
		icon = string([]rune(icon)[:8])
	}
	minutes := body.Minutes
	if minutes < 5 || minutes > 120 {
		writeError(w, http.StatusBadRequest, "Belohnung muss zwischen 5 und 120 Minuten liegen")
		return
	}
	maxPerDay := body.MaxPerDay
	if maxPerDay < 1 {
		maxPerDay = 1
	}
	if maxPerDay > 10 {
		maxPerDay = 10
	}
	gid := strings.TrimSpace(body.GroupID)
	taskID := strings.TrimSpace(body.ID)
	if taskID == "" {
		taskID = randomChoreID("ch")
	}

	var saved config.ChoreTask
	var tasks []config.ChoreTask
	err := s.store.Update(func(c *config.Config) error {
		if gid != "" {
			found := false
			for _, g := range c.Groups {
				if g.ID == gid {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("Gruppe %q nicht gefunden", gid)
			}
		}
		saved = config.ChoreTask{
			ID:        taskID,
			Title:     title,
			Icon:      icon,
			Minutes:   minutes,
			GroupID:   gid,
			MaxPerDay: maxPerDay,
			Enabled:   body.Enabled,
		}
		if body.ID == "" {
			saved.Enabled = true
		}
		updated := false
		for i := range c.ChoreTasks {
			if c.ChoreTasks[i].ID == taskID {
				c.ChoreTasks[i] = saved
				updated = true
				break
			}
		}
		if !updated {
			c.ChoreTasks = append(c.ChoreTasks, saved)
		}
		tasks = append([]config.ChoreTask(nil), c.ChoreTasks...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"task":  saved,
		"tasks": tasks,
	})
}

func (s *Server) handleDeleteChore(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Aufgaben-ID fehlt")
		return
	}
	var tasks []config.ChoreTask
	err := s.store.Update(func(c *config.Config) error {
		out := make([]config.ChoreTask, 0, len(c.ChoreTasks))
		found := false
		for _, t := range c.ChoreTasks {
			if t.ID == id {
				found = true
				continue
			}
			out = append(out, t)
		}
		if !found {
			return fmt.Errorf("Aufgabe %q nicht gefunden", id)
		}
		c.ChoreTasks = out
		tasks = append([]config.ChoreTask(nil), out...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"tasks": tasks,
	})
}

func (s *Server) handleSeedChorePresets(w http.ResponseWriter, r *http.Request) {
	presets := defaultChorePresets()
	added := 0
	var tasks []config.ChoreTask
	err := s.store.Update(func(c *config.Config) error {
		existing := make(map[string]struct{}, len(c.ChoreTasks))
		for _, t := range c.ChoreTasks {
			existing[strings.ToLower(strings.TrimSpace(t.Title))] = struct{}{}
			existing[t.ID] = struct{}{}
		}
		for _, p := range presets {
			if _, ok := existing[p.ID]; ok {
				continue
			}
			if _, ok := existing[strings.ToLower(p.Title)]; ok {
				continue
			}
			c.ChoreTasks = append(c.ChoreTasks, p)
			added++
		}
		tasks = append([]config.ChoreTask(nil), c.ChoreTasks...)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"added": added,
		"tasks": tasks,
	})
}

func (s *Server) handleClaimChore(w http.ResponseWriter, r *http.Request) {
	if !isEffectiveClientPrivate(r) && !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Aufgaben können nur im lokalen Heimnetzwerk gemeldet werden")
		return
	}
	clientIP := effectiveClientIP(r)
	if !allowUnlockRequestRate("chore:"+clientIP, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Versuche — bitte kurz warten")
		return
	}
	var body struct {
		TaskID    string `json:"task_id"`
		GroupID   string `json:"group_id,omitempty"`
		TargetMAC string `json:"target_mac,omitempty"`
		Note      string `json:"note,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	taskID := strings.TrimSpace(body.TaskID)
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "Aufgaben-ID fehlt")
		return
	}
	note := strings.TrimSpace(body.Note)
	if len([]rune(note)) > 120 {
		note = string([]rune(note)[:120])
	}

	targetMAC := strings.TrimSpace(body.TargetMAC)
	if targetMAC != "" {
		if norm, merr := config.NormalizeMAC(targetMAC); merr == nil {
			targetMAC = norm
		} else {
			targetMAC = ""
		}
	}

	var claimedBy string
	var allowedGroupIDs []string
	isAdmin := s.isAuthenticatedAdmin(r)
	if s.devices != nil {
		var self, activeTarget = s.devices.PortalTargetsForIP(clientIP)
		active := self
		if targetMAC != "" {
			for _, t := range activeTarget {
				if strings.EqualFold(t.MAC, targetMAC) {
					active = t
					break
				}
			}
		}
		claimedBy = active.Name
		allowedGroupIDs = active.GroupIDs
	}
	if claimedBy == "" {
		claimedBy = clientIP
	}

	now := time.Now()
	today := now.Format("2006-01-02")
	var created config.ChoreClaim
	var taskRef config.ChoreTask
	var grpName string

	var respStatus int
	var respErr string

	_ = s.store.Update(func(c *config.Config) error {
		var task *config.ChoreTask
		for i := range c.ChoreTasks {
			if c.ChoreTasks[i].ID == taskID {
				task = &c.ChoreTasks[i]
				break
			}
		}
		if task == nil || !task.Enabled {
			respStatus = http.StatusNotFound
			respErr = "Aufgabe nicht gefunden oder deaktiviert"
			return errors.New(respErr)
		}
		taskRef = *task

		gid := strings.TrimSpace(body.GroupID)
		if gid == "" {
			if task.GroupID != "" {
				gid = task.GroupID
			} else if len(allowedGroupIDs) > 0 {
				gid = allowedGroupIDs[0]
			}
		}
		if !isAdmin {
			if gid == "" || len(allowedGroupIDs) == 0 || !containsStringFold(allowedGroupIDs, gid) {
				respStatus = http.StatusForbidden
				respErr = "Dieses Gerät gehört nicht zur Gruppe dieser Aufgabe"
				return errors.New(respErr)
			}
		}
		if task.GroupID != "" && !strings.EqualFold(task.GroupID, gid) {
			respStatus = http.StatusForbidden
			respErr = "Diese Aufgabe gilt nur für eine andere Gruppe"
			return errors.New(respErr)
		}
		foundGrp := false
		for _, g := range c.Groups {
			if g.ID == gid {
				grpName = g.Name
				foundGrp = true
				break
			}
		}
		if !foundGrp {
			respStatus = http.StatusNotFound
			respErr = "Gruppe nicht gefunden"
			return errors.New(respErr)
		}

		maxPerDay := task.MaxPerDay
		if maxPerDay < 1 {
			maxPerDay = 1
		}
		todayCount := 0
		for _, cl := range c.ChoreClaims {
			if cl.TaskID != task.ID || cl.GroupID != gid {
				continue
			}
			if cl.Status != "pending" && cl.Status != "approved" {
				continue
			}
			if ts, perr := time.Parse(time.RFC3339, cl.CreatedAt); perr == nil && ts.In(now.Location()).Format("2006-01-02") == today {
				todayCount++
			}
		}
		if todayCount >= maxPerDay {
			respStatus = http.StatusConflict
			respErr = "Diese Aufgabe wurde heute bereits eingereicht"
			return errChoreConflict
		}

		created = config.ChoreClaim{
			ID:        randomChoreID("cc"),
			TaskID:    task.ID,
			TaskTitle: task.Title,
			TaskIcon:  task.Icon,
			GroupID:   gid,
			GroupName: grpName,
			Minutes:   task.Minutes,
			ClaimedBy: claimedBy,
			ClientIP:  clientIP,
			Note:      note,
			Status:    "pending",
			CreatedAt: now.UTC().Format(time.RFC3339),
		}
		c.ChoreClaims = append(c.ChoreClaims, created)
		if len(c.ChoreClaims) > 100 {
			c.ChoreClaims = c.ChoreClaims[len(c.ChoreClaims)-100:]
		}
		return nil
	})
	if respStatus != 0 {
		writeError(w, respStatus, respErr)
		return
	}

	if s.notifier != nil {
		s.notifier.NotifyAsync(notify.Message{
			Event: notify.EventTest, // always deliver regardless of secondary event toggles
			Level: notify.LevelInfo,
			Title: fmt.Sprintf("Aufgabe erledigt: %s (+%d Min.)", taskRef.Title, taskRef.Minutes),
			Body:  fmt.Sprintf("%s (Gruppe %q) wartet auf Bestätigung fürs Sparkonto (/parent).", claimedBy, grpName),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"claim":   created,
		"message": fmt.Sprintf("„%s“ gemeldet — wartet auf Bestätigung (+%d Min. fürs Sparkonto).", taskRef.Title, taskRef.Minutes),
	})
}

func (s *Server) handleDecideChoreClaim(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Action string `json:"action"` // "approve" | "deny"
		Reply  string `json:"reply,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if action != "approve" && action != "deny" {
		writeError(w, http.StatusBadRequest, "Aktion muss 'approve' oder 'deny' sein")
		return
	}
	reply := strings.TrimSpace(body.Reply)
	if len([]rune(reply)) > 120 {
		reply = string([]rune(reply)[:120])
	}
	actor := s.currentActorName(r)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	var respStatus int
	var respErr string
	var updatedClaim config.ChoreClaim
	var outBal, outMax int

	_ = s.store.Update(func(c *config.Config) error {
		var claim *config.ChoreClaim
		for i := range c.ChoreClaims {
			if c.ChoreClaims[i].ID == id {
				claim = &c.ChoreClaims[i]
				break
			}
		}
		if claim == nil {
			respStatus = http.StatusNotFound
			respErr = "Aufgaben-Meldung nicht gefunden"
			return errors.New(respErr)
		}
		if claim.Status != "pending" {
			verb := "Genehmigt"
			if claim.Status == "denied" {
				verb = "Abgelehnt"
			}
			who := claim.DecidedBy
			if who == "" {
				who = "einem Elternteil"
			}
			respStatus = http.StatusConflict
			respErr = fmt.Sprintf("Bereits erledigt: %s von %s", verb, who)
			return errChoreConflict
		}

		claim.DecidedAt = nowStr
		claim.DecidedBy = actor
		claim.ParentReply = reply

		if action == "approve" {
			claim.Status = "approved"
			for i := range c.Groups {
				if c.Groups[i].ID == claim.GroupID {
					maxMin := c.Groups[i].BankMaxMinutes
					if maxMin <= 0 {
						maxMin = 240
					}
					prevBal := c.Groups[i].BankMinutes
					bal := prevBal + claim.Minutes
					if bal > maxMin {
						bal = maxMin
					}
					c.Groups[i].BankMinutes = bal
					if added := bal - prevBal; added > 0 {
						appendBankTx(&c.Groups[i], added, strings.TrimSpace(claim.TaskIcon+" "+claim.TaskTitle), actor)
					}
					outBal = bal
					outMax = maxMin
					break
				}
			}
		} else {
			claim.Status = "denied"
			for _, g := range c.Groups {
				if g.ID == claim.GroupID {
					outBal = g.BankMinutes
					outMax = g.BankMaxMinutes
					if outMax <= 0 {
						outMax = 240
					}
					break
				}
			}
		}
		updatedClaim = *claim
		return nil
	})
	if respStatus != 0 {
		writeError(w, respStatus, respErr)
		return
	}

	s.syncPauseToCluster(r.Context())
	msg := fmt.Sprintf("Aufgabe „%s“ abgelehnt.", updatedClaim.TaskTitle)
	if action == "approve" {
		msg = fmt.Sprintf("✓ +%d Min. für „%s“ aufs Sparkonto gebucht (%d / %d Min.).", updatedClaim.Minutes, updatedClaim.TaskTitle, outBal, outMax)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"claim":            updatedClaim,
		"bank_minutes":     outBal,
		"bank_max_minutes": outMax,
		"message":          msg,
	})
}
