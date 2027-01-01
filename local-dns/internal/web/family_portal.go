package web

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/notify"
)

func generateVoucherCode() string {
	const digits = "0123456789"
	var b strings.Builder
	b.WriteString("BONUS-")
	for i := 0; i < 4; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(digits))))
		if err != nil {
			b.WriteByte('0')
		} else {
			b.WriteByte(digits[n.Int64()])
		}
	}
	return b.String()
}

func (s *Server) handleGetPendingUnlocks(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	unlockMu.Lock()
	items := make([]unlockPendingState, 0, len(unlockPending))
	for k, st := range unlockPending {
		if now.After(st.ExpiresAt) {
			delete(unlockPending, k)
			continue
		}
		if st.ID == "" {
			st.ID = k
		}
		items = append(items, st)
	}
	unlockMu.Unlock()

	sort.Slice(items, func(i, j int) bool {
		if items[i].Status != items[j].Status {
			return items[i].Status == "pending"
		}
		return items[i].CreatedAt > items[j].CreatedAt
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDecidePendingUnlock(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Anfrage-ID fehlt")
		return
	}
	var body struct {
		Action string `json:"action"` // "approve" | "deny"
		Reply  string `json:"reply,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	reply := strings.TrimSpace(body.Reply)
	if len([]rune(reply)) > 160 {
		reply = string([]rune(reply)[:160])
	}

	unlockMu.Lock()
	st, ok := unlockPending[id]
	if !ok {
		unlockMu.Unlock()
		writeError(w, http.StatusNotFound, "Anfrage nicht gefunden oder abgelaufen")
		return
	}
	if st.Status != "pending" {
		unlockMu.Unlock()
		writeError(w, http.StatusConflict, formatAlreadyDecidedMessage(st))
		return
	}
	unlockUsed[id] = st.ExpiresAt
	unlockMu.Unlock()

	actor := s.currentActorLabel(r)
	if action == "deny" {
		s.denyUnlockNonce(id, reply, actor)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"status":     "denied",
			"reply":      reply,
			"decided_by": actor,
			"message":    "Anfrage wurde abgelehnt",
		})
		return
	}

	p := unlockTokenPayload{
		Nonce:       id,
		Kind:        st.Kind,
		Domain:      st.Domain,
		ClientIP:    st.ClientIP,
		TargetMAC:   st.TargetMAC,
		TargetName:  st.TargetName,
		ServiceID:   st.ServiceID,
		ServiceName: st.ServiceName,
		GroupID:     st.GroupID,
		BudgetID:    st.BudgetID,
		BudgetName:  st.BudgetName,
		Minutes:     st.Minutes,
	}
	msg, err := s.approveUnlockPayload(r.Context(), p, actor)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"status":  "approved",
		"message": msg,
	})
}

func (s *Server) handlePinUnlock(w http.ResponseWriter, r *http.Request) {
	if !isEffectiveClientPrivate(r) && !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Eltern-PIN ist nur im lokalen Heimnetzwerk verfügbar")
		return
	}
	cfg := s.store.Snapshot()
	if cfg.BlockPageParentPINHash == "" {
		writeError(w, http.StatusBadRequest, "Es ist noch keine Eltern-PIN unter Einstellungen → Sperrseite eingerichtet")
		return
	}
	clientIP := effectiveClientIP(r)
	if limited, retryAfter := s.auth.IsRateLimited("pin:" + clientIP); limited {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("Zu viele falsche PIN-Versuche. Bitte in %d Sekunden erneut versuchen.", secs))
		return
	}

	var body struct {
		PIN       string `json:"pin"`
		Kind      string `json:"kind"`
		Domain    string `json:"domain"`
		ServiceID string `json:"service_id"`
		GroupID   string `json:"group_id"`
		BudgetID  string `json:"budget_id"`
		TargetMAC string `json:"target_mac"`
		Minutes   int    `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(cfg.BlockPageParentPINHash), []byte(strings.TrimSpace(body.PIN))); err != nil {
		s.auth.RecordLoginFailure("pin:" + clientIP)
		writeError(w, http.StatusUnauthorized, "Falsche Eltern-PIN")
		return
	}
	s.auth.ClearLoginFailures("pin:" + clientIP)

	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "domain_allow"
	}
	minutes := body.Minutes
	if minutes <= 0 {
		minutes = 15
	}
	if minutes > 240 {
		minutes = 240
	}
	durLbl := formatDurationDE(minutes)
	targetMAC := strings.TrimSpace(body.TargetMAC)
	if targetMAC != "" {
		norm, err := config.NormalizeMAC(targetMAC)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige Ziel-MAC-Adresse")
			return
		}
		targetMAC = norm
	}

	switch kind {
	case "budget_bonus":
		lbl, _, err := s.applyBudgetBonus(r.Context(), strings.TrimSpace(body.GroupID), strings.TrimSpace(body.BudgetID), minutes)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"allowed_until": time.Now().Add(time.Duration(minutes) * time.Minute).Unix(),
			"message":       fmt.Sprintf("+%s Bonus für %q per Eltern-PIN gutgeschrieben", durLbl, lbl),
		})
	case "service_allow":
		svc, _, err := s.applyServiceAllow(r.Context(), strings.ToLower(strings.TrimSpace(body.ServiceID)), targetMAC, clientIP, "Eltern-PIN Freigabe", minutes)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"allowed_until": time.Now().Add(time.Duration(minutes) * time.Minute).Unix(),
			"message":       fmt.Sprintf("%s für %s per Eltern-PIN freigeschaltet", svc.Name, durLbl),
		})
	case "domain_allow":
		dom := config.NormalizeDomain(body.Domain)
		if dom == "" {
			writeError(w, http.StatusBadRequest, "Domain fehlt")
			return
		}
		s.applyDomainAllow(r.Context(), dom, targetMAC, clientIP, "Eltern-PIN Freigabe", minutes)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"domain":        dom,
			"allowed_until": time.Now().Add(time.Duration(minutes) * time.Minute).Unix(),
			"message":       fmt.Sprintf("%s für %s per Eltern-PIN freigeschaltet", dom, durLbl),
		})
	default:
		writeError(w, http.StatusBadRequest, "Ungültiger Anfrage-Typ")
	}
}

func (s *Server) handleSetGroupTimeout(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Minutes int    `json:"minutes"` // <= 0 clears timeout
		Reason  string `json:"reason,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	untilStr := ""
	reason := strings.TrimSpace(body.Reason)
	if len([]rune(reason)) > 60 {
		reason = string([]rune(reason)[:60])
	}
	if body.Minutes > 0 {
		if body.Minutes > 24*60 {
			body.Minutes = 24 * 60
		}
		if reason == "" {
			reason = "Familien-Auszeit"
		}
		untilStr = time.Now().UTC().Add(time.Duration(body.Minutes) * time.Minute).Format(time.RFC3339)
	} else {
		reason = ""
	}
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == id {
				c.Groups[i].TimeoutUntil = untilStr
				c.Groups[i].TimeoutReason = reason
				return nil
			}
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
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
	if s.fritzbox != nil {
		s.fritzbox.SyncHardTimeoutsAsync()
	}
	cs := s.syncPauseToCluster(r.Context())
	snap := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"group_id":             id,
		"timeout_until":        untilStr,
		"timeout_reason":       reason,
		"hard_timeout_enabled": snap.FritzBox.Enabled && snap.FritzBox.HardTimeoutEnabled,
		"cluster_sync":         cs,
	})
}

func (s *Server) handleGetVouchers(w http.ResponseWriter, r *http.Request) {
	list := s.store.Snapshot().Vouchers
	if list == nil {
		list = []config.TimeVoucher{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"vouchers": list})
}

func (s *Server) handleCreateVoucher(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code      string `json:"code,omitempty"`
		Label     string `json:"label,omitempty"`
		Kind      string `json:"kind"` // "service_allow" | "budget_bonus" | "domain_allow"
		GroupID   string `json:"group_id,omitempty"`
		BudgetID  string `json:"budget_id,omitempty"`
		ServiceID string `json:"service_id,omitempty"`
		Domain    string `json:"domain,omitempty"`
		Minutes   int    `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "service_allow"
	}
	minutes := body.Minutes
	if minutes <= 0 {
		minutes = 30
	}
	if minutes > 240 {
		minutes = 240
	}
	code := strings.ToUpper(strings.TrimSpace(body.Code))
	if code == "" {
		code = generateVoucherCode()
	}
	label := strings.TrimSpace(body.Label)

	v := config.TimeVoucher{
		Code:      code,
		Label:     label,
		Kind:      kind,
		Minutes:   minutes,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	switch kind {
	case "service_allow":
		svcID := strings.ToLower(strings.TrimSpace(body.ServiceID))
		svc, ok := devices.ServiceByID(svcID)
		if !ok {
			writeError(w, http.StatusBadRequest, "Unbekannter Dienst für Gutschein")
			return
		}
		v.ServiceID = svc.ID
		if v.Label == "" {
			v.Label = fmt.Sprintf("+%s %s", formatDurationDE(minutes), svc.Name)
		}
	case "budget_bonus":
		v.GroupID = strings.TrimSpace(body.GroupID)
		v.BudgetID = strings.TrimSpace(body.BudgetID)
		if v.GroupID == "" || v.BudgetID == "" {
			writeError(w, http.StatusBadRequest, "Gruppe und Zeitbudget erforderlich")
			return
		}
		if v.Label == "" {
			v.Label = fmt.Sprintf("+%s Zeitbudget-Bonus", formatDurationDE(minutes))
		}
	case "domain_allow":
		dom := config.NormalizeDomain(body.Domain)
		if dom == "" {
			writeError(w, http.StatusBadRequest, "Domain erforderlich")
			return
		}
		v.Domain = dom
		if v.Label == "" {
			v.Label = fmt.Sprintf("%s für %s", formatDurationDE(minutes), dom)
		}
	default:
		writeError(w, http.StatusBadRequest, "Ungültiger Gutschein-Typ")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		for _, existing := range c.Vouchers {
			if strings.EqualFold(existing.Code, v.Code) {
				return fmt.Errorf("Gutschein-Code %q existiert bereits", v.Code)
			}
		}
		c.Vouchers = append(c.Vouchers, v)
		return nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"voucher":  v,
		"vouchers": s.store.Snapshot().Vouchers,
	})
}

func (s *Server) handleDeleteVoucher(w http.ResponseWriter, r *http.Request) {
	code := strings.ToUpper(strings.TrimSpace(r.PathValue("code")))
	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.TimeVoucher, 0, len(c.Vouchers))
		for _, v := range c.Vouchers {
			if !strings.EqualFold(v.Code, code) {
				out = append(out, v)
			}
		}
		c.Vouchers = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vouchers": s.store.Snapshot().Vouchers})
}

func (s *Server) handleRedeemVoucher(w http.ResponseWriter, r *http.Request) {
	if !isEffectiveClientPrivate(r) && !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Gutscheine können nur im lokalen Heimnetzwerk eingelöst werden")
		return
	}
	clientIP := effectiveClientIP(r)
	if !allowUnlockRequestRate("voucher:"+clientIP, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Versuche — bitte kurz warten")
		return
	}
	var body struct {
		Code      string `json:"code"`
		TargetMAC string `json:"target_mac,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	code := strings.ToUpper(strings.TrimSpace(body.Code))
	if code == "" {
		writeError(w, http.StatusBadRequest, "Bitte einen Gutschein-Code eingeben")
		return
	}
	var found *config.TimeVoucher
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Vouchers {
			if strings.EqualFold(c.Vouchers[i].Code, code) {
				if c.Vouchers[i].UsedAt != "" {
					return fmt.Errorf("Dieser Gutschein wurde bereits eingelöst")
				}
				if expRaw := strings.TrimSpace(c.Vouchers[i].ExpiresAt); expRaw != "" {
					if exp, perr := time.Parse(time.RFC3339, expRaw); perr == nil && time.Now().After(exp) {
						return fmt.Errorf("Dieser Gutschein ist abgelaufen")
					}
				}
				c.Vouchers[i].UsedAt = time.Now().UTC().Format(time.RFC3339)
				c.Vouchers[i].UsedBy = clientIP
				cp := c.Vouchers[i]
				found = &cp
				return nil
			}
		}
		return fmt.Errorf("Gutschein-Code nicht gefunden")
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	targetMAC := strings.TrimSpace(body.TargetMAC)
	if targetMAC != "" {
		if norm, merr := config.NormalizeMAC(targetMAC); merr == nil {
			targetMAC = norm
		} else {
			targetMAC = ""
		}
	}
	if targetMAC == "" && s.devices != nil {
		self, _ := s.devices.PortalTargetsForIP(clientIP)
		if self.MAC != "" {
			targetMAC = self.MAC
		}
	}
	durLbl := formatDurationDE(found.Minutes)
	var msg string
	switch found.Kind {
	case "budget_bonus":
		lbl, _, aerr := s.applyBudgetBonus(r.Context(), found.GroupID, found.BudgetID, found.Minutes)
		if aerr != nil {
			writeError(w, http.StatusNotFound, aerr.Error())
			return
		}
		msg = fmt.Sprintf("Gutschein eingelöst! +%s Bonus für %q", durLbl, lbl)
	case "service_allow":
		svc, _, aerr := s.applyServiceAllow(r.Context(), found.ServiceID, targetMAC, clientIP, "Gutschein "+found.Code, found.Minutes)
		if aerr != nil {
			writeError(w, http.StatusNotFound, aerr.Error())
			return
		}
		msg = fmt.Sprintf("Gutschein eingelöst! %s für %s freigeschaltet", svc.Name, durLbl)
	default:
		s.applyDomainAllow(r.Context(), found.Domain, targetMAC, clientIP, "Gutschein "+found.Code, found.Minutes)
		msg = fmt.Sprintf("Gutschein eingelöst! %s für %s freigeschaltet", found.Domain, durLbl)
	}
	if s.notifier != nil {
		s.notifier.NotifyAsync(notify.Message{
			Event: notify.EventTest,
			Level: notify.LevelInfo,
			Title: fmt.Sprintf("Gutschein eingelöst: %s", found.Code),
			Body:  fmt.Sprintf("%s (%s) hat den Gutschein %s (%s) eingelöst.", clientIP, targetMAC, found.Code, found.Label),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"domain":        found.Domain,
		"allowed_until": time.Now().Add(time.Duration(found.Minutes) * time.Minute).Unix(),
		"message":       msg,
	})
}

// --- Point 1: Reusable Voucher Templates & Batch Issuance ---

func (s *Server) handleGetVoucherTemplates(w http.ResponseWriter, r *http.Request) {
	list := s.store.Snapshot().VoucherTemplates
	if list == nil {
		list = []config.VoucherTemplate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": list})
}

func (s *Server) handleCreateVoucherTemplate(w http.ResponseWriter, r *http.Request) {
	var body config.VoucherTemplate
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "Vorlagen-Name darf nicht leer sein")
		return
	}
	body.Kind = strings.TrimSpace(body.Kind)
	if body.Kind == "" {
		body.Kind = "service_allow"
	}
	if body.Minutes <= 0 {
		body.Minutes = 30
	}
	if body.Minutes > 240 {
		body.Minutes = 240
	}
	if body.ExpiresInDays < 0 {
		body.ExpiresInDays = 0
	}
	if body.ExpiresInDays > 365 {
		body.ExpiresInDays = 365
	}
	if body.Kind == "service_allow" {
		if _, ok := devices.ServiceByID(strings.ToLower(strings.TrimSpace(body.ServiceID))); !ok {
			writeError(w, http.StatusBadRequest, "Unbekannter Dienst für Vorlage")
			return
		}
		body.ServiceID = strings.ToLower(strings.TrimSpace(body.ServiceID))
	} else if body.Kind == "domain_allow" {
		body.Domain = config.NormalizeDomain(body.Domain)
		if body.Domain == "" {
			writeError(w, http.StatusBadRequest, "Domain erforderlich")
			return
		}
	} else if body.Kind == "budget_bonus" {
		body.GroupID = strings.TrimSpace(body.GroupID)
		body.BudgetID = strings.TrimSpace(body.BudgetID)
		if body.GroupID == "" || body.BudgetID == "" {
			writeError(w, http.StatusBadRequest, "Gruppe und Zeitbudget erforderlich")
			return
		}
	} else {
		writeError(w, http.StatusBadRequest, "Ungültiger Vorlagen-Typ")
		return
	}
	if body.ID == "" {
		body.ID = fmt.Sprintf("vt-%d", time.Now().UnixNano())
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.VoucherTemplates = append(c.VoucherTemplates, body)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"template":  body,
		"templates": s.store.Snapshot().VoucherTemplates,
	})
}

func (s *Server) handleDeleteVoucherTemplate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.Update(func(c *config.Config) error {
		out := make([]config.VoucherTemplate, 0, len(c.VoucherTemplates))
		for _, tpl := range c.VoucherTemplates {
			if tpl.ID != id {
				out = append(out, tpl)
			}
		}
		c.VoucherTemplates = out
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": s.store.Snapshot().VoucherTemplates})
}

func (s *Server) handleIssueVoucherTemplateBatch(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Count int `json:"count"`
	}
	_ = decodeJSON(w, r, &body)
	count := body.Count
	if count <= 0 {
		count = 1
	}
	if count > 20 {
		count = 20
	}
	var tpl *config.VoucherTemplate
	for _, item := range s.store.Snapshot().VoucherTemplates {
		if item.ID == id {
			cp := item
			tpl = &cp
			break
		}
	}
	if tpl == nil {
		writeError(w, http.StatusNotFound, "Gutschein-Vorlage nicht gefunden")
		return
	}
	now := time.Now().UTC()
	expStr := ""
	if tpl.ExpiresInDays > 0 {
		expStr = now.AddDate(0, 0, tpl.ExpiresInDays).Format(time.RFC3339)
	}
	issued := make([]config.TimeVoucher, 0, count)
	if err := s.store.Update(func(c *config.Config) error {
		used := make(map[string]struct{}, len(c.Vouchers)+count)
		for _, v := range c.Vouchers {
			used[strings.ToUpper(v.Code)] = struct{}{}
		}
		for i := 0; i < count; i++ {
			var code string
			for tries := 0; tries < 20; tries++ {
				cand := generateVoucherCode()
				if _, exists := used[cand]; !exists {
					code = cand
					used[cand] = struct{}{}
					break
				}
			}
			if code == "" {
				code = fmt.Sprintf("BONUS-%d", time.Now().UnixNano()%100000)
			}
			v := config.TimeVoucher{
				Code:      code,
				Label:     fmt.Sprintf("%s (+%s)", tpl.Name, formatDurationDE(tpl.Minutes)),
				Kind:      tpl.Kind,
				GroupID:   tpl.GroupID,
				BudgetID:  tpl.BudgetID,
				ServiceID: tpl.ServiceID,
				Domain:    tpl.Domain,
				Minutes:   tpl.Minutes,
				CreatedAt: now.Format(time.RFC3339),
				ExpiresAt: expStr,
			}
			c.Vouchers = append(c.Vouchers, v)
			issued = append(issued, v)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"issued":   issued,
		"vouchers": s.store.Snapshot().Vouchers,
	})
}

// --- Point 2: Global Weekend / Holiday Mode ---

func (s *Server) handleGetHolidayMode(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	active := false
	if cfg.HolidayModeUntil != "" {
		if t, err := time.Parse(time.RFC3339, cfg.HolidayModeUntil); err == nil && t.After(time.Now()) {
			active = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active": active,
		"until":  cfg.HolidayModeUntil,
		"label":  cfg.HolidayModeLabel,
	})
}

func (s *Server) handleSetHolidayMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Hours int    `json:"hours"`
		Until string `json:"until"`
		Label string `json:"label"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	untilStr := ""
	label := strings.TrimSpace(body.Label)
	if len([]rune(label)) > 60 {
		label = string([]rune(label)[:60])
	}
	if raw := strings.TrimSpace(body.Until); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültiges RFC3339-Datum für Ferien-/Wochenend-Modus")
			return
		}
		untilStr = t.UTC().Format(time.RFC3339)
	} else if body.Hours > 0 {
		if body.Hours > 24*60 {
			body.Hours = 24 * 60
		}
		untilStr = time.Now().UTC().Add(time.Duration(body.Hours) * time.Hour).Format(time.RFC3339)
	}
	if untilStr == "" {
		label = ""
	} else if label == "" {
		label = "Wochenend- / Ferien-Modus"
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.HolidayModeUntil = untilStr
		c.HolidayModeLabel = label
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	if s.dns != nil {
		s.dns.ClearCache()
	}
	s.handleGetHolidayMode(w, r)
}

// --- Point 3: Weekly Family Report (opt-in send) ---

type familyReportData struct {
	Summary         string   `json:"summary"`
	TotalQueries    uint64   `json:"total_queries"`
	BlockedQueries  uint64   `json:"blocked_queries"`
	BlockPct        float64  `json:"block_pct"`
	ApprovedUnlocks int      `json:"approved_unlocks"`
	DeniedUnlocks   int      `json:"denied_unlocks"`
	OpenVouchers    int      `json:"open_vouchers"`
	UsedVouchers    int      `json:"used_vouchers"`
	BypassAlerts    int      `json:"bypass_alerts"`
	TopBlocked      []string `json:"top_blocked"`
	GroupSummaries  []string `json:"group_summaries"`
}

func (s *Server) buildFamilyReport() familyReportData {
	cfg := s.store.Snapshot()
	st := s.querylog.Stats(5)
	var pct float64
	if st.TotalQueries > 0 {
		pct = float64(st.BlockedQueries) * 100 / float64(st.TotalQueries)
	}
	topBlocked := make([]string, 0, 5)
	for _, d := range st.TopBlocked {
		topBlocked = append(topBlocked, fmt.Sprintf("%s (%d)", d.Domain, d.Count))
	}
	approved, denied := 0, 0
	now := time.Now()
	unlockMu.Lock()
	for _, p := range unlockPending {
		if now.After(p.ExpiresAt) {
			continue
		}
		if p.Status == "approved" {
			approved++
		} else if p.Status == "denied" {
			denied++
		}
	}
	unlockMu.Unlock()
	openV, usedV := 0, 0
	for _, v := range cfg.Vouchers {
		if v.UsedAt != "" {
			usedV++
		} else {
			openV++
		}
	}
	groupSummaries := make([]string, 0, len(cfg.Groups))
	for _, g := range cfg.Groups {
		if len(g.TimeBudgets) == 0 {
			continue
		}
		var parts []string
		for _, b := range g.TimeBudgets {
			parts = append(parts, fmt.Sprintf("%s %d Min. Limit", b.Name, b.DailyMinutes+b.BonusMinutes))
		}
		groupSummaries = append(groupSummaries, fmt.Sprintf("%s: %s", g.Name, strings.Join(parts, ", ")))
	}
	alerts := s.buildBypassAlerts()
	summary := fmt.Sprintf("Anfragen: %d | Geblockt: %d (%.1f%%) | Freigaben: %d genehmigt, %d abgelehnt | Gutscheine: %d offen, %d eingelöst | Bypass-Warnungen: %d",
		st.TotalQueries, st.BlockedQueries, pct, approved, denied, openV, usedV, len(alerts))
	return familyReportData{
		Summary:         summary,
		TotalQueries:    st.TotalQueries,
		BlockedQueries:  st.BlockedQueries,
		BlockPct:        pct,
		ApprovedUnlocks: approved,
		DeniedUnlocks:   denied,
		OpenVouchers:    openV,
		UsedVouchers:    usedV,
		BypassAlerts:    len(alerts),
		TopBlocked:      topBlocked,
		GroupSummaries:  groupSummaries,
	}
}

func (s *Server) handleGetFamilyReport(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildFamilyReport())
}

func (s *Server) handleSendFamilyReport(w http.ResponseWriter, r *http.Request) {
	rep := s.buildFamilyReport()
	if s.notifier != nil {
		body := rep.Summary
		if len(rep.TopBlocked) > 0 {
			body += "\nTop blockiert: " + strings.Join(rep.TopBlocked, ", ")
		}
		if len(rep.GroupSummaries) > 0 {
			body += "\nGruppen-Budgets: " + strings.Join(rep.GroupSummaries, " | ")
		}
		s.notifier.NotifyAsync(notify.Message{
			Event: notify.EventTest,
			Level: notify.LevelInfo,
			Title: "Wöchentlicher Familien-Rückblick",
			Body:  body,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"report":  rep,
		"message": "Familien-Rückblick wurde gesendet",
	})
}

// --- Point 8: Single-Group JSON Export / Import ---

func (s *Server) handleExportGroup(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	for _, g := range s.store.Snapshot().Groups {
		if g.ID == id {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="localdns-group-%s.json"`, g.ID))
			w.Header().Set("Cache-Control", "no-store")
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			_ = enc.Encode(g)
			return
		}
	}
	writeError(w, http.StatusNotFound, "Gruppe nicht gefunden")
}

func (s *Server) handleImportGroup(w http.ResponseWriter, r *http.Request) {
	var grp config.Group
	if err := decodeJSON(w, r, &grp); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges Gruppen-JSON: "+err.Error())
		return
	}
	grp.Name = strings.TrimSpace(grp.Name)
	if grp.Name == "" {
		writeError(w, http.StatusBadRequest, "Gruppenname darf nicht leer sein")
		return
	}
	if err := config.ValidateSchedule(grp.Schedule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(grp.TimeBudgets) > 0 {
		for i := range grp.TimeBudgets {
			if len(grp.TimeBudgets[i].Services) > 0 {
				grp.TimeBudgets[i].Services = filterValidServiceIDs(grp.TimeBudgets[i].Services)
			}
		}
		if err := config.ValidateTimeBudgets(grp.TimeBudgets); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	grp.BlockedServices = filterValidServiceIDs(grp.BlockedServices)
	grp.YouTubeRestricted = config.NormalizeYouTubeRestrict(grp.YouTubeRestricted)
	grp.BypassUntil = ""
	grp.FocusUntil = ""
	grp.TimeoutUntil = ""
	grp.TimeoutReason = ""

	if err := s.store.Update(func(c *config.Config) error {
		grp.ID = makeUniqueGroupID(grp.Name, c.Groups)
		c.Groups = append(c.Groups, grp)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.devices != nil {
		s.devices.Rebuild()
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"group":  grp,
		"groups": s.store.Snapshot().Groups,
	})
}

// --- Point 9: DoH / VPN-Bypass Alert Detection ---

type bypassAlert struct {
	ClientIP   string   `json:"client_ip"`
	ClientName string   `json:"client_name,omitempty"`
	Hits       int      `json:"hits"`
	Severity   string   `json:"severity"` // "warning" | "high"
	Domains    []string `json:"domains"`
	LastSeen   string   `json:"last_seen"`
}

func isBypassIndicator(domain, reason string) bool {
	rl := strings.ToLower(reason)
	dl := strings.ToLower(domain)
	if strings.Contains(rl, "anti-bypass") || strings.Contains(rl, "doh-bypass") || strings.Contains(rl, "doh.txt") {
		return true
	}
	for _, marker := range []string{
		"use-application-dns.net",
		"mask.icloud.com",
		"mask-h2.icloud.com",
		"_dns.resolver.arpa",
		"dns.google",
		"cloudflare-dns.com",
		"mozilla.cloudflare-dns.com",
		"dns.quad9.net",
		"dns.adguard-dns.com",
	} {
		if dl == marker || strings.HasSuffix(dl, "."+marker) {
			return true
		}
	}
	return false
}

func (s *Server) buildBypassAlerts() []bypassAlert {
	if s.querylog == nil {
		return []bypassAlert{}
	}
	type agg struct {
		name     string
		hits     int
		domains  map[string]struct{}
		lastSeen time.Time
	}
	byClient := make(map[string]*agg)
	for _, e := range s.querylog.Recent(2000, "", "") {
		if !isBypassIndicator(e.Domain, e.Reason) {
			continue
		}
		key := e.ClientIP
		if key == "" {
			continue
		}
		a := byClient[key]
		if a == nil {
			a = &agg{domains: make(map[string]struct{})}
			byClient[key] = a
		}
		a.hits++
		if e.ClientName != "" {
			a.name = e.ClientName
		}
		if e.Domain != "" && len(a.domains) < 5 {
			a.domains[e.Domain] = struct{}{}
		}
		if e.Timestamp.After(a.lastSeen) {
			a.lastSeen = e.Timestamp
		}
	}
	out := make([]bypassAlert, 0)
	for ip, a := range byClient {
		if a.hits < 3 {
			continue
		}
		doms := make([]string, 0, len(a.domains))
		for d := range a.domains {
			doms = append(doms, d)
		}
		sort.Strings(doms)
		sev := "warning"
		if a.hits >= 15 {
			sev = "high"
		}
		out = append(out, bypassAlert{
			ClientIP:   ip,
			ClientName: a.name,
			Hits:       a.hits,
			Severity:   sev,
			Domains:    doms,
			LastSeen:   a.lastSeen.Local().Format("02.01. 15:04"),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Hits > out[j].Hits
	})
	return out
}

func (s *Server) handleGetBypassAlerts(w http.ResponseWriter, r *http.Request) {
	alerts := s.buildBypassAlerts()
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

// --- Medienzeit-Sparkonto (Time Bank) ---

func (s *Server) handleUpdateGroupBank(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		DeltaMinutes int  `json:"delta_minutes"`
		SetMinutes   *int `json:"set_minutes,omitempty"`
		MaxMinutes   *int `json:"max_minutes,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := s.currentActorName(r)
	var outBal, outMax int
	var outHist []config.BankTransaction
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID != id {
				continue
			}
			maxMin := c.Groups[i].BankMaxMinutes
			if maxMin <= 0 {
				maxMin = 240
			}
			if body.MaxMinutes != nil {
				m := *body.MaxMinutes
				if m < 15 {
					m = 15
				}
				if m > 1440 {
					m = 1440
				}
				maxMin = m
				c.Groups[i].BankMaxMinutes = maxMin
			}
			oldBal := c.Groups[i].BankMinutes
			bal := oldBal
			if body.SetMinutes != nil {
				bal = *body.SetMinutes
			} else {
				bal += body.DeltaMinutes
			}
			if bal < 0 {
				bal = 0
			}
			if bal > maxMin {
				bal = maxMin
			}
			c.Groups[i].BankMinutes = bal
			if delta := bal - oldBal; delta != 0 {
				rsn := "Manuelle Anpassung"
				if body.SetMinutes != nil && *body.SetMinutes == 0 {
					rsn = "Sparkonto geleert"
				}
				appendBankTx(&c.Groups[i], delta, rsn, actor)
			}
			outBal = bal
			outMax = maxMin
			outHist = append([]config.BankTransaction(nil), c.Groups[i].BankHistory...)
			return nil
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"group_id":         id,
		"bank_minutes":     outBal,
		"bank_max_minutes": outMax,
		"bank_history":     outHist,
	})
}

func (s *Server) handleRedeemBank(w http.ResponseWriter, r *http.Request) {
	if !isEffectiveClientPrivate(r) && !s.isAuthenticatedAdmin(r) {
		writeError(w, http.StatusForbidden, "Das Medienzeit-Sparkonto kann nur im lokalen Heimnetzwerk eingelöst werden")
		return
	}
	clientIP := effectiveClientIP(r)
	if !allowUnlockRequestRate("bank:"+clientIP, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Versuche — bitte kurz warten")
		return
	}
	var body struct {
		GroupID   string `json:"group_id"`
		BudgetID  string `json:"budget_id,omitempty"`
		ServiceID string `json:"service_id,omitempty"`
		TargetMAC string `json:"target_mac,omitempty"`
		Minutes   int    `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	gid := strings.TrimSpace(body.GroupID)
	if gid == "" {
		writeError(w, http.StatusBadRequest, "Gruppen-ID fehlt")
		return
	}
	minutes := body.Minutes
	if minutes < 5 || minutes > 120 {
		writeError(w, http.StatusBadRequest, "Bitte zwischen 5 und 120 Minuten wählen")
		return
	}

	targetMAC := strings.TrimSpace(body.TargetMAC)
	if targetMAC != "" {
		if norm, merr := config.NormalizeMAC(targetMAC); merr == nil {
			targetMAC = norm
		} else {
			targetMAC = ""
		}
	}
	if !s.isAuthenticatedAdmin(r) && s.devices != nil {
		self, allowed := s.devices.PortalTargetsForIP(clientIP)
		active := self
		if targetMAC != "" {
			for _, t := range allowed {
				if strings.EqualFold(t.MAC, targetMAC) {
					active = t
					break
				}
			}
		}
		if len(active.GroupIDs) == 0 || !containsStringFold(active.GroupIDs, gid) {
			writeError(w, http.StatusForbidden, "Dieses Gerät gehört nicht zu dieser Sparkonto-Gruppe")
			return
		}
		if targetMAC == "" && active.MAC != "" {
			targetMAC = active.MAC
		}
	}

	var remaining int
	var groupName string
	var firstBudgetID string
	budgetID := strings.TrimSpace(body.BudgetID)
	serviceID := strings.ToLower(strings.TrimSpace(body.ServiceID))
	redeemLabel := "Medienzeit"
	if serviceID != "" {
		if svc, ok := devices.ServiceByID(serviceID); ok {
			redeemLabel = svc.Name
		} else {
			redeemLabel = serviceID
		}
	}
	redeemActor := "Kind"
	if s.isAuthenticatedAdmin(r) {
		redeemActor = s.currentActorName(r)
	}
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID != gid {
				continue
			}
			if c.Groups[i].BankMinutes < minutes {
				return fmt.Errorf("Nicht genug Guthaben im Sparkonto (verfügbar: %d Min.)", c.Groups[i].BankMinutes)
			}
			if budgetID != "" {
				for _, b := range c.Groups[i].TimeBudgets {
					if b.ID == budgetID {
						redeemLabel = b.Name
						break
					}
				}
			} else if serviceID == "" && len(c.Groups[i].TimeBudgets) > 0 {
				firstBudgetID = c.Groups[i].TimeBudgets[0].ID
				redeemLabel = c.Groups[i].TimeBudgets[0].Name
			}
			c.Groups[i].BankMinutes -= minutes
			remaining = c.Groups[i].BankMinutes
			groupName = c.Groups[i].Name
			appendBankTx(&c.Groups[i], -minutes, "Eingelöst: "+redeemLabel, redeemActor)
			return nil
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", gid)
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	durLbl := formatDurationDE(minutes)
	var msg string
	switch {
	case budgetID != "":
		lbl, _, aerr := s.applyBudgetBonus(r.Context(), gid, budgetID, minutes)
		if aerr != nil {
			writeError(w, http.StatusNotFound, aerr.Error())
			return
		}
		msg = fmt.Sprintf("+%s aus dem Sparkonto für %q eingelöst (Rest: %d Min.)", durLbl, lbl, remaining)
	case serviceID != "":
		svc, _, aerr := s.applyServiceAllow(r.Context(), serviceID, targetMAC, clientIP, "Sparkonto", minutes)
		if aerr != nil {
			writeError(w, http.StatusNotFound, aerr.Error())
			return
		}
		msg = fmt.Sprintf("%s für %s aus dem Sparkonto freigeschaltet (Rest: %d Min.)", svc.Name, durLbl, remaining)
	case firstBudgetID != "":
		lbl, _, aerr := s.applyBudgetBonus(r.Context(), gid, firstBudgetID, minutes)
		if aerr != nil {
			writeError(w, http.StatusNotFound, aerr.Error())
			return
		}
		msg = fmt.Sprintf("+%s aus dem Sparkonto für %q eingelöst (Rest: %d Min.)", durLbl, lbl, remaining)
	default:
		s.applyDomainAllow(r.Context(), "*", targetMAC, clientIP, "Sparkonto", minutes)
		msg = fmt.Sprintf("%s Medienzeit aus dem Sparkonto eingelöst (Rest: %d Min.)", durLbl, remaining)
	}

	if s.notifier != nil {
		s.notifier.NotifyAsync(notify.Message{
			Event: notify.EventTest,
			Level: notify.LevelInfo,
			Title: fmt.Sprintf("Sparkonto eingelöst (%s)", groupName),
			Body:  fmt.Sprintf("%s hat %s aus dem Sparkonto eingelöst (Restguthaben: %d Min.).", clientIP, durLbl, remaining),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"remaining_minutes": remaining,
		"message":           msg,
	})
}
