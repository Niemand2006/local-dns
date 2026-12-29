package web

import (
	"crypto/rand"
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
		writeError(w, http.StatusConflict, "Anfrage wurde bereits bearbeitet")
		return
	}
	unlockUsed[id] = st.ExpiresAt
	unlockMu.Unlock()

	if action == "deny" {
		s.denyUnlockNonce(id, reply)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"status":  "denied",
			"reply":   reply,
			"message": "Anfrage wurde abgelehnt",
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
	msg, err := s.approveUnlockPayload(r.Context(), p)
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
	cs := s.syncPauseToCluster(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"group_id":       id,
		"timeout_until":  untilStr,
		"timeout_reason": reason,
		"cluster_sync":   cs,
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
