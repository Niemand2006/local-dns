package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"local-dns/internal/cluster"
	"local-dns/internal/config"
)

func (s *Server) syncPauseToCluster(ctx context.Context) *cluster.InstantPushSummary {
	if s.cluster == nil {
		return nil
	}
	pushCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	sum := s.cluster.PushImmediate(pushCtx)
	if sum.Role != config.ClusterRolePrimary {
		return nil
	}
	return &sum
}

func (s *Server) handleGetGroupBudgets(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"budgets":     s.devices.BudgetStatuses(now),
		"server_date": now.Format("2006-01-02"),
	})
}

func (s *Server) handleSaveGroupBudgets(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		TimeBudgets []config.GroupTimeBudget `json:"time_budgets"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	budgets := make([]config.GroupTimeBudget, len(body.TimeBudgets))
	copy(budgets, body.TimeBudgets)
	for i := range budgets {
		if len(budgets[i].Services) > 0 {
			budgets[i].Services = filterValidServiceIDs(budgets[i].Services)
		}
	}
	if err := config.ValidateTimeBudgets(budgets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == id {
				// Preserve today's bonus/reset metadata on existing IDs unless explicitly supplied.
				prevByID := make(map[string]config.GroupTimeBudget, len(c.Groups[i].TimeBudgets))
				for _, pb := range c.Groups[i].TimeBudgets {
					prevByID[pb.ID] = pb
				}
				for j := range budgets {
					if prev, ok := prevByID[budgets[j].ID]; ok {
						if budgets[j].BonusDate == "" && prev.BonusDate != "" {
							budgets[j].BonusDate = prev.BonusDate
							budgets[j].BonusMinutes = prev.BonusMinutes
						}
						if budgets[j].ResetAt == "" && prev.ResetAt != "" {
							budgets[j].ResetAt = prev.ResetAt
						}
					}
				}
				c.Groups[i].TimeBudgets = budgets
				return nil
			}
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", id)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	now := time.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id":      id,
		"groups":        s.store.Snapshot().Groups,
		"budgets":       s.devices.BudgetStatuses(now),
		"budget_status": s.devices.BudgetStatuses(now),
		"cluster_sync":  cs,
	})
}

func (s *Server) handleGroupBudgetBonus(w http.ResponseWriter, r *http.Request) {
	groupID := strings.TrimSpace(r.PathValue("id"))
	budgetID := strings.TrimSpace(r.PathValue("budgetId"))
	var body struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Minutes > 240 {
		writeError(w, http.StatusBadRequest, "Bonusminuten dürfen höchstens 240 Minuten pro Aktion betragen")
		return
	}

	today := time.Now().Format("2006-01-02")
	var grantedBonus int
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID != groupID {
				continue
			}
			for j := range c.Groups[i].TimeBudgets {
				b := &c.Groups[i].TimeBudgets[j]
				if b.ID != budgetID {
					continue
				}
				if body.Minutes <= 0 {
					b.BonusDate = ""
					b.BonusMinutes = 0
					grantedBonus = 0
				} else {
					if b.BonusDate != today {
						b.BonusDate = today
						b.BonusMinutes = 0
					}
					b.BonusMinutes += body.Minutes
					if b.BonusMinutes > 1440 {
						b.BonusMinutes = 1440
					}
					grantedBonus = b.BonusMinutes
				}
				return nil
			}
			return fmt.Errorf("Zeitbudget %q nicht gefunden", budgetID)
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", groupID)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	now := time.Now()
	statuses := s.devices.BudgetStatuses(now)
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id":      groupID,
		"budget_id":     budgetID,
		"bonus_minutes": grantedBonus,
		"groups":        s.store.Snapshot().Groups,
		"budgets":       statuses,
		"budget_status": statuses,
		"cluster_sync":  cs,
	})
}

func (s *Server) handleGroupBudgetReset(w http.ResponseWriter, r *http.Request) {
	groupID := strings.TrimSpace(r.PathValue("id"))
	budgetID := strings.TrimSpace(r.PathValue("budgetId"))
	var body struct {
		ClearBonus bool   `json:"clear_bonus"`
		Scope      string `json:"scope,omitempty"` // "day" | "week" | "month" | "all"
	}
	// Body is optional for reset calls.
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	resetAt := time.Now().UTC().Format(time.RFC3339)
	err := s.store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID != groupID {
				continue
			}
			for j := range c.Groups[i].TimeBudgets {
				b := &c.Groups[i].TimeBudgets[j]
				if b.ID != budgetID {
					continue
				}
				b.ResetAt = resetAt
				if body.ClearBonus {
					b.BonusDate = ""
					b.BonusMinutes = 0
				}
				return nil
			}
			return fmt.Errorf("Zeitbudget %q nicht gefunden", budgetID)
		}
		return fmt.Errorf("Gruppe %q nicht gefunden", groupID)
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.devices.ResetBudgetUsageScope(groupID, budgetID, resetAt, body.Scope)
	s.devices.Rebuild()
	if s.dns != nil {
		s.dns.ClearCache()
	}
	cs := s.syncPauseToCluster(r.Context())
	now := time.Now()
	statuses := s.devices.BudgetStatuses(now)
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id":      groupID,
		"budget_id":     budgetID,
		"reset_at":      resetAt,
		"groups":        s.store.Snapshot().Groups,
		"budgets":       statuses,
		"budget_status": statuses,
		"cluster_sync":  cs,
	})
}
