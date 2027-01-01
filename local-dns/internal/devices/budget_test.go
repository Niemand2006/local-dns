package devices

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"local-dns/internal/config"
)

func setupBudgetTestManager(t *testing.T, dailyMinutes int) (*Manager, *config.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	mac := "AA:BB:CC:DD:EE:01"
	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{{
			ID:   "kids",
			Name: "Kinder",
			TimeBudgets: []config.GroupTimeBudget{{
				ID:                "tb-yt",
				Name:              "YouTube",
				Services:          []string{"youtube"},
				CustomDomains:     []string{"extra-video.example"},
				DailyMinutes:      dailyMinutes,
				Enabled:           true,
				NotifyOnExhausted: true,
			}},
		}}
		c.Devices = []config.Device{{
			MAC:      mac,
			Name:     "Tablet",
			GroupIDs: []string{"kids"},
		}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	m := NewManager(store)
	m.Rebuild()
	normMAC, _ := config.NormalizeMAC(mac)
	m.mu.Lock()
	m.ipToMAC["192.168.1.50"] = normMAC
	m.mu.Unlock()
	return m, store, normMAC
}

func TestTimeBudgetActiveWindowIdleGapExhaustBonusAndRollover(t *testing.T) {
	m, store, mac := setupBudgetTestManager(t, 5) // 5 minutes = 300s
	var notified atomic.Int32
	m.SetOnBudgetExhausted(func(groupName, budgetName string, usedMin, limitMin int) {
		notified.Add(1)
	})

	base := time.Date(2026, 12, 28, 10, 0, 0, 0, time.Local)

	// 1. First query starts a session (+60s slice), still allowed.
	dec := m.EvaluateAt("192.168.1.50", "www.youtube.com", base)
	if dec.Blocked {
		t.Fatalf("expected first query allowed, got blocked: %s", dec.Reason)
	}
	st := m.BudgetStatuses(base)
	if len(st) != 1 || st[0].UsedSeconds != 60 {
		t.Fatalf("expected 60s used after first query, got %+v", st)
	}

	// 2. CheckForMACAt (domain test) must NOT consume budget.
	testDec := m.CheckForMACAt(mac, "www.youtube.com", base.Add(2*time.Minute))
	if testDec.Blocked {
		t.Fatalf("expected read-only check allowed")
	}
	if got := m.BudgetStatuses(base)[0].UsedSeconds; got != 60 {
		t.Fatalf("CheckForMACAt consumed budget: got %ds", got)
	}

	// 3. Query 2 min later (<= 5 min window) adds 120s -> 180s total.
	dec = m.EvaluateAt("192.168.1.50", "googlevideo.com", base.Add(2*time.Minute))
	if dec.Blocked {
		t.Fatalf("expected allowed at 180/300s, got %s", dec.Reason)
	}
	if got := m.BudgetStatuses(base.Add(2 * time.Minute))[0].UsedSeconds; got != 180 {
		t.Fatalf("expected 180s used, got %ds", got)
	}

	// 4. Query 20 min later (> 5 min idle gap) only adds 60s start slice -> 240s total.
	dec = m.EvaluateAt("192.168.1.50", "youtu.be", base.Add(22*time.Minute))
	if dec.Blocked {
		t.Fatalf("expected allowed at 240/300s, got %s", dec.Reason)
	}
	if got := m.BudgetStatuses(base.Add(22 * time.Minute))[0].UsedSeconds; got != 240 {
		t.Fatalf("expected 240s used after idle gap, got %ds", got)
	}

	// 5. Query 2 min later adds 120s -> hits 300s limit, blocks & fires notify once.
	exhaustTime := base.Add(24 * time.Minute)
	dec = m.EvaluateAt("192.168.1.50", "extra-video.example", exhaustTime)
	if !dec.Blocked {
		t.Fatalf("expected blocked once 300s limit reached")
	}
	time.Sleep(30 * time.Millisecond)
	if notified.Load() != 1 {
		t.Fatalf("expected 1 exhaustion notification, got %d", notified.Load())
	}

	// Subsequent blocked query must NOT add more time or re-notify.
	dec = m.EvaluateAt("192.168.1.50", "www.youtube.com", exhaustTime.Add(30*time.Second))
	if !dec.Blocked {
		t.Fatalf("expected still blocked")
	}
	if got := m.BudgetStatuses(exhaustTime.Add(30 * time.Second))[0].UsedSeconds; got != 300 {
		t.Fatalf("expected capped at 300s, got %ds", got)
	}
	if notified.Load() != 1 {
		t.Fatalf("expected notification not repeated, got %d", notified.Load())
	}

	// 6. Granting +15m bonus for today lifts the block immediately.
	today := base.Format("2006-01-02")
	_ = store.Update(func(c *config.Config) error {
		c.Groups[0].TimeBudgets[0].BonusDate = today
		c.Groups[0].TimeBudgets[0].BonusMinutes = 15
		return nil
	})
	m.Rebuild()
	dec = m.EvaluateAt("192.168.1.50", "www.youtube.com", exhaustTime.Add(1*time.Minute))
	if dec.Blocked {
		t.Fatalf("expected bonus minutes to unblock, got %s", dec.Reason)
	}
	st = m.BudgetStatuses(exhaustTime.Add(1 * time.Minute))
	if st[0].LimitMinutes != 20 || st[0].BonusMinutes != 15 {
		t.Fatalf("expected limit=20 bonus=15, got %+v", st[0])
	}

	// 7. ResetAt for today clears usage.
	resetTS := exhaustTime.Add(2 * time.Minute).UTC().Format(time.RFC3339)
	_ = store.Update(func(c *config.Config) error {
		c.Groups[0].TimeBudgets[0].ResetAt = resetTS
		return nil
	})
	m.Rebuild()
	st = m.BudgetStatuses(exhaustTime.Add(2 * time.Minute))
	if st[0].UsedSeconds != 0 {
		t.Fatalf("expected ResetAt to clear usage to 0, got %ds", st[0].UsedSeconds)
	}

	// 8. Midnight rollover resets usage automatically for next day.
	_ = m.EvaluateAt("192.168.1.50", "www.youtube.com", exhaustTime.Add(3*time.Minute))
	nextDay := base.Add(24 * time.Hour)
	stNext := m.BudgetStatuses(nextDay)
	if stNext[0].UsedSeconds != 0 || stNext[0].BonusMinutes != 0 {
		t.Fatalf("expected midnight rollover to reset usage & bonus, got %+v", stNext[0])
	}
}

func TestTimeBudgetBypassWhitelistAndPersistence(t *testing.T) {
	m, store, _ := setupBudgetTestManager(t, 10)
	now := time.Now()
	usageFile := filepath.Join(t.TempDir(), "budget-usage.json")
	m.EnableBudgetPersistence(context.Background(), usageFile)

	// Group bypass prevents budget consumption.
	_ = store.Update(func(c *config.Config) error {
		c.Groups[0].BypassUntil = now.Add(15 * time.Minute).Format(time.RFC3339)
		return nil
	})
	m.Rebuild()
	dec := m.EvaluateAt("192.168.1.50", "www.youtube.com", now)
	if dec.Blocked || !dec.BypassBlocklists {
		t.Fatalf("expected bypassed during group pause")
	}
	if got := m.BudgetStatuses(now)[0].UsedSeconds; got != 0 {
		t.Fatalf("expected 0s used during group pause, got %ds", got)
	}

	// Group whitelist prevents budget consumption.
	_ = store.Update(func(c *config.Config) error {
		c.Groups[0].BypassUntil = ""
		c.Groups[0].CustomAllowed = []string{"youtube.com"}
		return nil
	})
	m.Rebuild()
	dec = m.EvaluateAt("192.168.1.50", "www.youtube.com", now)
	if dec.Blocked || !dec.GroupAllowed {
		t.Fatalf("expected allowed by group whitelist")
	}
	if got := m.BudgetStatuses(now)[0].UsedSeconds; got != 0 {
		t.Fatalf("expected 0s used when whitelisted, got %ds", got)
	}

	// Active usage persists across reload.
	_ = store.Update(func(c *config.Config) error {
		c.Groups[0].CustomAllowed = nil
		return nil
	})
	m.Rebuild()
	_ = m.EvaluateAt("192.168.1.50", "www.youtube.com", now)
	if err := m.FlushBudgetUsage(); err != nil {
		t.Fatalf("FlushBudgetUsage: %v", err)
	}

	m2 := NewManager(store)
	m2.Rebuild()
	m2.EnableBudgetPersistence(context.Background(), usageFile)
	if got := m2.BudgetStatuses(now)[0].UsedSeconds; got != 60 {
		t.Fatalf("expected persisted 60s after reload, got %ds", got)
	}
}

func TestTimeBudgetWeeklyMonthlyAndCombined(t *testing.T) {
	dir := t.TempDir()
	store, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	mac := "AA:BB:CC:DD:EE:02"
	normMAC, _ := config.NormalizeMAC(mac)
	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{{
			ID:   "teens",
			Name: "Teenager",
			TimeBudgets: []config.GroupTimeBudget{
				{
					ID:            "tb-week",
					Name:          "Gaming-Woche",
					Services:      []string{"roblox"},
					DailyMinutes:  0,
					WeeklyMinutes: 3, // 180s
					Enabled:       true,
				},
				{
					ID:             "tb-month",
					Name:           "Video-Monat",
					CustomDomains:  []string{"videos.example"},
					DailyMinutes:   0,
					MonthlyMinutes: 2, // 120s
					Enabled:        true,
				},
				{
					ID:            "tb-combo",
					Name:          "YT-Kombi",
					Services:      []string{"youtube"},
					DailyMinutes:  2, // 120s/day
					WeeklyMinutes: 3, // 180s/week
					Enabled:       true,
				},
			},
		}}
		c.Devices = []config.Device{{MAC: mac, Name: "Switch", GroupIDs: []string{"teens"}}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	m := NewManager(store)
	m.Rebuild()
	m.mu.Lock()
	m.ipToMAC["192.168.1.60"] = normMAC
	m.mu.Unlock()

	// Tuesday of ISO week 52 (2026-12-22)
	day1 := time.Date(2026, 12, 22, 15, 0, 0, 0, time.Local)
	// Use 2m on weekly-only budget (day1)
	if dec := m.EvaluateAt("192.168.1.60", "roblox.com", day1); dec.Blocked {
		t.Fatalf("expected allowed day1 start")
	}
	if dec := m.EvaluateAt("192.168.1.60", "roblox.com", day1.Add(1*time.Minute)); dec.Blocked {
		t.Fatalf("expected allowed at 120/180s weekly")
	}
	// Next day (same ISO week, Wednesday): 120s carried over, +60s hits 180s weekly cap!
	day2 := day1.Add(24 * time.Hour)
	if dec := m.EvaluateAt("192.168.1.60", "roblox.com", day2); !dec.Blocked {
		t.Fatalf("expected weekly budget blocked on day2 after hitting 180s")
	}
	// Next ISO week (Monday 2026-12-28): weekly counter resets.
	nextWeek := time.Date(2026, 12, 28, 15, 0, 0, 0, time.Local)
	if dec := m.EvaluateAt("192.168.1.60", "roblox.com", nextWeek); dec.Blocked {
		t.Fatalf("expected weekly budget reset in new ISO week, got: %s", dec.Reason)
	}

	// Monthly-only budget: consume 120s across two days, blocked in same month, reset next month.
	if dec := m.EvaluateAt("192.168.1.60", "videos.example", day1); dec.Blocked {
		t.Fatalf("expected monthly allowed start")
	}
	if dec := m.EvaluateAt("192.168.1.60", "videos.example", day2); !dec.Blocked {
		t.Fatalf("expected monthly blocked at 120/120s")
	}
	nextMonth := time.Date(2027, 1, 2, 12, 0, 0, 0, time.Local)
	if dec := m.EvaluateAt("192.168.1.60", "videos.example", nextMonth); dec.Blocked {
		t.Fatalf("expected monthly reset in new month, got: %s", dec.Reason)
	}

	// Combined daily + weekly: hit 120s daily on day1, day2 resets daily to 0 but keeps 120s weekly -> +60s hits weekly cap.
	_ = m.EvaluateAt("192.168.1.60", "www.youtube.com", day1)
	if dec := m.EvaluateAt("192.168.1.60", "www.youtube.com", day1.Add(1*time.Minute)); !dec.Blocked {
		t.Fatalf("expected combo daily cap hit on day1")
	}
	if dec := m.EvaluateAt("192.168.1.60", "www.youtube.com", day2); !dec.Blocked {
		t.Fatalf("expected combo weekly cap hit on day2")
	}
	// Bonus minutes lift the weekly cap for today.
	_ = store.Update(func(c *config.Config) error {
		c.Groups[0].TimeBudgets[2].BonusDate = day2.Format("2006-01-02")
		c.Groups[0].TimeBudgets[2].BonusMinutes = 15
		return nil
	})
	m.Rebuild()
	if dec := m.EvaluateAt("192.168.1.60", "www.youtube.com", day2.Add(1*time.Minute)); dec.Blocked {
		t.Fatalf("expected bonus minutes to unblock combo budget, got: %s", dec.Reason)
	}
}
