package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTimedPauseLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	if !cfg.IsBlockingActive(now) {
		t.Fatal("expected blocking active by default")
	}

	// Pause for 15 minutes
	cfg.PauseUntil = now.Add(15 * time.Minute).Format(time.RFC3339)
	if cfg.IsBlockingActive(now.Add(5 * time.Minute)) {
		t.Fatal("expected blocking paused at +5m")
	}
	paused, _, rem := cfg.PauseStatus(now.Add(5 * time.Minute))
	if !paused || rem != 600 {
		t.Fatalf("expected paused=true and rem=600s, got paused=%v rem=%d", paused, rem)
	}

	// After expiry, blocking automatically resumes
	if !cfg.IsBlockingActive(now.Add(15 * time.Minute)) {
		t.Fatal("expected blocking active again at exact expiry")
	}
	paused, _, _ = cfg.PauseStatus(now.Add(16 * time.Minute))
	if paused {
		t.Fatal("expected paused=false after expiry")
	}

	// Permanent disable overrides everything
	cfg.BlockingEnabled = false
	if cfg.IsBlockingActive(now.Add(20 * time.Minute)) {
		t.Fatal("expected blocking inactive when permanently disabled")
	}
}

func TestNormalizeMAC(t *testing.T) {
	mac, err := NormalizeMAC("AA-BB-CC-DD-EE-FF")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mac != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected aa:bb:cc:dd:ee:ff, got %s", mac)
	}
	if _, err := NormalizeMAC("invalid-mac"); err == nil {
		t.Fatal("expected error for invalid MAC")
	}
}

func TestGroupScheduleSameDayAndOvernight(t *testing.T) {
	// Same-day window: Mon-Fri 08:00-14:00
	school := &GroupSchedule{
		Enabled:   true,
		Days:      []int{1, 2, 3, 4, 5},
		StartTime: "08:00",
		EndTime:   "14:00",
	}
	// 2026-12-01 is Tuesday
	tueMorning := time.Date(2026, 12, 1, 10, 30, 0, 0, time.Local)
	tueAfternoon := time.Date(2026, 12, 1, 15, 0, 0, 0, time.Local)
	satMorning := time.Date(2026, 12, 5, 10, 30, 0, 0, time.Local)

	if !school.IsActiveAt(tueMorning) {
		t.Error("expected school schedule active on Tuesday 10:30")
	}
	if school.IsActiveAt(tueAfternoon) {
		t.Error("expected school schedule inactive on Tuesday 15:00")
	}
	if school.IsActiveAt(satMorning) {
		t.Error("expected school schedule inactive on Saturday 10:30")
	}

	// Overnight window: Sun-Thu 20:00-07:00 (bedtime before school days)
	bedtime := &GroupSchedule{
		Enabled:   true,
		Days:      []int{0, 1, 2, 3, 4},
		StartTime: "20:00",
		EndTime:   "07:00",
	}
	thuLate := time.Date(2026, 12, 3, 21, 15, 0, 0, time.Local) // Thu 21:15 -> active
	friEarly := time.Date(2026, 12, 4, 6, 30, 0, 0, time.Local) // Fri 06:30 (morning after Thu) -> active
	friLate := time.Date(2026, 12, 4, 21, 15, 0, 0, time.Local) // Fri 21:15 -> inactive (weekend!)
	satEarly := time.Date(2026, 12, 5, 6, 30, 0, 0, time.Local) // Sat 06:30 (morning after Fri) -> inactive

	if !bedtime.IsActiveAt(thuLate) {
		t.Error("expected bedtime active Thu 21:15")
	}
	if !bedtime.IsActiveAt(friEarly) {
		t.Error("expected bedtime active Fri 06:30 (overnight from Thu)")
	}
	if bedtime.IsActiveAt(friLate) {
		t.Error("expected bedtime inactive Fri 21:15")
	}
	if bedtime.IsActiveAt(satEarly) {
		t.Error("expected bedtime inactive Sat 06:30")
	}
}

func TestNormalizeUpstreamEncrypted(t *testing.T) {
	cases := map[string]string{
		"1.1.1.1":                   "1.1.1.1:53",
		"9.9.9.9:53":                "9.9.9.9:53",
		"tls://1.1.1.1":             "tls://1.1.1.1:853",
		"tls://dns.quad9.net:853":   "tls://dns.quad9.net:853",
		"https://1.1.1.1":           "https://1.1.1.1/dns-query",
		"https://1.1.1.1/dns-query": "https://1.1.1.1/dns-query",
	}
	for in, want := range cases {
		got, err := NormalizeUpstream(in)
		if err != nil {
			t.Errorf("NormalizeUpstream(%q) unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeUpstream(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultBlocklistsAndUpgradeMerge(t *testing.T) {
	defs := DefaultBlocklists()
	if len(defs) < 15 {
		t.Fatalf("expected at least 15 curated default blocklists, got %d", len(defs))
	}
	seenID := map[string]bool{}
	seenURL := map[string]bool{}
	for _, bl := range defs {
		if bl.ID == "" || bl.Name == "" || bl.Category == "" || !strings.HasPrefix(bl.URL, "https://") {
			t.Fatalf("invalid default blocklist entry: %+v", bl)
		}
		if strings.Contains(strings.ToLower(bl.URL), "hagezi/dns-blocklists") {
			t.Fatalf("unexpected broken hagezi GitHub list still present: %+v", bl)
		}
		if seenID[bl.ID] || seenURL[bl.URL] {
			t.Fatalf("duplicate default blocklist id or url: %+v", bl)
		}
		seenID[bl.ID] = true
		seenURL[bl.URL] = true
	}

	// Simulate an existing config.json containing a working list plus old HaGeZi & TikTok built-ins.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{"blocklists":[
		{"id":"stevenblack","name":"StevenBlack Unified Hosts","category":"Werbung & Tracker","url":"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts","enabled":true,"builtin":true},
		{"id":"hagezi-light","name":"HaGeZi Multi LIGHT","category":"Werbung & Tracker","url":"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt","enabled":true,"builtin":true},
		{"id":"windows-telemetry","name":"Windows & Office Telemetrie","category":"Telemetrie","url":"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.winoffice.txt","enabled":true,"builtin":true}
	]}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	snap := store.Snapshot()
	if len(snap.Blocklists) != len(defs) {
		t.Fatalf("expected upgrade merge to surface all %d builtin blocklists, got %d", len(defs), len(snap.Blocklists))
	}
	for _, bl := range snap.Blocklists {
		if bl.ID == "stevenblack" && !bl.Enabled {
			t.Fatal("existing enabled blocklist must remain enabled")
		}
		if bl.ID == "doh-bypass" && !bl.Enabled {
			t.Fatal("expected doh-bypass blocklist to be enabled on upgrade")
		}
		if bl.ID != "stevenblack" && bl.ID != "doh-bypass" && bl.Enabled {
			t.Fatalf("newly merged builtin blocklist %q must default to disabled", bl.ID)
		}
	}
}

func TestDefaultAndUpgradedDoHBypassBlocklist(t *testing.T) {
	const wantURL = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/doh.txt"

	def := DefaultConfig()
	foundDef := false
	for _, bl := range def.Blocklists {
		if bl.ID == "doh-bypass" {
			foundDef = true
			if !bl.Enabled || !bl.Builtin || bl.URL != wantURL {
				t.Fatalf("unexpected default doh-bypass entry: %+v", bl)
			}
		}
	}
	if !foundDef {
		t.Fatal("doh-bypass missing from DefaultConfig")
	}

	// Simulate an existing config without doh-bypass -> added & enabled on Load().
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{"blocklists":[{"id":"stevenblack","name":"StevenBlack Unified Hosts","category":"Werbung & Tracker","url":"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts","enabled":true,"builtin":true}]}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, bl := range store.Snapshot().Blocklists {
		if bl.ID == "doh-bypass" {
			found = true
			if !bl.Enabled {
				t.Fatal("expected doh-bypass to be auto-enabled on upgrade")
			}
		}
	}
	if !found {
		t.Fatal("expected doh-bypass to be merged on upgrade")
	}

	// Disabling doh-bypass persists across reloads.
	if err := store.Update(func(c *Config) error {
		for i := range c.Blocklists {
			if c.Blocklists[i].ID == "doh-bypass" {
				c.Blocklists[i].Enabled = false
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, bl := range reloaded.Snapshot().Blocklists {
		if bl.ID == "doh-bypass" && bl.Enabled {
			t.Fatal("expected user-disabled doh-bypass to stay disabled after reload")
		}
	}
}
