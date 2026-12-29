package devices

import (
	"path/filepath"
	"testing"
	"time"

	"local-dns/internal/config"
)

func TestParseWindowsARP(t *testing.T) {
	sample := `
Schnittstelle: 192.168.1.10 --- 0x7
  Internetadresse       Physische Adresse     Typ
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamisch
  192.168.1.42          11-22-33-44-55-66     dynamisch
  192.168.1.255         ff-ff-ff-ff-ff-ff     statisch
  224.0.0.22            01-00-5e-00-00-16     statisch
`
	got := parseWindowsARP(sample)
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d (%v)", len(got), got)
	}
	if got["192.168.1.1"] != "aa:bb:cc:dd:ee:01" {
		t.Errorf("unexpected mac for .1: %q", got["192.168.1.1"])
	}
	if got["192.168.1.42"] != "11:22:33:44:55:66" {
		t.Errorf("unexpected mac for .42: %q", got["192.168.1.42"])
	}
}

func TestParseProcNetARPAndDarwin(t *testing.T) {
	linuxSample := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.50     0x1         0x2         de:ad:be:ef:00:01     *        eth0
192.168.1.51     0x1         0x0         00:00:00:00:00:00     *        eth0
`
	gotLinux := parseProcNetARP(linuxSample)
	if gotLinux["192.168.1.50"] != "de:ad:be:ef:00:01" || len(gotLinux) != 1 {
		t.Fatalf("unexpected linux ARP parse: %v", gotLinux)
	}

	darwinSample := `? (192.168.1.77) at a:b:cc:dd:ee:ff on en0 ifscope [ethernet]`
	gotDarwin := parseDarwinARP(darwinSample)
	if gotDarwin["192.168.1.77"] != "0a:0b:cc:dd:ee:ff" {
		t.Fatalf("unexpected darwin ARP parse: %v", gotDarwin)
	}
}

func TestGroupServiceBlockingByMAC(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	err = store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{
			{
				ID:              "kids",
				Name:            "Kinderzimmer",
				BlockedServices: []string{"tiktok", "youtube"},
				CustomBlocked:   []string{"spieleseite.example"},
			},
		}
		c.Devices = []config.Device{
			{
				MAC:      "AA-BB-CC-DD-EE-FF",
				Name:     "Max iPad",
				GroupIDs: []string{"kids"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := NewManager(store)
	mgr.Rebuild()
	mgr.SetARPEntryForTest("192.168.1.99", "aa:bb:cc:dd:ee:ff")

	// Blocked service subdomain
	dec := mgr.Evaluate("192.168.1.99", "m.youtube.com")
	if !dec.Blocked {
		t.Fatalf("expected m.youtube.com to be blocked for Max iPad")
	}
	if dec.Client.Name != "Max iPad" || dec.Client.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("unexpected client identity: %+v", dec.Client)
	}

	// Custom group domain
	dec2 := mgr.Evaluate("192.168.1.99", "sub.spieleseite.example")
	if !dec2.Blocked {
		t.Fatalf("expected sub.spieleseite.example to be blocked for group kids")
	}

	// Unrelated domain stays allowed
	dec3 := mgr.Evaluate("192.168.1.99", "wikipedia.org")
	if dec3.Blocked {
		t.Fatalf("expected wikipedia.org to be allowed")
	}

	// Different unknown IP is not affected by kids group
	dec4 := mgr.Evaluate("192.168.1.100", "m.youtube.com")
	if dec4.Blocked {
		t.Fatalf("expected unknown client not to be blocked by kids group")
	}
}

func TestScheduledGroupBlocking(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	err = store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{
			{
				ID:              "bedtime",
				Name:            "Schlafenszeit",
				BlockedServices: []string{"youtube"},
				Schedule: &config.GroupSchedule{
					Enabled:   true,
					Days:      []int{0, 1, 2, 3, 4, 5, 6},
					StartTime: "20:00",
					EndTime:   "07:00",
				},
			},
		}
		c.Devices = []config.Device{
			{
				MAC:      "aa:bb:cc:dd:ee:01",
				Name:     "Tablet",
				GroupIDs: []string{"bedtime"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := NewManager(store)
	mgr.Rebuild()
	mgr.SetARPEntryForTest("192.168.1.55", "aa:bb:cc:dd:ee:01")

	daytime := time.Date(2026, 12, 1, 15, 0, 0, 0, time.Local)
	nighttime := time.Date(2026, 12, 1, 21, 30, 0, 0, time.Local)

	if dec := mgr.EvaluateAt("192.168.1.55", "youtube.com", daytime); dec.Blocked {
		t.Fatalf("expected youtube.com to be allowed at 15:00 outside bedtime schedule")
	}
	if dec := mgr.EvaluateAt("192.168.1.55", "youtube.com", nighttime); !dec.Blocked {
		t.Fatalf("expected youtube.com to be blocked at 21:30 inside bedtime schedule")
	}
}

func TestSafeSearchAndYouTubeRestrictedPerGroup(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	err = store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{
			{
				ID:                "kids-safe",
				Name:              "Kinder Safe",
				SafeSearch:        true,
				YouTubeRestricted: config.YouTubeRestrictStrict,
			},
		}
		c.Devices = []config.Device{
			{
				MAC:      "aa:bb:cc:dd:ee:02",
				Name:     "Kids Laptop",
				GroupIDs: []string{"kids-safe"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := NewManager(store)
	mgr.Rebuild()
	mgr.SetARPEntryForTest("192.168.1.77", "aa:bb:cc:dd:ee:02")

	// Google SafeSearch rewrite
	decGoogle := mgr.Evaluate("192.168.1.77", "www.google.de")
	if decGoogle.RewriteTarget != "forcesafesearch.google.com" {
		t.Fatalf("expected Google SafeSearch rewrite, got %+v", decGoogle)
	}

	// DuckDuckGo SafeSearch rewrite
	decDDG := mgr.Evaluate("192.168.1.77", "duckduckgo.com")
	if decDDG.RewriteTarget != "safe.duckduckgo.com" {
		t.Fatalf("expected DuckDuckGo SafeSearch rewrite, got %+v", decDDG)
	}

	// YouTube Restricted Strict rewrite
	decYT := mgr.Evaluate("192.168.1.77", "www.youtube.com")
	if decYT.RewriteTarget != "restrict.youtube.com" {
		t.Fatalf("expected YouTube strict rewrite, got %+v", decYT)
	}

	// Device NOT in kids-safe group gets no rewrite
	decAdult := mgr.Evaluate("192.168.1.88", "www.google.de")
	if decAdult.RewriteTarget != "" {
		t.Fatalf("expected no rewrite for adult device, got %+v", decAdult)
	}
}

func TestYouTubeMainVsKidsAndFull(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{
			{ID: "yt-main-only", Name: "Nur Kids", BlockedServices: []string{"youtube_main"}},
			{ID: "yt-kids-only", Name: "Ohne Kids", BlockedServices: []string{"youtube_kids"}},
			{ID: "yt-full", Name: "YT Komplett Aus", BlockedServices: []string{"youtube"}},
		}
		c.Devices = []config.Device{
			{MAC: "aa:bb:cc:dd:ee:11", Name: "MainBlocked", GroupIDs: []string{"yt-main-only"}},
			{MAC: "aa:bb:cc:dd:ee:22", Name: "KidsBlocked", GroupIDs: []string{"yt-kids-only"}},
			{MAC: "aa:bb:cc:dd:ee:33", Name: "FullBlocked", GroupIDs: []string{"yt-full"}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(store)
	mgr.Rebuild()
	mgr.SetARPEntryForTest("192.168.1.11", "aa:bb:cc:dd:ee:11")
	mgr.SetARPEntryForTest("192.168.1.22", "aa:bb:cc:dd:ee:22")
	mgr.SetARPEntryForTest("192.168.1.33", "aa:bb:cc:dd:ee:33")

	// youtube_main blocks regular YouTube but keeps YouTube Kids and shared video CDNs allowed.
	for _, dom := range []string{"www.youtube.com", "m.youtube.com", "youtube.de", "youtu.be"} {
		if !mgr.Evaluate("192.168.1.11", dom).Blocked {
			t.Fatalf("expected youtube_main to block %s", dom)
		}
	}
	for _, dom := range []string{"youtubekids.com", "www.youtubekids.com", "kids.youtube.com", "googlevideo.com", "ytimg.com"} {
		if mgr.Evaluate("192.168.1.11", dom).Blocked {
			t.Fatalf("expected youtube_main to allow %s", dom)
		}
	}

	// youtube_kids blocks YouTube Kids only.
	for _, dom := range []string{"youtubekids.com", "kids.youtube.com"} {
		if !mgr.Evaluate("192.168.1.22", dom).Blocked {
			t.Fatalf("expected youtube_kids to block %s", dom)
		}
	}
	if mgr.Evaluate("192.168.1.22", "www.youtube.com").Blocked {
		t.Fatal("expected youtube_kids to allow www.youtube.com")
	}

	// youtube (komplett) blocks everything including YouTube Kids and googlevideo.
	for _, dom := range []string{"www.youtube.com", "youtubekids.com", "googlevideo.com"} {
		if !mgr.Evaluate("192.168.1.33", dom).Blocked {
			t.Fatalf("expected youtube (komplett) to block %s", dom)
		}
	}
}
