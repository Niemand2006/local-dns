package blocklist

import (
	"path/filepath"
	"strings"
	"testing"

	"local-dns/internal/config"
)

func TestParseDomainsFormats(t *testing.T) {
	sample := `
# Comment line
! AdGuard comment
0.0.0.0 ads.example.com tracker.example.com # inline comment
127.0.0.1 localhost
127.0.0.1 telemetry.vendor.org
*.wildcard.bad.net
plain.domain.io
||abp.tracker.de^
||abp-opt.tracker.de^$important
@@||exception.allowed.de^
||ignore.path.de/ads.js
invalid_no_dot
`
	got := ParseDomains(strings.NewReader(sample))
	want := map[string]bool{
		"ads.example.com":      true,
		"tracker.example.com":  true,
		"telemetry.vendor.org": true,
		"wildcard.bad.net":     true,
		"plain.domain.io":      true,
		"abp.tracker.de":       true,
		"abp-opt.tracker.de":   true,
	}

	if len(got) != len(want) {
		t.Fatalf("expected %d domains, got %d (%v)", len(want), len(got), got)
	}
	for _, d := range got {
		if !want[d] {
			t.Errorf("unexpected domain parsed: %q", d)
		}
	}
}

func TestSubdomainAndWhitelistPrecedence(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	err = store.Update(func(c *config.Config) error {
		c.Blocklists = []config.BlocklistEntry{}
		c.Blacklist = []string{"ads.example.com", "tracker.net"}
		c.Whitelist = []string{"safe.ads.example.com"}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := NewManager(store)
	mgr.Rebuild()

	if blocked, _ := mgr.IsBlocked("ads.example.com"); !blocked {
		t.Error("expected exact domain ads.example.com to be blocked")
	}
	if blocked, _ := mgr.IsBlocked("sub.deep.ads.example.com"); !blocked {
		t.Error("expected subdomain sub.deep.ads.example.com to be blocked")
	}
	if blocked, _ := mgr.IsBlocked("safe.ads.example.com"); blocked {
		t.Error("expected whitelisted domain safe.ads.example.com to be allowed")
	}
	if blocked, _ := mgr.IsBlocked("child.safe.ads.example.com"); blocked {
		t.Error("expected subdomain of whitelisted domain to be allowed")
	}
	if blocked, _ := mgr.IsBlocked("example.com"); blocked {
		t.Error("expected parent domain example.com to remain allowed")
	}
}

func TestRegexBlacklistAndWhitelistPrecedence(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	store, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	err = store.Update(func(c *config.Config) error {
		c.Blocklists = []config.BlocklistEntry{}
		c.RegexBlacklist = []string{`^ads[0-9]+\.`, `\.zip$`}
		c.Whitelist = []string{"ads1.trusted.example"}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	mgr := NewManager(store)
	mgr.Rebuild()

	if blocked, _ := mgr.IsBlocked("ads42.tracker.net"); !blocked {
		t.Error("expected ads42.tracker.net to match regex ^ads[0-9]+\\.")
	}
	if blocked, _ := mgr.IsBlocked("malware.zip"); !blocked {
		t.Error("expected malware.zip to match regex \\.zip$")
	}
	if blocked, _ := mgr.IsBlocked("ads1.trusted.example"); blocked {
		t.Error("expected whitelisted domain to override regex blacklist")
	}
	if blocked, _ := mgr.IsBlocked("www.example.com"); blocked {
		t.Error("expected www.example.com to remain allowed")
	}
}
