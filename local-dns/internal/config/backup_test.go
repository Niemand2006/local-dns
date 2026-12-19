package config

import (
	"path/filepath"
	"testing"
)

func TestBackupManagerRotationRestoreAndSafety(t *testing.T) {
	tmp := t.TempDir()
	store, err := Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *Config) error {
		c.CacheDir = filepath.Join(tmp, "cache")
		c.Backup.Enabled = true
		c.Backup.RetentionCount = 3
		c.Whitelist = []string{"initial.example.com"}
		return nil
	})

	bm := NewBackupManager(store)

	// Create 4 snapshots -> rotation must prune down to 3
	var firstSnap BackupInfo
	for i := 0; i < 4; i++ {
		info, err := bm.CreateNow("test")
		if err != nil {
			t.Fatalf("CreateNow #%d failed: %v", i, err)
		}
		if i == 1 {
			firstSnap = info
		}
	}

	snaps, err := bm.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(snaps) != 3 {
		t.Fatalf("expected 3 snapshots after rotation, got %d", len(snaps))
	}

	// Mutate config and restore earlier snapshot
	_ = store.Update(func(c *Config) error {
		c.Whitelist = []string{"changed.example.com"}
		return nil
	})
	if err := bm.Restore(firstSnap.Filename); err != nil {
		t.Fatalf("Restore(%s) failed: %v", firstSnap.Filename, err)
	}
	gotWL := store.Snapshot().Whitelist
	if len(gotWL) != 1 || gotWL[0] != "initial.example.com" {
		t.Fatalf("expected restored whitelist [initial.example.com], got %v", gotWL)
	}

	// Reject path traversal filenames strictly
	for _, bad := range []string{"../config.json", "local-dns-backup-../../x.json", "other.json"} {
		if _, err := bm.Read(bad); err == nil {
			t.Fatalf("expected Read(%q) to fail", bad)
		}
		if err := bm.Delete(bad); err == nil {
			t.Fatalf("expected Delete(%q) to fail", bad)
		}
	}
}
