package config

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	backupFilePrefix = "local-dns-backup-"
	backupFileSuffix = ".json"
)

// BackupInfo describes a single stored configuration snapshot on disk.
type BackupInfo struct {
	Filename  string    `json:"filename"`
	CreatedAt time.Time `json:"created_at"`
	SizeBytes int64     `json:"size_bytes"`
}

// BackupStatus summarizes automatic backup state and stored snapshots for the UI.
type BackupStatus struct {
	Config     BackupConfig `json:"config"`
	Dir        string       `json:"dir"`
	LastBackup string       `json:"last_backup,omitempty"`
	LastError  string       `json:"last_error,omitempty"`
	Snapshots  []BackupInfo `json:"snapshots"`
}

// BackupManager manages scheduled automatic config.json snapshots with rotation and 1-click restore.
type BackupManager struct {
	store *Store

	opMu      sync.Mutex
	mu        sync.RWMutex
	lastRun   time.Time
	lastError string
	onCreated func(BackupInfo, string)
	wakeCh    chan struct{}
}

// NewBackupManager creates a new automatic configuration backup manager.
func NewBackupManager(store *Store) *BackupManager {
	return &BackupManager{
		store:  store,
		wakeCh: make(chan struct{}, 1),
	}
}

// SetOnCreated registers an optional callback invoked after a backup snapshot is written.
func (m *BackupManager) SetOnCreated(fn func(BackupInfo, string)) {
	m.mu.Lock()
	m.onCreated = fn
	m.mu.Unlock()
}

// NotifyConfigChanged wakes the background scheduler after backup settings are updated.
func (m *BackupManager) NotifyConfigChanged() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// ResolveDir returns the effective directory used for backup snapshots.
func (m *BackupManager) ResolveDir() string {
	cfg := m.store.Snapshot()
	if dir := strings.TrimSpace(cfg.Backup.Dir); dir != "" {
		if ValidateSafePath(dir) == nil {
			return dir
		}
	}
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = "cache"
	}
	return filepath.Join(cacheDir, "backups")
}

// Start launches the periodic automatic backup loop.
func (m *BackupManager) Start(ctx context.Context) {
	go func() {
		// Short initial delay so startup completes cleanly before checking due backups.
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}

		for {
			m.checkAndRunIfDue()

			timer := time.NewTimer(15 * time.Minute)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-m.wakeCh:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
}

func (m *BackupManager) checkAndRunIfDue() {
	cfg := m.store.Snapshot().Backup
	if !cfg.Enabled {
		return
	}
	interval := time.Duration(cfg.IntervalHours) * time.Hour
	if interval < time.Hour {
		interval = 24 * time.Hour
	}

	snaps, _ := m.List()
	if len(snaps) > 0 && time.Since(snaps[0].CreatedAt) < interval {
		m.mu.Lock()
		if m.lastRun.IsZero() {
			m.lastRun = snaps[0].CreatedAt
		}
		m.mu.Unlock()
		return
	}

	if _, err := m.CreateNow("Geplantes Auto-Backup"); err != nil {
		log.Printf("[backup] Automatisches Backup fehlgeschlagen: %v", err)
	}
}

// CreateNow immediately writes a timestamped config.json snapshot (0600) and prunes old snapshots.
func (m *BackupManager) CreateNow(reason string) (BackupInfo, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	data, err := m.store.ExportJSON()
	if err != nil {
		m.setError(err.Error())
		return BackupInfo{}, fmt.Errorf("Konfiguration konnte nicht exportiert werden: %w", err)
	}

	dir := m.ResolveDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		m.setError(err.Error())
		return BackupInfo{}, fmt.Errorf("Backup-Ordner %s konnte nicht erstellt werden: %w", dir, err)
	}

	now := time.Now().UTC()
	filename := fmt.Sprintf("%s%s%s", backupFilePrefix, now.Format("20060102-150405"), backupFileSuffix)
	fullPath := filepath.Join(dir, filename)
	// Avoid same-second filename collision on rapid consecutive clicks.
	for i := 1; i <= 99; i++ {
		if _, err := os.Stat(fullPath); os.IsNotExist(err) {
			break
		}
		filename = fmt.Sprintf("%s%s-%02d%s", backupFilePrefix, now.Format("20060102-150405"), i, backupFileSuffix)
		fullPath = filepath.Join(dir, filename)
	}

	tmpPath := fullPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		m.setError(err.Error())
		return BackupInfo{}, fmt.Errorf("Backup-Datei konnte nicht geschrieben werden: %w", err)
	}
	if err := os.Rename(tmpPath, fullPath); err != nil {
		_ = os.Remove(tmpPath)
		m.setError(err.Error())
		return BackupInfo{}, fmt.Errorf("Backup-Datei konnte nicht gespeichert werden: %w", err)
	}

	m.pruneLocked(dir, m.store.Snapshot().Backup.RetentionCount)

	info := BackupInfo{
		Filename:  filename,
		CreatedAt: now,
		SizeBytes: int64(len(data)),
	}

	m.mu.Lock()
	m.lastRun = now
	m.lastError = ""
	cb := m.onCreated
	m.mu.Unlock()

	log.Printf("[backup] Konfigurations-Snapshot erstellt: %s (%d Bytes, %s)", filename, len(data), reason)
	if cb != nil {
		cb(info, reason)
	}
	return info, nil
}

// List returns all valid backup snapshots in newest-first order.
func (m *BackupManager) List() ([]BackupInfo, error) {
	dir := m.ResolveDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []BackupInfo{}, nil
		}
		return nil, err
	}

	snaps := make([]BackupInfo, 0, len(entries))
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if !isSafeBackupFilename(name) {
			continue
		}
		fi, err := de.Info()
		if err != nil {
			continue
		}
		snaps = append(snaps, BackupInfo{
			Filename:  name,
			CreatedAt: fi.ModTime().UTC(),
			SizeBytes: fi.Size(),
		})
	}
	sort.Slice(snaps, func(i, j int) bool {
		if !snaps[i].CreatedAt.Equal(snaps[j].CreatedAt) {
			return snaps[i].CreatedAt.After(snaps[j].CreatedAt)
		}
		return snaps[i].Filename > snaps[j].Filename
	})
	return snaps, nil
}

// Read returns the raw JSON bytes of a specific stored backup snapshot.
func (m *BackupManager) Read(filename string) ([]byte, error) {
	if !isSafeBackupFilename(filename) {
		return nil, errors.New("ungültiger Backup-Dateiname")
	}
	return os.ReadFile(filepath.Join(m.ResolveDir(), filename))
}

// Restore creates a safety snapshot of the current config and then restores filename atomically.
func (m *BackupManager) Restore(filename string) error {
	if !isSafeBackupFilename(filename) {
		return errors.New("ungültiger Backup-Dateiname")
	}
	data, err := os.ReadFile(filepath.Join(m.ResolveDir(), filename))
	if err != nil {
		return fmt.Errorf("Backup %q konnte nicht gelesen werden: %w", filename, err)
	}

	// Safety snapshot before overwriting current configuration.
	_, _ = m.CreateNow("Vor Wiederherstellung von " + filename)

	if err := m.store.ImportJSON(data); err != nil {
		return err
	}
	log.Printf("[backup] Konfiguration aus Snapshot %s wiederhergestellt", filename)
	return nil
}

// Delete removes a specific backup snapshot from disk.
func (m *BackupManager) Delete(filename string) error {
	if !isSafeBackupFilename(filename) {
		return errors.New("ungültiger Backup-Dateiname")
	}
	if err := os.Remove(filepath.Join(m.ResolveDir(), filename)); err != nil {
		return err
	}
	return nil
}

// Status returns the complete backup configuration, state, and snapshot list for the UI.
func (m *BackupManager) Status() BackupStatus {
	snaps, _ := m.List()
	m.mu.RLock()
	lastRun := m.lastRun
	lastErr := m.lastError
	m.mu.RUnlock()

	if lastRun.IsZero() && len(snaps) > 0 {
		lastRun = snaps[0].CreatedAt
	}
	lastStr := ""
	if !lastRun.IsZero() {
		lastStr = lastRun.UTC().Format(time.RFC3339)
	}
	return BackupStatus{
		Config:     m.store.Snapshot().Backup,
		Dir:        m.ResolveDir(),
		LastBackup: lastStr,
		LastError:  lastErr,
		Snapshots:  snaps,
	}
}

func (m *BackupManager) setError(msg string) {
	m.mu.Lock()
	m.lastError = msg
	m.mu.Unlock()
}

func (m *BackupManager) pruneLocked(dir string, keep int) {
	if keep <= 0 {
		keep = 14
	}
	snaps, err := m.List()
	if err != nil || len(snaps) <= keep {
		return
	}
	for _, old := range snaps[keep:] {
		_ = os.Remove(filepath.Join(dir, old.Filename))
	}
}

func isSafeBackupFilename(name string) bool {
	if !strings.HasPrefix(name, backupFilePrefix) || !strings.HasSuffix(name, backupFileSuffix) {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return len(name) <= 100
}
