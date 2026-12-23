package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

const (
	defaultAPIBase     = "https://api.github.com"
	maxAPIResponseSize = 1 * 1024 * 1024
	maxSumsSize        = 256 * 1024
	maxDebDownloadSize = 64 * 1024 * 1024
	triggerFileName    = ".update-requested"
	resultFileName     = ".update-result.json"
	lastVersionFile    = ".last-started-version"
	rollbackDirName     = "rollback"
	rollbackBinaryName  = "local-dns.prev"
	rollbackVersionFile = "local-dns.prev.version"
)

// Status describes the current update check and installation state for the Web UI.
type Status struct {
	Enabled            bool   `json:"enabled"`
	AutoInstall        bool   `json:"auto_install"`
	IncludePrereleases bool   `json:"include_prereleases"`
	AutoUpdatePeers    bool   `json:"auto_update_peers"`
	GitHubRepo         string `json:"github_repo"`
	CurrentVersion     string `json:"current_version"`
	LatestVersion      string `json:"latest_version,omitempty"`
	IsPrerelease       bool   `json:"is_prerelease,omitempty"`
	ReleaseURL         string `json:"release_url,omitempty"`
	ReleaseNotes       string `json:"release_notes,omitempty"`
	PublishedAt        string `json:"published_at,omitempty"`
	UpdateAvailable    bool   `json:"update_available"`
	CanSelfUpdate      bool   `json:"can_self_update"`
	HasRollback        bool   `json:"has_rollback"`
	RollbackVersion    string `json:"rollback_version,omitempty"`
	Arch               string `json:"arch"`
	DebAssetName       string `json:"deb_asset_name,omitempty"`
	HasSHA256Sums      bool   `json:"has_sha256sums"`
	LastChecked        string `json:"last_checked,omitempty"`
	LastError          string `json:"last_error,omitempty"`
	InstallPending     bool   `json:"install_pending"`
	InstallPhase       string `json:"install_phase,omitempty"`
	LastInstallAt      string `json:"last_install_at,omitempty"`
	LastInstallMsg     string `json:"last_install_msg,omitempty"`
	LastInstallErr     string `json:"last_install_err,omitempty"`
}

type updateRequestFile struct {
	Action         string `json:"action,omitempty"` // "" = install, "rollback" = restore local-dns.prev
	Version        string `json:"version"`
	Repo           string `json:"repo"`
	DebName        string `json:"deb_name"`
	DebAPIURL      string `json:"deb_api_url"`
	DebBrowserURL  string `json:"deb_browser_url"`
	SumsAPIURL     string `json:"sums_api_url"`
	SumsBrowserURL string `json:"sums_browser_url"`
	RequestedAt    string `json:"requested_at"`
}

type updateResultFile struct {
	Version     string `json:"version"`
	Success     bool   `json:"success"`
	Phase       string `json:"phase,omitempty"`
	Message     string `json:"message,omitempty"`
	Error       string `json:"error,omitempty"`
	CompletedAt string `json:"completed_at"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	HTMLURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	PublishedAt string    `json:"published_at"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	Assets      []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Manager periodically checks GitHub Releases and triggers hardened systemd updates.
type Manager struct {
	store          *config.Store
	currentVersion string
	notifier       *notify.Manager
	apiBase        string
	httpClient     *http.Client
	arch           string
	allowInsecure  bool // tests only (httptest local server)

	mu              sync.Mutex
	latest          *ghRelease
	debAsset        *ghAsset
	sumsAsset       *ghAsset
	lastChecked     time.Time
	lastError       string
	lastNotifiedTag string
	lastAutoTag     string
	wakeCh          chan struct{}
}

// New creates a GitHub Releases update manager.
func New(store *config.Store, currentVersion string, notifier *notify.Manager) *Manager {
	return &Manager{
		store:          store,
		currentVersion: strings.TrimPrefix(strings.TrimSpace(currentVersion), "v"),
		notifier:       notifier,
		apiBase:        defaultAPIBase,
		arch:           runtime.GOARCH,
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
		},
		wakeCh: make(chan struct{}, 1),
	}
}

// Start runs periodic background update checks until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		// Brief startup delay so DNS & networking are fully ready.
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}

		for {
			cfg := m.store.Snapshot().Update
			if cfg.Enabled && cfg.GitHubRepo != "" {
				_, _ = m.CheckNow(ctx)
			}

			hours := cfg.CheckIntervalHours
			if hours <= 0 {
				hours = 6
			}
			timer := time.NewTimer(time.Duration(hours) * time.Hour)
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

// NotifyConfigChanged wakes the background loop after update settings change.
func (m *Manager) NotifyConfigChanged() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func stateDirForConfig(cfg config.Config) string {
	cd := strings.TrimSpace(cfg.CacheDir)
	if cd == "" {
		return "."
	}
	cleaned := filepath.Clean(cd)
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	parent := filepath.Dir(cleaned)
	if parent == "" || parent == "." || parent == cleaned {
		return cleaned
	}
	return parent
}

// CanSelfUpdate reports whether this host supports systemd path-triggered .deb self-updates.
func CanSelfUpdate() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("INVOCATION_ID") == "" {
		return false
	}
	if _, err := os.Stat("/usr/bin/dpkg"); err != nil {
		return false
	}
	if _, err := os.Stat("/lib/systemd/system/local-dns-updater.path"); err == nil {
		return true
	}
	if _, err := os.Stat("/usr/lib/systemd/system/local-dns-updater.path"); err == nil {
		return true
	}
	return false
}

// CheckNow queries the configured GitHub repository for the latest release.
func (m *Manager) CheckNow(ctx context.Context) (Status, error) {
	snap := m.store.Snapshot()
	uc := snap.Update
	if uc.GitHubRepo == "" {
		err := errors.New("kein GitHub-Repository konfiguriert")
		m.mu.Lock()
		m.lastError = err.Error()
		m.lastChecked = time.Now().UTC()
		m.mu.Unlock()
		return m.Status(), err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(m.apiBase, "/"), uc.GitHubRepo)
	if uc.IncludePrereleases {
		endpoint = fmt.Sprintf("%s/repos/%s/releases?per_page=15", strings.TrimRight(m.apiBase, "/"), uc.GitHubRepo)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return m.Status(), err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "LocalDNS/"+m.currentVersion)
	if uc.GitHubToken != "" {
		req.Header.Set("Authorization", "Bearer "+uc.GitHubToken)
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		m.recordCheckErr(fmt.Errorf("GitHub-Abfrage fehlgeschlagen: %w", err))
		return m.Status(), err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseSize))
	if err != nil {
		m.recordCheckErr(err)
		return m.Status(), err
	}
	if resp.StatusCode == http.StatusNotFound {
		err = fmt.Errorf("kein GitHub-Release unter %s gefunden (oder privates Repo ohne Token)", uc.GitHubRepo)
		m.recordCheckErr(err)
		return m.Status(), err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err = fmt.Errorf("GitHub-API Fehler (HTTP %d)", resp.StatusCode)
		m.recordCheckErr(err)
		return m.Status(), err
	}

	var rel ghRelease
	if uc.IncludePrereleases {
		var list []ghRelease
		if err := json.Unmarshal(body, &list); err != nil {
			m.recordCheckErr(fmt.Errorf("GitHub-Antwort ungültig: %w", err))
			return m.Status(), err
		}
		found := false
		for _, item := range list {
			if item.Draft || item.TagName == "" {
				continue
			}
			rel = item
			found = true
			break
		}
		if !found {
			err = fmt.Errorf("kein veröffentlichtes GitHub-Release unter %s gefunden", uc.GitHubRepo)
			m.recordCheckErr(err)
			return m.Status(), err
		}
	} else {
		if err := json.Unmarshal(body, &rel); err != nil {
			m.recordCheckErr(fmt.Errorf("GitHub-Antwort ungültig: %w", err))
			return m.Status(), err
		}
	}
	if rel.TagName == "" {
		err = errors.New("GitHub-Release enthält kein tag_name")
		m.recordCheckErr(err)
		return m.Status(), err
	}

	deb, sums := selectReleaseAssets(rel.Assets, m.arch)

	m.mu.Lock()
	m.latest = &rel
	m.debAsset = deb
	m.sumsAsset = sums
	m.lastChecked = time.Now().UTC()
	m.lastError = ""
	newer := CompareVersions(rel.TagName, m.currentVersion) > 0
	shouldNotify := newer && uc.NotifyOnUpdate && m.lastNotifiedTag != rel.TagName
	if shouldNotify {
		m.lastNotifiedTag = rel.TagName
	}
	shouldAutoInstall := newer && uc.Enabled && uc.AutoInstall && deb != nil && sums != nil && m.lastAutoTag != rel.TagName && CanSelfUpdate()
	if shouldAutoInstall {
		m.lastAutoTag = rel.TagName
	}
	m.mu.Unlock()

	if shouldNotify && m.notifier != nil {
		m.notifier.NotifyAsync(notify.Message{
			Event: notify.EventUpdate,
			Level: notify.LevelInfo,
			Title: fmt.Sprintf("LocalDNS Update verfügbar: %s", rel.TagName),
			Body:  fmt.Sprintf("Aktuell installiert: v%s · Neu verfügbar: %s (%s)", m.currentVersion, rel.TagName, uc.GitHubRepo),
		})
	}
	if shouldAutoInstall {
		log.Printf("[updater] Neue Version %s erkannt (aktuell v%s) — stoße automatisches Update an...", rel.TagName, m.currentVersion)
		if _, ierr := m.RequestInstall(ctx); ierr != nil {
			log.Printf("[updater] Auto-Update-Trigger fehlgeschlagen: %v", ierr)
		}
	}

	return m.Status(), nil
}

func (m *Manager) recordCheckErr(err error) {
	m.mu.Lock()
	m.lastChecked = time.Now().UTC()
	m.lastError = err.Error()
	m.mu.Unlock()
}

// RequestInstall writes the trigger file watched by local-dns-updater.path so systemd
// performs the SHA256-verified .deb upgrade outside the unprivileged DNS process.
func (m *Manager) RequestInstall(ctx context.Context) (Status, error) {
	st := m.Status()
	if st.LatestVersion == "" {
		var err error
		st, err = m.CheckNow(ctx)
		if err != nil {
			return st, err
		}
	}
	if !st.UpdateAvailable {
		return st, fmt.Errorf("LocalDNS ist bereits aktuell (v%s)", m.currentVersion)
	}

	m.mu.Lock()
	rel := m.latest
	deb := m.debAsset
	sums := m.sumsAsset
	m.mu.Unlock()

	if rel == nil || deb == nil || sums == nil {
		return m.Status(), fmt.Errorf("im Release %s fehlen das passende .deb (%s) oder SHA256SUMS.txt", st.LatestVersion, m.arch)
	}

	snap := m.store.Snapshot()
	dir := stateDirForConfig(snap)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return m.Status(), fmt.Errorf("Update-Verzeichnis nicht beschreibbar: %w", err)
	}

	reqPayload := updateRequestFile{
		Version:        strings.TrimPrefix(rel.TagName, "v"),
		Repo:           snap.Update.GitHubRepo,
		DebName:        deb.Name,
		DebAPIURL:      deb.URL,
		DebBrowserURL:  deb.BrowserDownloadURL,
		SumsAPIURL:     sums.URL,
		SumsBrowserURL: sums.BrowserDownloadURL,
		RequestedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(reqPayload, "", "  ")
	if err != nil {
		return m.Status(), err
	}

	trigPath := filepath.Join(dir, triggerFileName)
	tmpPath := trigPath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return m.Status(), fmt.Errorf("Update-Trigger konnte nicht geschrieben werden: %w", err)
	}
	if err := os.Rename(tmpPath, trigPath); err != nil {
		_ = os.Remove(tmpPath)
		return m.Status(), err
	}

	log.Printf("[updater] Update auf v%s (%s) angefordert — warte auf local-dns-updater.service...", reqPayload.Version, reqPayload.DebName)
	return m.Status(), nil
}

// RequestRollback writes a rollback trigger file so systemd restores rollback/local-dns.prev cleanly.
func (m *Manager) RequestRollback(ctx context.Context) (Status, error) {
	_ = ctx
	snap := m.store.Snapshot()
	dir := stateDirForConfig(snap)
	backupPath := filepath.Join(dir, rollbackDirName, rollbackBinaryName)
	if _, err := os.Stat(backupPath); err != nil {
		return m.Status(), errors.New("keine Rollback-Sicherung (rollback/local-dns.prev) vorhanden")
	}
	prevVer := ""
	if rawVer, err := os.ReadFile(filepath.Join(dir, rollbackDirName, rollbackVersionFile)); err == nil {
		prevVer = strings.TrimSpace(string(rawVer))
	}
	reqPayload := updateRequestFile{
		Action:      "rollback",
		Version:     prevVer,
		Repo:        snap.Update.GitHubRepo,
		RequestedAt: time.Now().UTC().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(reqPayload, "", "  ")
	if err != nil {
		return m.Status(), err
	}
	trigPath := filepath.Join(dir, triggerFileName)
	tmpPath := trigPath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return m.Status(), fmt.Errorf("Rollback-Trigger konnte nicht geschrieben werden: %w", err)
	}
	if err := os.Rename(tmpPath, trigPath); err != nil {
		_ = os.Remove(tmpPath)
		return m.Status(), fmt.Errorf("Rollback-Trigger konnte nicht aktiviert werden: %w", err)
	}
	writeUpdateResult(filepath.Join(dir, resultFileName), updateResultFile{
		Version:     prevVer,
		Phase:       "rollback_requested",
		Message:     "1-Klick-Rollback angefordert — stelle vorherige Binary wieder her...",
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
	})
	return m.Status(), nil
}

// Status returns the combined live release state and last systemd updater result.
func (m *Manager) Status() Status {
	snap := m.store.Snapshot()
	dir := stateDirForConfig(snap)

	m.mu.Lock()
	st := Status{
		Enabled:            snap.Update.Enabled,
		AutoInstall:        snap.Update.AutoInstall,
		IncludePrereleases: snap.Update.IncludePrereleases,
		AutoUpdatePeers:    snap.Update.AutoUpdatePeers,
		GitHubRepo:         snap.Update.GitHubRepo,
		CurrentVersion:     "v" + m.currentVersion,
		CanSelfUpdate:      CanSelfUpdate(),
		Arch:               m.arch,
		LastError:          m.lastError,
	}
	if !m.lastChecked.IsZero() {
		st.LastChecked = m.lastChecked.Format(time.RFC3339)
	}
	if m.latest != nil {
		st.LatestVersion = m.latest.TagName
		st.IsPrerelease = m.latest.Prerelease
		st.ReleaseURL = m.latest.HTMLURL
		st.ReleaseNotes = strings.TrimSpace(m.latest.Body)
		st.PublishedAt = m.latest.PublishedAt
		st.UpdateAvailable = CompareVersions(m.latest.TagName, m.currentVersion) > 0
	}
	if m.debAsset != nil {
		st.DebAssetName = m.debAsset.Name
	}
	st.HasSHA256Sums = m.sumsAsset != nil
	m.mu.Unlock()

	if _, err := os.Stat(filepath.Join(dir, rollbackDirName, rollbackBinaryName)); err == nil {
		st.HasRollback = true
		if rawVer, rerr := os.ReadFile(filepath.Join(dir, rollbackDirName, rollbackVersionFile)); rerr == nil {
			st.RollbackVersion = strings.TrimSpace(string(rawVer))
		}
	}
	if _, err := os.Stat(filepath.Join(dir, triggerFileName)); err == nil {
		st.InstallPending = true
	}
	if raw, err := os.ReadFile(filepath.Join(dir, resultFileName)); err == nil {
		var res updateResultFile
		if json.Unmarshal(raw, &res) == nil {
			st.InstallPhase = res.Phase
			st.LastInstallAt = res.CompletedAt
			st.LastInstallMsg = res.Message
			st.LastInstallErr = res.Error
		}
	}
	return st
}

// CheckPostUpdatePeerCascade records the current binary version in the state directory and
// returns true if this startup represents an upgrade from a previous version and AutoUpdatePeers is enabled.
func (m *Manager) CheckPostUpdatePeerCascade() bool {
	snap := m.store.Snapshot()
	dir := stateDirForConfig(snap)
	_ = os.MkdirAll(dir, 0o750)
	markerPath := filepath.Join(dir, lastVersionFile)
	prevRaw, _ := os.ReadFile(markerPath)
	prev := strings.TrimSpace(string(prevRaw))
	_ = os.WriteFile(markerPath, []byte(m.currentVersion+"\n"), 0o640)
	if prev == "" || CompareVersions(m.currentVersion, prev) <= 0 {
		return false
	}
	return snap.Update.AutoUpdatePeers && snap.Cluster.Role == config.ClusterRolePrimary
}

func selectReleaseAssets(assets []ghAsset, arch string) (deb *ghAsset, sums *ghAsset) {
	wantSuffix := "_" + arch + ".deb"
	for i := range assets {
		a := assets[i]
		name := strings.TrimSpace(a.Name)
		if strings.EqualFold(name, "SHA256SUMS.txt") {
			cp := a
			sums = &cp
		} else if strings.HasPrefix(name, "local-dns_") && strings.HasSuffix(name, wantSuffix) {
			cp := a
			deb = &cp
		}
	}
	return deb, sums
}

// CompareVersions compares two semver strings (with optional leading "v").
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareVersions(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func parseSemver(raw string) [3]int {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 {
			out[i] = n
		}
	}
	return out
}

// RunPendingUpdate executes a queued .deb update from <stateDir>/.update-requested.
// Invoked by the hardened root-owned local-dns-updater.service via `local-dns -run-update`.
func RunPendingUpdate(ctx context.Context, cfg config.Config, currentVersion string) error {
	return runPendingUpdateWithHooksAndRollback(ctx, cfg, currentVersion, false, func(debPath string) error {
		cmd := exec.CommandContext(ctx, "/usr/bin/dpkg", "-i", debPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("dpkg -i fehlgeschlagen: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}, func() error {
		deadline := time.Now().Add(15 * time.Second)
		for {
			if err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "local-dns").Run(); err == nil {
				return nil
			}
			if time.Now().After(deadline) {
				return errors.New("local-dns Dienst wurde nach dem Update nicht rechtzeitig aktiv")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1 * time.Second):
			}
		}
	}, func(backupPath, targetPath string) error {
		if err := copyFile(backupPath, targetPath, 0o755); err != nil {
			return err
		}
		return exec.CommandContext(ctx, "systemctl", "restart", "local-dns").Run()
	})
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".rollback.tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func runPendingUpdateWithHooks(
	ctx context.Context,
	cfg config.Config,
	currentVersion string,
	allowLocalHTTP bool,
	installDeb func(debPath string) error,
) error {
	return runPendingUpdateWithHooksAndRollback(ctx, cfg, currentVersion, allowLocalHTTP, installDeb, nil, nil)
}

func runPendingUpdateWithHooksAndRollback(
	ctx context.Context,
	cfg config.Config,
	currentVersion string,
	allowLocalHTTP bool,
	installDeb func(debPath string) error,
	verifyHealthy func() error,
	restoreBackup func(backupPath, targetPath string) error,
) error {
	dir := stateDirForConfig(cfg)
	trigPath := filepath.Join(dir, triggerFileName)
	resPath := filepath.Join(dir, resultFileName)

	raw, err := os.ReadFile(trigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	// Always consume the trigger file so a broken release never causes an endless restart loop.
	defer func() { _ = os.Remove(trigPath) }()

	var req updateRequestFile
	if err := json.Unmarshal(raw, &req); err != nil {
		writeUpdateResult(resPath, updateResultFile{
			Success:     false,
			Phase:       "error",
			Error:       "Ungültige Update-Anfrage: " + err.Error(),
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}

	if req.Action == "rollback" {
		rollbackDir := filepath.Join(dir, rollbackDirName)
		backupPath := filepath.Join(rollbackDir, rollbackBinaryName)
		exePath, _ := os.Executable()
		if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil && resolved != "" {
			exePath = resolved
		}
		if _, serr := os.Stat(backupPath); serr != nil {
			err := errors.New("keine Rollback-Binary vorhanden")
			writeUpdateResult(resPath, updateResultFile{
				Success:     false,
				Phase:       "error",
				Error:       err.Error(),
				CompletedAt: time.Now().UTC().Format(time.RFC3339),
			})
			return err
		}
		if restoreBackup == nil {
			err := errors.New("Rollback-Funktion nicht verfügbar")
			writeUpdateResult(resPath, updateResultFile{
				Success:     false,
				Phase:       "error",
				Error:       err.Error(),
				CompletedAt: time.Now().UTC().Format(time.RFC3339),
			})
			return err
		}
		if err := restoreBackup(backupPath, exePath); err != nil {
			writeUpdateResult(resPath, updateResultFile{
				Success:     false,
				Phase:       "error",
				Error:       "Rollback fehlgeschlagen: " + err.Error(),
				CompletedAt: time.Now().UTC().Format(time.RFC3339),
			})
			return err
		}
		msg := "Rollback erfolgreich durchgeführt"
		if req.Version != "" {
			msg = fmt.Sprintf("Rollback auf %s erfolgreich durchgeführt", req.Version)
		}
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     true,
			Phase:       "rolled_back",
			Message:     msg,
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return nil
	}

	if CompareVersions(req.Version, currentVersion) <= 0 {
		msg := fmt.Sprintf("Version v%s ist bereits installiert", currentVersion)
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     true,
			Phase:       "done",
			Message:     msg,
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return nil
	}

	token := strings.TrimSpace(cfg.Update.GitHubToken)
	client := buildVerifiedDownloadClient(allowLocalHTTP)

	sumsURL := pickAssetURL(req.SumsAPIURL, req.SumsBrowserURL, token)
	debURL := pickAssetURL(req.DebAPIURL, req.DebBrowserURL, token)

	writeUpdateResult(resPath, updateResultFile{
		Version:     req.Version,
		Phase:       "downloading_sums",
		Message:     "Lade SHA256SUMS.txt herunter...",
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
	})
	sumsBytes, err := downloadAssetBytes(ctx, client, sumsURL, token, currentVersion, maxSumsSize, allowLocalHTTP)
	if err != nil {
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     false,
			Phase:       "error",
			Error:       "SHA256SUMS.txt Download fehlgeschlagen: " + err.Error(),
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}
	expectedHash, ok := findSHA256ForFile(string(sumsBytes), req.DebName)
	if !ok {
		err = fmt.Errorf("keine SHA256-Prüfsumme für %q in SHA256SUMS.txt gefunden", req.DebName)
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     false,
			Phase:       "error",
			Error:       err.Error(),
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}

	tmpDir, err := os.MkdirTemp("", "localdns-update-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	writeUpdateResult(resPath, updateResultFile{
		Version:     req.Version,
		Phase:       "downloading_deb",
		Message:     fmt.Sprintf("Lade Paket %s herunter...", req.DebName),
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
	})
	debPath := filepath.Join(tmpDir, filepath.Base(req.DebName))
	gotHash, err := downloadAssetToFile(ctx, client, debURL, token, currentVersion, debPath, maxDebDownloadSize, allowLocalHTTP)
	if err != nil {
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     false,
			Phase:       "error",
			Error:       ".deb Download fehlgeschlagen: " + err.Error(),
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}

	writeUpdateResult(resPath, updateResultFile{
		Version:     req.Version,
		Phase:       "verifying_sha256",
		Message:     "Prüfe SHA256-Signatur...",
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(gotHash)), []byte(strings.ToLower(expectedHash))) != 1 {
		err = fmt.Errorf("SHA256-Prüfung fehlgeschlagen für %s (erwartet %s, erhalten %s)", req.DebName, expectedHash, gotHash)
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     false,
			Phase:       "error",
			Error:       err.Error(),
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}

	// Backup current binary for automatic rollback if install or post-restart healthcheck fails.
	rollbackDir := filepath.Join(dir, rollbackDirName)
	backupPath := filepath.Join(rollbackDir, rollbackBinaryName)
	exePath, _ := os.Executable()
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil && resolved != "" {
		exePath = resolved
	}
	hasBackup := false
	if exePath != "" {
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Phase:       "backing_up",
			Message:     "Sichere vorherige Binary für Rollback...",
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		if mkErr := os.MkdirAll(rollbackDir, 0o750); mkErr == nil {
			if cpErr := copyFile(exePath, backupPath, 0o755); cpErr == nil {
				hasBackup = true
				_ = os.WriteFile(filepath.Join(rollbackDir, rollbackVersionFile), []byte("v"+currentVersion+"\n"), 0o600)
			}
		}
	}

	writeUpdateResult(resPath, updateResultFile{
		Version:     req.Version,
		Phase:       "installing",
		Message:     fmt.Sprintf("Installiere v%s & starte Dienst neu...", req.Version),
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err := installDeb(debPath); err != nil {
		if hasBackup && restoreBackup != nil {
			if rerr := restoreBackup(backupPath, exePath); rerr == nil {
				writeUpdateResult(resPath, updateResultFile{
					Version:     req.Version,
					Success:     false,
					Phase:       "rolled_back",
					Error:       fmt.Sprintf("Update fehlgeschlagen (automatisch auf vorherige Version zurückgerollt): %v", err),
					CompletedAt: time.Now().UTC().Format(time.RFC3339),
				})
				return err
			}
		}
		writeUpdateResult(resPath, updateResultFile{
			Version:     req.Version,
			Success:     false,
			Phase:       "error",
			Error:       err.Error(),
			CompletedAt: time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}

	if verifyHealthy != nil {
		if herr := verifyHealthy(); herr != nil {
			if hasBackup && restoreBackup != nil {
				_ = restoreBackup(backupPath, exePath)
			}
			writeUpdateResult(resPath, updateResultFile{
				Version:     req.Version,
				Success:     false,
				Phase:       "rolled_back",
				Error:       fmt.Sprintf("Healthcheck nach Update fehlgeschlagen — automatischer Rollback ausgeführt: %v", herr),
				CompletedAt: time.Now().UTC().Format(time.RFC3339),
			})
			return herr
		}
	}

	writeUpdateResult(resPath, updateResultFile{
		Version:     req.Version,
		Success:     true,
		Phase:       "done",
		Message:     fmt.Sprintf("Erfolgreich auf v%s aktualisiert (SHA256 verifiziert)", req.Version),
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
	})
	return nil
}

func pickAssetURL(apiURL, browserURL, token string) string {
	// Private repos require the GitHub API asset endpoint with Accept: application/octet-stream + Bearer token.
	if token != "" && strings.TrimSpace(apiURL) != "" {
		return strings.TrimSpace(apiURL)
	}
	if strings.TrimSpace(browserURL) != "" {
		return strings.TrimSpace(browserURL)
	}
	return strings.TrimSpace(apiURL)
}

func isAllowedGitHubURL(raw string, allowLocalHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("ungültige Download-URL %q", raw)
	}
	host := strings.ToLower(u.Hostname())
	if allowLocalHTTP && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("unsicheres Schema %q (nur https:// erlaubt)", u.Scheme)
	}
	if host == "github.com" || host == "api.github.com" || host == "objects.githubusercontent.com" ||
		host == "release-assets.githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com") {
		return nil
	}
	return fmt.Errorf("Download-Host %q ist nicht erlaubt (nur offizielle GitHub-Hosts)", host)
}

func buildVerifiedDownloadClient(allowLocalHTTP bool) *http.Client {
	return &http.Client{
		Timeout: 120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("zu viele Weiterleitungen beim Download")
			}
			if err := isAllowedGitHubURL(req.URL.String(), allowLocalHTTP); err != nil {
				return err
			}
			// Never leak the GitHub Bearer token to redirected CDN/S3 download hosts.
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

func newAssetRequest(ctx context.Context, targetURL, token, currentVersion string, allowLocalHTTP bool) (*http.Request, error) {
	if err := isAllowedGitHubURL(targetURL, allowLocalHTTP); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LocalDNS/"+currentVersion)
	req.Header.Set("Accept", "application/octet-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func downloadAssetBytes(ctx context.Context, client *http.Client, targetURL, token, currentVersion string, limit int64, allowLocalHTTP bool) ([]byte, error) {
	req, err := newAssetRequest(ctx, targetURL, token, currentVersion, allowLocalHTTP)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d beim Laden von %s", resp.StatusCode, targetURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func downloadAssetToFile(ctx context.Context, client *http.Client, targetURL, token, currentVersion, destPath string, limit int64, allowLocalHTTP bool) (string, error) {
	req, err := newAssetRequest(ctx, targetURL, token, currentVersion, allowLocalHTTP)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d beim Laden von %s", resp.StatusCode, targetURL)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", fmt.Errorf("Datei überschreitet maximale Größe von %d Bytes", limit)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func findSHA256ForFile(sumsText, filename string) (string, bool) {
	want := filepath.Base(strings.TrimSpace(filename))
	for _, line := range strings.Split(sumsText, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if len(digest) == 64 && filepath.Base(name) == want {
			return digest, true
		}
	}
	return "", false
}

func writeUpdateResult(path string, res updateResultFile) {
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, raw, 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}
