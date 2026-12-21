package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local-dns/internal/config"
)

func TestCompareVersions(t *testing.T) {
	if CompareVersions("v1.32.0", "1.31.2") != 1 {
		t.Fatal("expected v1.32.0 > 1.31.2")
	}
	if CompareVersions("1.32.0", "v1.32.0") != 0 {
		t.Fatal("expected 1.32.0 == v1.32.0")
	}
	if CompareVersions("v1.9.0", "v1.10.0") != -1 {
		t.Fatal("expected v1.9.0 < v1.10.0")
	}
}

func TestStateDirForRelativeCacheDir(t *testing.T) {
	base := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(base); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	got := stateDirForConfig(config.Config{CacheDir: "cache"})
	absBase, _ := filepath.Abs(base)
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(absBase)) {
		t.Fatalf("stateDirForConfig(\"cache\") = %q, want %q", got, absBase)
	}
}

func TestCheckRequestAndVerifiedInstall(t *testing.T) {
	debPayload := []byte("fake-deb-binary-content-v1.33.0")
	sumBytes := sha256.Sum256(debPayload)
	debHash := hex.EncodeToString(sumBytes[:])
	sumsText := fmt.Sprintf("%s  local-dns_1.33.0_amd64.deb\n", debHash)

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Niemand2006/local-dns/releases/latest":
			_, _ = fmt.Fprintf(w, `{
				"tag_name": "v1.33.0",
				"html_url": "https://github.com/Niemand2006/local-dns/releases/tag/v1.33.0",
				"body": "Bugfixes & Features",
				"published_at": "2026-12-19T00:00:00Z",
				"assets": [
					{"name":"local-dns_1.33.0_amd64.deb","url":"%s/assets/1","browser_download_url":"%s/dl/deb"},
					{"name":"SHA256SUMS.txt","url":"%s/assets/2","browser_download_url":"%s/dl/sums"}
				]
			}`, srvURL, srvURL, srvURL, srvURL)
		case "/dl/deb", "/assets/1":
			_, _ = w.Write(debPayload)
		case "/dl/sums", "/assets/2":
			_, _ = w.Write([]byte(sumsText))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	tmp := t.TempDir()
	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.CacheDir = filepath.Join(tmp, "cache")
		c.Update = config.UpdateConfig{
			Enabled:    true,
			GitHubRepo: "Niemand2006/local-dns",
		}
		return nil
	})

	mgr := New(store, "1.32.0", nil)
	mgr.apiBase = srv.URL
	mgr.arch = "amd64"

	st, err := mgr.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("CheckNow: %v", err)
	}
	if !st.UpdateAvailable || st.LatestVersion != "v1.33.0" || !st.HasSHA256Sums || st.DebAssetName != "local-dns_1.33.0_amd64.deb" {
		t.Fatalf("unexpected check status: %+v", st)
	}

	stReq, err := mgr.RequestInstall(context.Background())
	if err != nil || !stReq.InstallPending {
		t.Fatalf("RequestInstall failed: err=%v st=%+v", err, stReq)
	}

	var installedPath string
	if err := runPendingUpdateWithHooks(context.Background(), store.Snapshot(), "1.32.0", true, func(p string) error {
		data, rerr := os.ReadFile(p)
		if rerr != nil || string(data) != string(debPayload) {
			return fmt.Errorf("unexpected deb content")
		}
		installedPath = p
		return nil
	}); err != nil {
		t.Fatalf("runPendingUpdateWithHooks failed: %v", err)
	}
	if installedPath == "" {
		t.Fatal("expected installDeb hook to be called")
	}

	stAfter := mgr.Status()
	if stAfter.InstallPending || !strings.Contains(stAfter.LastInstallMsg, "v1.33.0") || stAfter.LastInstallErr != "" {
		t.Fatalf("unexpected post-install status: %+v", stAfter)
	}

	// Verify SHA256 mismatch is strictly rejected before installDeb is called!
	sumsText = "0000000000000000000000000000000000000000000000000000000000000000  local-dns_1.33.0_amd64.deb\n"
	if _, err := mgr.RequestInstall(context.Background()); err != nil {
		t.Fatalf("RequestInstall #2: %v", err)
	}
	called := false
	err = runPendingUpdateWithHooks(context.Background(), store.Snapshot(), "1.32.0", true, func(string) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatalf("expected SHA256 mismatch error without calling installDeb, got err=%v called=%v", err, called)
	}
}
