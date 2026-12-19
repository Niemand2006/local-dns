package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"local-dns/internal/config"
)

func TestNtfyAndDiscordAndWebhookDispatch(t *testing.T) {
	// 1. ntfy test
	var gotTitle, gotBody, gotAuth string
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTitle = r.Header.Get("Title")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Notify = config.NotifyConfig{
			Enabled:       true,
			Provider:      "ntfy",
			NtfyURL:       ntfySrv.URL + "/localdns",
			NtfyToken:     "tk_123",
			OnBackendDown: true,
			OnBackendUp:   true,
			OnTLSEvent:    true,
		}
		return nil
	})

	mgr := New(store)
	mgr.httpClient = ntfySrv.Client()
	if err := mgr.SendTest(context.Background()); err != nil {
		t.Fatalf("ntfy SendTest failed: %v", err)
	}
	if gotTitle != "LocalDNS Test-Benachrichtigung" || gotAuth != "Bearer tk_123" || gotBody == "" {
		t.Fatalf("unexpected ntfy request: title=%q auth=%q body=%q", gotTitle, gotAuth, gotBody)
	}

	// 2. Discord embed test
	var discordEmbeds int
	discSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Embeds []map[string]any `json:"embeds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		discordEmbeds = len(payload.Embeds)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer discSrv.Close()

	_ = store.Update(func(c *config.Config) error {
		c.Notify.Provider = "discord"
		c.Notify.DiscordWebhook = discSrv.URL
		return nil
	})
	mgr.httpClient = discSrv.Client()
	if err := mgr.SendTest(context.Background()); err != nil {
		t.Fatalf("discord SendTest failed: %v", err)
	}
	if discordEmbeds != 1 {
		t.Fatalf("expected 1 discord embed, got %d", discordEmbeds)
	}
	if len(mgr.History()) != 2 {
		t.Fatalf("expected 2 history items, got %d", len(mgr.History()))
	}
}
