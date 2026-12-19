package applog

import (
	"fmt"
	"strings"
	"testing"
)

func TestBufferWriteFilterSanitizeAndRingOverflow(t *testing.T) {
	buf := New(5)

	// Write 6 lines so the oldest gets evicted by the ring buffer (capacity 5).
	_, _ = buf.Write([]byte("2026/12/08 11:00:00 [main] Erste alte Zeile\n"))
	_, _ = buf.Write([]byte("2026/12/08 11:00:01 [tls] Zertifikat erfolgreich geladen\n"))
	_, _ = buf.Write([]byte("2026/12/08 11:00:02 [proxy] Warnung: Backend langsam (timeout)\n"))
	_, _ = buf.Write([]byte("2026/12/08 11:00:03 [tls] Fehler beim Abruf mit Bearer super-secret-jwt und ?token=abc123\n"))
	_, _ = buf.Write([]byte("2026/12/08 11:00:04 [cluster] Heartbeat OK\n"))
	_, _ = buf.Write([]byte("2026/12/08 11:00:05 [dns] Upstream nicht erreichbar (password=geheim)\n"))

	entries, sum := buf.Recent(50, "all", "all", "")
	if sum.Total != 5 || len(entries) != 5 {
		t.Fatalf("expected 5 buffered entries, got total=%d len=%d", sum.Total, len(entries))
	}
	if sum.Errors != 2 || sum.Warnings != 1 || sum.Info != 2 {
		t.Fatalf("unexpected level summary: %+v", sum)
	}
	// Newest-first order
	if entries[0].Category != "dns" || entries[4].Category != "tls" {
		t.Fatalf("unexpected ordering: first=%+v last=%+v", entries[0], entries[4])
	}

	// Secret sanitization check
	exported := buf.ExportText("all", "all", "")
	for _, secret := range []string{"super-secret-jwt", "abc123", "geheim"} {
		if strings.Contains(exported, secret) {
			t.Fatalf("secret %q leaked into log export:\n%s", secret, exported)
		}
	}
	if !strings.Contains(exported, "Bearer ***") || !strings.Contains(exported, "token=***") || !strings.Contains(exported, "password=***") {
		t.Fatalf("expected masked secrets in export:\n%s", exported)
	}

	// Category & level filters
	tlsErrs, _ := buf.Recent(10, "error", "tls", "abruf")
	if len(tlsErrs) != 1 || tlsErrs[0].Category != "tls" || tlsErrs[0].Level != LevelError {
		t.Fatalf("unexpected filtered result: %+v", tlsErrs)
	}

	// Clear resets count & entries
	buf.Clear()
	after, sumAfter := buf.Recent(10, "all", "all", "")
	if len(after) != 0 || sumAfter.Total != 0 {
		t.Fatalf("expected empty buffer after Clear, got %d / %+v", len(after), sumAfter)
	}
	buf.Add(LevelInfo, "main", fmt.Sprintf("Fresh entry after clear"))
	if buf.Summary().Total != 1 {
		t.Fatalf("expected 1 entry after Add")
	}
}

func TestSanitizeExtendedSecrets(t *testing.T) {
	buf := New(20)
	buf.Add(LevelError, "mikrotik", `Authorization: Basic dXNlcjpzZWNyZXQ= failed on https://admin:pass123@192.168.88.1/rest`)
	buf.Add(LevelError, "notify", `Post "https://api.telegram.org/bot123456:AAH-SecretBotTok/sendMessage": dial tcp timeout`)
	buf.Add(LevelError, "notify", `Post "https://discord.com/api/webhooks/999999/discord-secret-tok": 500`)
	buf.Add(LevelWarn, "web", `GET /dns-query/a1b2c3d4e5f6g7h8 and /setup/0123456789abcdef0123456789abcdef`)
	buf.Add(LevelWarn, "cluster", `{"shared_secret": "multi word secret", "failover_token": "ftok999"}`)

	exported := buf.ExportText("all", "all", "")
	leaks := []string{
		"dXNlcjpzZWNyZXQ=",
		"pass123",
		"123456:AAH-SecretBotTok",
		"discord-secret-tok",
		"a1b2c3d4e5f6g7h8",
		"0123456789abcdef0123456789abcdef",
		"multi word secret",
		"ftok999",
	}
	for _, s := range leaks {
		if strings.Contains(exported, s) {
			t.Fatalf("secret %q leaked into sanitized log:\n%s", s, exported)
		}
	}
}
