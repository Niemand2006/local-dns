package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
)

const (
	EventBackendDown  = "backend_down"
	EventBackendUp    = "backend_up"
	EventTLSRenewed   = "tls_renewed"
	EventTLSError     = "tls_error"
	EventDNSRebinding = "dns_rebinding"
	EventSyncError    = "sync_error"
	EventNewDevice    = "new_device"
	EventAnomaly         = "anomaly"
	EventThreat          = "threat"
	EventBudgetExhausted = "budget_exhausted"
	EventWeeklyReport    = "weekly_report"
	EventBackup       = "backup"
	EventUpdate       = "update"
	EventTest         = "test"

	LevelInfo    = "info"
	LevelSuccess = "success"
	LevelWarning = "warning"
	LevelError   = "error"

	historyCap = 30
)

// Message describes a push notification event.
type Message struct {
	Event   string `json:"event"`
	Level   string `json:"level"`
	Title   string `json:"title"`
	Body    string `json:"body"`
}

// DeliveryRecord tracks a sent (or failed) notification for display in the UI.
type DeliveryRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Provider  string    `json:"provider"`
	Event     string    `json:"event"`
	Level     string    `json:"level"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Success   bool      `json:"success"`
	Error     string    `json:"error,omitempty"`
}

// Manager dispatches push notifications to ntfy, Telegram, Discord, or custom webhooks.
type Manager struct {
	store      *config.Store
	httpClient *http.Client

	mu        sync.RWMutex
	history   []DeliveryRecord
	cooldowns map[string]time.Time
}

// New creates a new thread-safe notification manager.
func New(store *config.Store) *Manager {
	return &Manager{
		store:      store,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		history:    make([]DeliveryRecord, 0, historyCap),
		cooldowns:  make(map[string]time.Time),
	}
}

// NotifyRateLimited sends msg asynchronously at most once per cooldown window for the given dedup key.
func (m *Manager) NotifyRateLimited(key string, cooldown time.Duration, msg Message) {
	if m == nil {
		return
	}
	if cooldown > 0 && key != "" {
		now := time.Now()
		m.mu.Lock()
		if last, ok := m.cooldowns[key]; ok && now.Sub(last) < cooldown {
			m.mu.Unlock()
			return
		}
		if len(m.cooldowns) >= 512 {
			for k, t := range m.cooldowns {
				if now.Sub(t) >= cooldown {
					delete(m.cooldowns, k)
				}
			}
			if len(m.cooldowns) >= 512 {
				m.cooldowns = make(map[string]time.Time)
			}
		}
		m.cooldowns[key] = now
		m.mu.Unlock()
	}
	m.NotifyAsync(msg)
}

// NotifyAsync sends a notification in a background goroutine if enabled and matching event filters.
func (m *Manager) NotifyAsync(msg Message) {
	if m == nil {
		return
	}
	cfg := m.store.Snapshot().Notify
	if !cfg.Enabled || !shouldDispatch(cfg, msg.Event) {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if err := m.dispatch(ctx, cfg, msg); err != nil {
			log.Printf("[notify] Versand über %s fehlgeschlagen (%s): %v", cfg.Provider, msg.Title, err)
		}
	}()
}

// SendTest sends an immediate test notification using the currently stored configuration.
func (m *Manager) SendTest(ctx context.Context) error {
	cfg := m.store.Snapshot().Notify
	if err := config.ValidateNotifyConfig(&cfg); err != nil {
		return err
	}
	if !cfg.Enabled {
		// Still allow testing if provider settings are filled in — validate as if enabled.
		tmp := cfg
		tmp.Enabled = true
		if err := config.ValidateNotifyConfig(&tmp); err != nil {
			return err
		}
	}

	msg := Message{
		Event: EventTest,
		Level: LevelSuccess,
		Title: "LocalDNS Test-Benachrichtigung",
		Body:  fmt.Sprintf("Push-Benachrichtigungen über %s funktionieren einwandfrei!", strings.ToUpper(cfg.Provider)),
	}
	return m.dispatch(ctx, cfg, msg)
}

// History returns recent delivery records (newest first).
func (m *Manager) History() []DeliveryRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DeliveryRecord, len(m.history))
	for i := range m.history {
		out[i] = m.history[len(m.history)-1-i]
	}
	return out
}

func shouldDispatch(cfg config.NotifyConfig, event string) bool {
	switch event {
	case EventBackendDown:
		return cfg.OnBackendDown
	case EventBackendUp:
		return cfg.OnBackendUp
	case EventTLSRenewed, EventTLSError:
		return cfg.OnTLSEvent
	case EventDNSRebinding:
		return cfg.OnDNSRebinding
	case EventSyncError:
		return cfg.OnSyncError
	case EventNewDevice:
		return cfg.OnNewDevice
	case EventAnomaly:
		return cfg.OnAnomaly
	case EventThreat:
		return cfg.OnThreatDetected
	case EventWeeklyReport:
		return cfg.WeeklyReportEnabled
	default:
		return true
	}
}

func (m *Manager) dispatch(ctx context.Context, cfg config.NotifyConfig, msg Message) error {
	var err error
	switch cfg.Provider {
	case "ntfy":
		err = m.sendNtfy(ctx, cfg, msg)
	case "telegram":
		err = m.sendTelegram(ctx, cfg, msg)
	case "discord":
		err = m.sendDiscord(ctx, cfg, msg)
	case "webhook":
		err = m.sendWebhook(ctx, cfg, msg)
	default:
		err = fmt.Errorf("unbekannter Benachrichtigungs-Anbieter %q", cfg.Provider)
	}

	rec := DeliveryRecord{
		Timestamp: time.Now().UTC(),
		Provider:  cfg.Provider,
		Event:     msg.Event,
		Level:     msg.Level,
		Title:     msg.Title,
		Body:      msg.Body,
		Success:   err == nil,
	}
	if err != nil {
		rec.Error = err.Error()
	}

	m.mu.Lock()
	if len(m.history) >= historyCap {
		copy(m.history, m.history[1:])
		m.history[len(m.history)-1] = rec
	} else {
		m.history = append(m.history, rec)
	}
	m.mu.Unlock()

	return err
}

func (m *Manager) sendNtfy(ctx context.Context, cfg config.NotifyConfig, msg Message) error {
	if cfg.NtfyURL == "" {
		return errors.New("ntfy URL fehlt")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.NtfyURL, strings.NewReader(msg.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", sanitizeHeader(msg.Title))
	req.Header.Set("Priority", ntfyPriority(msg.Level))
	req.Header.Set("Tags", ntfyTags(msg.Level))
	if cfg.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.NtfyToken)
	}

	return m.doExpectOK(req, "ntfy")
}

func (m *Manager) sendTelegram(ctx context.Context, cfg config.NotifyConfig, msg Message) error {
	if cfg.TelegramBotToken == "" || cfg.TelegramChatID == "" {
		return errors.New("Telegram Bot-Token oder Chat-ID fehlt")
	}
	icon := levelEmoji(msg.Level)
	text := fmt.Sprintf("%s <b>%s</b>\n%s", icon, html.EscapeString(msg.Title), html.EscapeString(msg.Body))

	payload, _ := json.Marshal(map[string]any{
		"chat_id":    cfg.TelegramChatID,
		"text":       text,
		"parse_mode": "HTML",
	})
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", cfg.TelegramBotToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return m.doExpectOK(req, "Telegram")
}

func (m *Manager) sendDiscord(ctx context.Context, cfg config.NotifyConfig, msg Message) error {
	if cfg.DiscordWebhook == "" {
		return errors.New("Discord Webhook-URL fehlt")
	}
	payload, _ := json.Marshal(map[string]any{
		"embeds": []map[string]any{
			{
				"title":       msg.Title,
				"description": msg.Body,
				"color":       discordColor(msg.Level),
				"timestamp":   time.Now().UTC().Format(time.RFC3339),
				"footer":      map[string]string{"text": "LocalDNS"},
			},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.DiscordWebhook, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return m.doExpectOK(req, "Discord")
}

func (m *Manager) sendWebhook(ctx context.Context, cfg config.NotifyConfig, msg Message) error {
	if cfg.WebhookURL == "" {
		return errors.New("Webhook-URL fehlt")
	}
	payload, _ := json.Marshal(map[string]any{
		"event":     msg.Event,
		"level":     msg.Level,
		"title":     msg.Title,
		"message":   msg.Body,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.WebhookToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.WebhookToken)
	}
	return m.doExpectOK(req, "Webhook")
}

func (m *Manager) doExpectOK(req *http.Request, label string) error {
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s Fehler: %w", label, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%s HTTP %d: %s", label, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func ntfyPriority(level string) string {
	switch level {
	case LevelError:
		return "high"
	case LevelWarning:
		return "default"
	default:
		return "default"
	}
}

func ntfyTags(level string) string {
	switch level {
	case LevelError:
		return "rotating_light"
	case LevelSuccess:
		return "white_check_mark"
	case LevelWarning:
		return "warning"
	default:
		return "shield"
	}
}

func discordColor(level string) int {
	switch level {
	case LevelError:
		return 0xF43F5E // coral red
	case LevelSuccess:
		return 0x10B981 // emerald
	case LevelWarning:
		return 0xF59E0B // amber
	default:
		return 0x38BDF8 // cyan
	}
}

func levelEmoji(level string) string {
	switch level {
	case LevelError:
		return "🚨"
	case LevelSuccess:
		return "✅"
	case LevelWarning:
		return "⚠️"
	default:
		return "ℹ️"
	}
}
