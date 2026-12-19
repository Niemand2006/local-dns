package dyndns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

const (
	dyndnsHTTPTimeout  = 15 * time.Second
	dyndnsHistoryLimit = 20
)

var (
	ipv4EchoURLs = []string{"https://api4.ipify.org", "https://ipv4.icanhazip.com"}
	ipv6EchoURLs = []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com"}
)

// UpdateRecord records a single DynDNS update execution for the UI history table.
type UpdateRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Provider  string    `json:"provider"`
	Domain    string    `json:"domain"`
	IPv4      string    `json:"ipv4,omitempty"`
	IPv6      string    `json:"ipv6,omitempty"`
	Success   bool      `json:"success"`
	Message   string    `json:"message"`
}

// Updater periodically checks the host's public IPv4/IPv6 address and updates the configured DynDNS provider.
type Updater struct {
	store    *config.Store
	notifier *notify.Manager
	client   *http.Client

	opMu    sync.Mutex
	mu      sync.RWMutex
	history []UpdateRecord

	// Overridable endpoints for unit tests.
	ipv4DetectFn     func(ctx context.Context) (string, error)
	ipv6DetectFn     func(ctx context.Context) (string, error)
	ipv64BaseURL     string
	duckDNSBaseURL   string
	hetznerBaseURL   string
	cloudflareBaseURL string
}

// New creates a new DynDNS updater backed by store.
func New(store *config.Store, notifier *notify.Manager) *Updater {
	u := &Updater{
		store:             store,
		notifier:          notifier,
		client:            &http.Client{Timeout: dyndnsHTTPTimeout},
		history:           make([]UpdateRecord, 0, dyndnsHistoryLimit),
		ipv64BaseURL:      "https://ipv64.net/nic/update",
		duckDNSBaseURL:    "https://www.duckdns.org/update",
		hetznerBaseURL:    "https://api.hetzner.cloud/v1",
		cloudflareBaseURL: "https://api.cloudflare.com/client/v4",
	}
	u.ipv4DetectFn = func(ctx context.Context) (string, error) {
		return u.detectPublicIP(ctx, ipv4EchoURLs, false)
	}
	u.ipv6DetectFn = func(ctx context.Context) (string, error) {
		return u.detectPublicIP(ctx, ipv6EchoURLs, true)
	}
	return u
}

// Start runs the background periodic DynDNS check loop.
func (u *Updater) Start(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
		if u.store.Snapshot().DynDNS.Enabled {
			_, _ = u.RunCheck(ctx, false)
		}

		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		lastTick := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cfg := u.store.Snapshot().DynDNS
				if !cfg.Enabled {
					continue
				}
				interval := time.Duration(cfg.IntervalMinutes) * time.Minute
				if interval < time.Minute {
					interval = 5 * time.Minute
				}
				if time.Since(lastTick) < interval {
					continue
				}
				lastTick = time.Now()
				_, _ = u.RunCheck(ctx, false)
			}
		}
	}()
}

// History returns the most recent DynDNS update attempts (newest first).
func (u *Updater) History() []UpdateRecord {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make([]UpdateRecord, len(u.history))
	copy(out, u.history)
	return out
}

func (u *Updater) addHistory(rec UpdateRecord) {
	u.mu.Lock()
	u.history = append([]UpdateRecord{rec}, u.history...)
	if len(u.history) > dyndnsHistoryLimit {
		u.history = u.history[:dyndnsHistoryLimit]
	}
	u.mu.Unlock()
}

// SetIPv4DetectFunc overrides the public IPv4 lookup function (intended for deterministic unit tests).
func (u *Updater) SetIPv4DetectFunc(fn func(ctx context.Context) (string, error)) {
	u.ipv4DetectFn = fn
}

// ExecuteExternalUpdate detects this host's current public IPv4/IPv6 and updates the given
// DynDNSConfig target immediately without modifying the local DynDNS config store.
// Used by Multi-Site Cluster DNS Failover when a Secondary takes over a Primary's domain.
func (u *Updater) ExecuteExternalUpdate(ctx context.Context, cfg config.DynDNSConfig) (UpdateRecord, error) {
	cfg.Enabled = true
	if err := config.ValidateDynDNSConfig(&cfg); err != nil {
		return UpdateRecord{}, err
	}
	var curV4, curV6 string
	var detectErrs []string
	if cfg.UpdateIPv4 {
		ip4, err := u.ipv4DetectFn(ctx)
		if err != nil {
			detectErrs = append(detectErrs, "IPv4: "+err.Error())
		} else {
			curV4 = ip4
		}
	}
	if cfg.UpdateIPv6 {
		ip6, err := u.ipv6DetectFn(ctx)
		if err != nil {
			detectErrs = append(detectErrs, "IPv6: "+err.Error())
		} else {
			curV6 = ip6
		}
	}
	if curV4 == "" && curV6 == "" {
		return UpdateRecord{
			Timestamp: time.Now().UTC(),
			Provider:  cfg.Provider,
			Domain:    cfg.Domain,
			Success:   false,
			Message:   "öffentliche IP nicht ermittelbar: " + strings.Join(detectErrs, "; "),
		}, fmt.Errorf("öffentliche IP konnte nicht ermittelt werden (%s)", strings.Join(detectErrs, "; "))
	}

	var msg string
	var err error
	switch cfg.Provider {
	case "ipv64":
		msg, err = u.updateIPv64(ctx, cfg, curV4, curV6)
	case "duckdns":
		msg, err = u.updateDuckDNS(ctx, cfg, curV4, curV6)
	case "hetzner-cloud":
		msg, err = u.updateHetznerCloud(ctx, cfg, curV4, curV6)
	case "cloudflare":
		msg, err = u.updateCloudflare(ctx, cfg, curV4, curV6)
	case "custom":
		msg, err = u.updateCustom(ctx, cfg, curV4, curV6)
	default:
		err = fmt.Errorf("unbekannter DynDNS-Anbieter %q", cfg.Provider)
	}
	rec := UpdateRecord{
		Timestamp: time.Now().UTC(),
		Provider:  cfg.Provider,
		Domain:    cfg.Domain,
		IPv4:      curV4,
		IPv6:      curV6,
		Success:   err == nil,
		Message:   msg,
	}
	if err != nil {
		rec.Message = err.Error()
		return rec, err
	}
	return rec, nil
}

// RunCheck detects public IPv4/IPv6 and pushes an update if changed (or if force==true).
func (u *Updater) RunCheck(ctx context.Context, force bool) (UpdateRecord, error) {
	u.opMu.Lock()
	defer u.opMu.Unlock()

	cfg := u.store.Snapshot().DynDNS
	if err := config.ValidateDynDNSConfig(&cfg); err != nil {
		return UpdateRecord{}, err
	}
	if !cfg.Enabled && !force {
		return UpdateRecord{}, nil
	}

	var curV4, curV6 string
	var detectErrs []string

	if cfg.UpdateIPv4 {
		ip4, err := u.ipv4DetectFn(ctx)
		if err != nil {
			detectErrs = append(detectErrs, "IPv4: "+err.Error())
		} else {
			curV4 = ip4
		}
	}
	if cfg.UpdateIPv6 {
		ip6, err := u.ipv6DetectFn(ctx)
		if err != nil {
			detectErrs = append(detectErrs, "IPv6: "+err.Error())
		} else {
			curV6 = ip6
		}
	}

	if curV4 == "" && curV6 == "" {
		err := fmt.Errorf("öffentliche IP konnte nicht ermittelt werden (%s)", strings.Join(detectErrs, "; "))
		rec := UpdateRecord{
			Timestamp: time.Now().UTC(),
			Provider:  cfg.Provider,
			Domain:    cfg.Domain,
			Success:   false,
			Message:   err.Error(),
		}
		u.recordState("", "", "", err.Error())
		u.addHistory(rec)
		return rec, err
	}

	ipChanged := (cfg.UpdateIPv4 && curV4 != "" && curV4 != cfg.LastIPv4) ||
		(cfg.UpdateIPv6 && curV6 != "" && curV6 != cfg.LastIPv6)

	if !force && !ipChanged {
		return UpdateRecord{
			Timestamp: time.Now().UTC(),
			Provider:  cfg.Provider,
			Domain:    cfg.Domain,
			IPv4:      curV4,
			IPv6:      curV6,
			Success:   true,
			Message:   "IP unverändert — kein Update nötig",
		}, nil
	}

	var msg string
	var err error
	switch cfg.Provider {
	case "ipv64":
		msg, err = u.updateIPv64(ctx, cfg, curV4, curV6)
	case "duckdns":
		msg, err = u.updateDuckDNS(ctx, cfg, curV4, curV6)
	case "hetzner-cloud":
		msg, err = u.updateHetznerCloud(ctx, cfg, curV4, curV6)
	case "cloudflare":
		msg, err = u.updateCloudflare(ctx, cfg, curV4, curV6)
	case "custom":
		msg, err = u.updateCustom(ctx, cfg, curV4, curV6)
	default:
		err = fmt.Errorf("unbekannter DynDNS-Anbieter %q", cfg.Provider)
	}

	now := time.Now().UTC()
	if err != nil {
		log.Printf("[dyndns] Update fehlgeschlagen (%s / %s): %v", cfg.Provider, cfg.Domain, err)
		rec := UpdateRecord{
			Timestamp: now,
			Provider:  cfg.Provider,
			Domain:    cfg.Domain,
			IPv4:      curV4,
			IPv6:      curV6,
			Success:   false,
			Message:   err.Error(),
		}
		u.recordState(curV4, curV6, "", err.Error())
		u.addHistory(rec)
		return rec, err
	}

	log.Printf("[dyndns] %s (%s) aktualisiert -> IPv4=%s IPv6=%s (%s)", cfg.Domain, cfg.Provider, curV4, curV6, msg)
	rec := UpdateRecord{
		Timestamp: now,
		Provider:  cfg.Provider,
		Domain:    cfg.Domain,
		IPv4:      curV4,
		IPv6:      curV6,
		Success:   true,
		Message:   msg,
	}
	u.recordState(curV4, curV6, now.Format(time.RFC3339), "")
	u.addHistory(rec)

	if ipChanged && u.notifier != nil {
		u.notifier.NotifyAsync(notify.Message{
			Event: notify.EventTLSRenewed,
			Level: notify.LevelInfo,
			Title: fmt.Sprintf("DynDNS aktualisiert (%s)", cfg.Domain),
			Body:  fmt.Sprintf("Neue IP über %s gemeldet: IPv4=%s IPv6=%s", cfg.Provider, curV4, curV6),
		})
	}
	return rec, nil
}

func (u *Updater) recordState(ipv4, ipv6, updatedAt, lastErr string) {
	_ = u.store.Update(func(c *config.Config) error {
		if ipv4 != "" {
			c.DynDNS.LastIPv4 = ipv4
		}
		if ipv6 != "" {
			c.DynDNS.LastIPv6 = ipv6
		}
		if updatedAt != "" {
			c.DynDNS.LastUpdated = updatedAt
		}
		c.DynDNS.LastError = lastErr
		return nil
	})
}

func (u *Updater) detectPublicIP(ctx context.Context, urls []string, wantV6 bool) (string, error) {
	var lastErr error
	for _, endpoint := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "LocalDNS-DynDNS/1.14")
		resp, err := u.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		ipStr := strings.TrimSpace(string(body))
		ip := net.ParseIP(ipStr)
		if ip == nil {
			lastErr = fmt.Errorf("ungültige IP %q", ipStr)
			continue
		}
		if wantV6 && ip.To4() != nil {
			lastErr = errors.New("keine IPv6-Antwort")
			continue
		}
		if !wantV6 && ip.To4() == nil {
			lastErr = errors.New("keine IPv4-Antwort")
			continue
		}
		return ip.String(), nil
	}
	if lastErr == nil {
		lastErr = errors.New("kein Echo-Dienst erreichbar")
	}
	return "", lastErr
}

// --- Provider 1: IPv64.net ---

func (u *Updater) updateIPv64(ctx context.Context, cfg config.DynDNSConfig, ipv4, ipv6 string) (string, error) {
	q := url.Values{}
	q.Set("key", cfg.Token)
	q.Set("domain", cfg.Domain)
	if ipv4 != "" {
		q.Set("ip", ipv4)
	}
	if ipv6 != "" {
		q.Set("ip6", ipv6)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.ipv64BaseURL+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("IPv64 nicht erreichbar: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	txt := strings.TrimSpace(string(body))
	lower := strings.ToLower(txt)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || strings.Contains(lower, "badauth") || strings.Contains(lower, "error") || strings.Contains(lower, "nohost") {
		return "", fmt.Errorf("IPv64 lehnte Update ab (HTTP %d): %s", resp.StatusCode, txt)
	}
	if txt == "" {
		txt = "OK"
	}
	return "IPv64.net: " + txt, nil
}

// --- Provider 2: DuckDNS ---

func (u *Updater) updateDuckDNS(ctx context.Context, cfg config.DynDNSConfig, ipv4, ipv6 string) (string, error) {
	sub := strings.TrimSuffix(cfg.Domain, ".duckdns.org")
	if idx := strings.LastIndex(sub, "."); idx >= 0 {
		sub = sub[idx+1:]
	}
	q := url.Values{}
	q.Set("domains", sub)
	q.Set("token", cfg.Token)
	if ipv4 != "" {
		q.Set("ip", ipv4)
	}
	if ipv6 != "" {
		q.Set("ipv6", ipv6)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.duckDNSBaseURL+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("DuckDNS nicht erreichbar: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
	txt := strings.TrimSpace(string(body))
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(txt, "OK") {
		return "", fmt.Errorf("DuckDNS Update fehlgeschlagen (HTTP %d): %s", resp.StatusCode, txt)
	}
	return "DuckDNS: OK", nil
}

// --- Provider 3: Hetzner Cloud Console DNS (api.hetzner.cloud/v1) ---

func (u *Updater) updateHetznerCloud(ctx context.Context, cfg config.DynDNSConfig, ipv4, ipv6 string) (string, error) {
	zoneName, err := u.findHetznerZone(ctx, cfg.Token, cfg.Domain)
	if err != nil {
		return "", err
	}
	rrName := "@"
	if cfg.Domain != zoneName && strings.HasSuffix(cfg.Domain, "."+zoneName) {
		rrName = strings.TrimSuffix(cfg.Domain, "."+zoneName)
	}

	var updated []string
	if ipv4 != "" {
		if err := u.upsertHetznerRRSet(ctx, cfg.Token, zoneName, rrName, "A", ipv4); err != nil {
			return "", err
		}
		updated = append(updated, "A="+ipv4)
	}
	if ipv6 != "" {
		if err := u.upsertHetznerRRSet(ctx, cfg.Token, zoneName, rrName, "AAAA", ipv6); err != nil {
			return "", err
		}
		updated = append(updated, "AAAA="+ipv6)
	}
	return "Hetzner Cloud DNS: " + strings.Join(updated, ", "), nil
}

func (u *Updater) findHetznerZone(ctx context.Context, token, domain string) (string, error) {
	cur := domain
	for cur != "" && strings.Contains(cur, ".") {
		endpoint := fmt.Sprintf("%s/zones?name=%s", u.hetznerBaseURL, url.QueryEscape(cur))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := u.client.Do(req)
		if err != nil {
			return "", fmt.Errorf("Hetzner Cloud API Fehler: %w", err)
		}
		var body struct {
			Zones []struct {
				Name string `json:"name"`
			} `json:"zones"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("Hetzner Cloud API-Token abgelehnt (HTTP %d)", resp.StatusCode)
		}
		for _, z := range body.Zones {
			if strings.EqualFold(z.Name, cur) {
				return z.Name, nil
			}
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return "", fmt.Errorf("Hetzner Cloud DNS-Zone für %q nicht gefunden", domain)
}

func (u *Updater) upsertHetznerRRSet(ctx context.Context, token, zoneName, rrName, rrType, ipVal string) error {
	// Try updating existing RRSet via set_records action first; if 404, create a new RRSet.
	setPayload, _ := json.Marshal(map[string]any{
		"records": []map[string]string{{"value": ipVal, "comment": "LocalDNS DynDNS"}},
	})
	setURL := fmt.Sprintf("%s/zones/%s/rrsets/%s/%s/actions/set_records",
		u.hetznerBaseURL, url.PathEscape(zoneName), url.PathEscape(rrName), url.PathEscape(rrType))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, setURL, bytes.NewReader(setPayload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.client.Do(req)
	if err != nil {
		return fmt.Errorf("Hetzner Cloud RRSet-Update fehlgeschlagen: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("Hetzner Cloud %s-Update abgelehnt (HTTP %d): %s", rrType, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Create RRSet if it does not yet exist.
	createPayload, _ := json.Marshal(map[string]any{
		"name":    rrName,
		"type":    rrType,
		"ttl":     300,
		"records": []map[string]string{{"value": ipVal, "comment": "LocalDNS DynDNS"}},
	})
	createURL := fmt.Sprintf("%s/zones/%s/rrsets", u.hetznerBaseURL, url.PathEscape(zoneName))
	creq, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(createPayload))
	if err != nil {
		return err
	}
	creq.Header.Set("Authorization", "Bearer "+token)
	creq.Header.Set("Content-Type", "application/json")
	cresp, err := u.client.Do(creq)
	if err != nil {
		return err
	}
	cbody, _ := io.ReadAll(io.LimitReader(cresp.Body, 64*1024))
	cresp.Body.Close()
	if cresp.StatusCode < 200 || cresp.StatusCode >= 300 {
		return fmt.Errorf("Hetzner Cloud %s-Record erstellen fehlgeschlagen (HTTP %d): %s", rrType, cresp.StatusCode, strings.TrimSpace(string(cbody)))
	}
	return nil
}

// --- Provider 4: Cloudflare ---

func (u *Updater) updateCloudflare(ctx context.Context, cfg config.DynDNSConfig, ipv4, ipv6 string) (string, error) {
	zoneID, err := u.findCloudflareZone(ctx, cfg.Token, cfg.Domain)
	if err != nil {
		return "", err
	}
	var updated []string
	if ipv4 != "" {
		if err := u.upsertCloudflareRecord(ctx, cfg.Token, zoneID, cfg.Domain, "A", ipv4); err != nil {
			return "", err
		}
		updated = append(updated, "A="+ipv4)
	}
	if ipv6 != "" {
		if err := u.upsertCloudflareRecord(ctx, cfg.Token, zoneID, cfg.Domain, "AAAA", ipv6); err != nil {
			return "", err
		}
		updated = append(updated, "AAAA="+ipv6)
	}
	return "Cloudflare: " + strings.Join(updated, ", "), nil
}

func (u *Updater) findCloudflareZone(ctx context.Context, token, domain string) (string, error) {
	cur := domain
	for cur != "" && strings.Contains(cur, ".") {
		endpoint := fmt.Sprintf("%s/zones?name=%s&status=active", u.cloudflareBaseURL, url.QueryEscape(cur))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := u.client.Do(req)
		if err != nil {
			return "", fmt.Errorf("Cloudflare API Fehler: %w", err)
		}
		var body struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
		resp.Body.Close()
		if body.Success && len(body.Result) > 0 {
			return body.Result[0].ID, nil
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return "", fmt.Errorf("Cloudflare Zone für %q nicht gefunden", domain)
}

func (u *Updater) upsertCloudflareRecord(ctx context.Context, token, zoneID, domain, rrType, ipVal string) error {
	listURL := fmt.Sprintf("%s/zones/%s/dns_records?type=%s&name=%s",
		u.cloudflareBaseURL, zoneID, url.QueryEscape(rrType), url.QueryEscape(domain))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	var listBody struct {
		Result []struct {
			ID      string `json:"id"`
			Proxied bool   `json:"proxied"`
		} `json:"result"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&listBody)
	resp.Body.Close()

	payload, _ := json.Marshal(map[string]any{
		"type":    rrType,
		"name":    domain,
		"content": ipVal,
		"ttl":     120,
		"proxied": false,
	})

	method := http.MethodPost
	targetURL := fmt.Sprintf("%s/zones/%s/dns_records", u.cloudflareBaseURL, zoneID)
	if len(listBody.Result) > 0 {
		method = http.MethodPut
		targetURL = fmt.Sprintf("%s/zones/%s/dns_records/%s", u.cloudflareBaseURL, zoneID, listBody.Result[0].ID)
	}

	ureq, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	ureq.Header.Set("Authorization", "Bearer "+token)
	ureq.Header.Set("Content-Type", "application/json")
	uresp, err := u.client.Do(ureq)
	if err != nil {
		return err
	}
	var resBody struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.NewDecoder(io.LimitReader(uresp.Body, 64*1024)).Decode(&resBody)
	uresp.Body.Close()
	if !resBody.Success {
		msg := fmt.Sprintf("HTTP %d", uresp.StatusCode)
		if len(resBody.Errors) > 0 {
			msg = resBody.Errors[0].Message
		}
		return fmt.Errorf("Cloudflare %s-Record fehlgeschlagen: %s", rrType, msg)
	}
	return nil
}

// --- Provider 5: Custom DynDNS URL ---

func (u *Updater) updateCustom(ctx context.Context, cfg config.DynDNSConfig, ipv4, ipv6 string) (string, error) {
	repl := strings.NewReplacer(
		"{ip}", url.QueryEscape(ipv4),
		"{ip4}", url.QueryEscape(ipv4),
		"{ip6}", url.QueryEscape(ipv6),
		"{domain}", url.QueryEscape(cfg.Domain),
	)
	target := repl.Replace(cfg.CustomURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Custom DynDNS nicht erreichbar: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Custom DynDNS HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return "Custom DynDNS: OK", nil
}
