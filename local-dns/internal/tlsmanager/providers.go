package tlsmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
)

// DNSProvider publishes and cleans up ACME DNS-01 TXT challenge records.
type DNSProvider interface {
	Present(ctx context.Context, domain, fqdn, value string) error
	CleanUp(ctx context.Context, domain, fqdn, value string) error
}

func newDNSProvider(cfg config.TLSConfig) (DNSProvider, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	switch cfg.DNSProvider {
	case "cloudflare":
		return &cloudflareProvider{
			token:      cfg.DNSToken,
			baseURL:    "https://api.cloudflare.com/client/v4",
			httpClient: client,
			records:    make(map[string]cfRecordRef),
		}, nil
	case "duckdns":
		return &duckdnsProvider{
			token:      cfg.DNSToken,
			baseURL:    "https://www.duckdns.org/update",
			httpClient: client,
		}, nil
	case "hetzner-cloud":
		return &hetznerCloudProvider{
			token:      cfg.DNSToken,
			baseURL:    "https://api.hetzner.cloud/v1",
			httpClient: client,
			records:    make(map[string]hcRecordRef),
		}, nil
	case "hetzner":
		return &hetznerProvider{
			token:      cfg.DNSToken,
			baseURL:    "https://dns.hetzner.com/api/v1",
			httpClient: client,
			records:    make(map[string]string),
		}, nil
	case "webhook":
		return &webhookProvider{
			endpoint:   cfg.DNSWebhookURL,
			token:      cfg.DNSToken,
			httpClient: client,
		}, nil
	default:
		return nil, fmt.Errorf("nicht unterstützter DNS-01 Anbieter: %q", cfg.DNSProvider)
	}
}

// --- Cloudflare DNS-01 Provider ---

type cfRecordRef struct {
	zoneID   string
	recordID string
}

type cloudflareProvider struct {
	token      string
	baseURL    string
	httpClient *http.Client

	mu      sync.Mutex
	records map[string]cfRecordRef
}

func (p *cloudflareProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	zoneID, err := p.findZoneID(ctx, domain)
	if err != nil {
		return err
	}

	payload, _ := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    strings.TrimSuffix(fqdn, "."),
		"content": value,
		"ttl":     120,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/zones/%s/dns_records", p.baseURL, zoneID), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare API Fehler: %w", err)
	}
	defer resp.Body.Close()

	var body struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return fmt.Errorf("Cloudflare Antwort ungültig: %w", err)
	}
	if !body.Success || body.Result.ID == "" {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if len(body.Errors) > 0 {
			msg = body.Errors[0].Message
		}
		return fmt.Errorf("Cloudflare TXT-Record konnte nicht erstellt werden: %s", msg)
	}

	p.mu.Lock()
	p.records[fqdn+"|"+value] = cfRecordRef{zoneID: zoneID, recordID: body.Result.ID}
	p.mu.Unlock()
	return nil
}

func (p *cloudflareProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	p.mu.Lock()
	ref, ok := p.records[fqdn+"|"+value]
	delete(p.records, fqdn+"|"+value)
	p.mu.Unlock()
	if !ok {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("%s/zones/%s/dns_records/%s", p.baseURL, ref.zoneID, ref.recordID), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (p *cloudflareProvider) findZoneID(ctx context.Context, domain string) (string, error) {
	cur := config.NormalizeDomain(domain)
	for cur != "" && strings.Contains(cur, ".") {
		u := fmt.Sprintf("%s/zones?name=%s&status=active", p.baseURL, url.QueryEscape(cur))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+p.token)
		resp, err := p.httpClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("Cloudflare Zone-Abfrage fehlgeschlagen: %w", err)
		}

		var body struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
		_ = resp.Body.Close()

		if body.Success && len(body.Result) > 0 {
			return body.Result[0].ID, nil
		}

		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return "", fmt.Errorf("keine aktive Cloudflare-Zone für %q gefunden (API-Token Berechtigung Zone:Read & DNS:Edit prüfen)", domain)
}

// --- DuckDNS DNS-01 Provider ---

type duckdnsProvider struct {
	token      string
	baseURL    string
	httpClient *http.Client
}

func (p *duckdnsProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	sub, err := duckSubdomain(domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s?domains=%s&token=%s&txt=%s", p.baseURL, url.QueryEscape(sub), url.QueryEscape(p.token), url.QueryEscape(value))
	return p.callDuck(ctx, u)
}

func (p *duckdnsProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	sub, err := duckSubdomain(domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s?domains=%s&token=%s&txt=removed&clear=true", p.baseURL, url.QueryEscape(sub), url.QueryEscape(p.token))
	return p.callDuck(ctx, u)
}

func (p *duckdnsProvider) callDuck(ctx context.Context, endpoint string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("DuckDNS API Fehler: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "OK" {
		return fmt.Errorf("DuckDNS lehnte Update ab (HTTP %d, Antwort: %q)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func duckSubdomain(domain string) (string, error) {
	d := config.NormalizeDomain(domain)
	if !strings.HasSuffix(d, ".duckdns.org") {
		return "", fmt.Errorf("DuckDNS erfordert eine *.duckdns.org Domain (erhalten: %q)", domain)
	}
	sub := strings.TrimSuffix(d, ".duckdns.org")
	// For nested subdomains like dns.myhome.duckdns.org, DuckDNS owns the root label "myhome".
	if idx := strings.LastIndexByte(sub, '.'); idx >= 0 {
		sub = sub[idx+1:]
	}
	if sub == "" {
		return "", errors.New("ungültige DuckDNS-Subdomain")
	}
	return sub, nil
}

// --- Hetzner Cloud Console DNS-01 Provider (new api.hetzner.cloud/v1/zones RRSet API) ---

type hcRecordRef struct {
	zoneName string
	rrName   string
	quoted   string
}

type hetznerCloudProvider struct {
	token      string
	baseURL    string
	httpClient *http.Client

	mu      sync.Mutex
	records map[string]hcRecordRef
}

func (p *hetznerCloudProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	zoneName, err := p.findZoneName(ctx, domain)
	if err != nil {
		return err
	}

	cleanFQDN := strings.TrimSuffix(config.NormalizeDomain(fqdn), ".")
	rrName := strings.TrimSuffix(cleanFQDN, "."+zoneName)
	if rrName == "" || rrName == zoneName {
		rrName = "@"
	}
	quotedVal := quoteTXTValue(value)

	// 1. Try appending to existing (or auto-created) RRSet via add_records action.
	addPayload, _ := json.Marshal(map[string]any{
		"ttl": 60,
		"records": []map[string]string{
			{
				"value":   quotedVal,
				"comment": "LocalDNS ACME DNS-01",
			},
		},
	})
	addURL := fmt.Sprintf("%s/zones/%s/rrsets/%s/TXT/actions/add_records",
		p.baseURL, url.PathEscape(zoneName), url.PathEscape(rrName))
	status, respBody, err := p.doJSON(ctx, http.MethodPost, addURL, addPayload)
	if err != nil {
		return fmt.Errorf("Hetzner Cloud DNS API Fehler: %w", err)
	}

	// 2. If RRSet does not exist yet (HTTP 404), create the RRSet directly.
	if status == http.StatusNotFound {
		createPayload, _ := json.Marshal(map[string]any{
			"name": rrName,
			"type": "TXT",
			"ttl":  60,
			"records": []map[string]string{
				{
					"value":   quotedVal,
					"comment": "LocalDNS ACME DNS-01",
				},
			},
		})
		createURL := fmt.Sprintf("%s/zones/%s/rrsets", p.baseURL, url.PathEscape(zoneName))
		status, respBody, err = p.doJSON(ctx, http.MethodPost, createURL, createPayload)
		if err != nil {
			return fmt.Errorf("Hetzner Cloud DNS RRSet erstellen fehlgeschlagen: %w", err)
		}
	}

	if status < 200 || status >= 300 {
		return fmt.Errorf("Hetzner Cloud DNS TXT-Record fehlgeschlagen (HTTP %d): %s", status, extractHetznerCloudError(respBody))
	}

	if err := p.waitAction(ctx, respBody); err != nil {
		return err
	}

	p.mu.Lock()
	p.records[fqdn+"|"+value] = hcRecordRef{
		zoneName: zoneName,
		rrName:   rrName,
		quoted:   quotedVal,
	}
	p.mu.Unlock()
	return nil
}

func (p *hetznerCloudProvider) waitAction(ctx context.Context, respBody []byte) error {
	var parsed struct {
		Action *struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
			Error  *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		} `json:"action"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.Action == nil {
		return nil
	}
	if parsed.Action.Status == "error" {
		if parsed.Action.Error != nil && parsed.Action.Error.Message != "" {
			return fmt.Errorf("Hetzner Cloud DNS Action fehlgeschlagen (%s): %s", parsed.Action.Error.Code, parsed.Action.Error.Message)
		}
		return errors.New("Hetzner Cloud DNS Action fehlgeschlagen")
	}
	if parsed.Action.ID <= 0 || parsed.Action.Status != "running" {
		return nil
	}

	deadline := time.Now().Add(45 * time.Second)
	actionURL := fmt.Sprintf("%s/actions/%d", p.baseURL, parsed.Action.ID)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		st, body, err := p.doJSON(ctx, http.MethodGet, actionURL, nil)
		if err != nil || st != http.StatusOK {
			continue
		}
		var check struct {
			Action *struct {
				Status string `json:"status"`
				Error  *struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			} `json:"action"`
		}
		if json.Unmarshal(body, &check) != nil || check.Action == nil {
			continue
		}
		switch check.Action.Status {
		case "success":
			return nil
		case "error":
			if check.Action.Error != nil && check.Action.Error.Message != "" {
				return fmt.Errorf("Hetzner Cloud DNS Action fehlgeschlagen (%s): %s", check.Action.Error.Code, check.Action.Error.Message)
			}
			return errors.New("Hetzner Cloud DNS Action fehlgeschlagen")
		}
	}
	return nil
}

func (p *hetznerCloudProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	p.mu.Lock()
	ref, ok := p.records[fqdn+"|"+value]
	delete(p.records, fqdn+"|"+value)
	p.mu.Unlock()
	if !ok {
		return nil
	}

	remPayload, _ := json.Marshal(map[string]any{
		"records": []map[string]string{
			{"value": ref.quoted},
		},
	})
	remURL := fmt.Sprintf("%s/zones/%s/rrsets/%s/TXT/actions/remove_records",
		p.baseURL, url.PathEscape(ref.zoneName), url.PathEscape(ref.rrName))
	_, _, err := p.doJSON(ctx, http.MethodPost, remURL, remPayload)
	return err
}

func (p *hetznerCloudProvider) findZoneName(ctx context.Context, domain string) (string, error) {
	cur := config.NormalizeDomain(domain)
	for cur != "" && strings.Contains(cur, ".") {
		u := fmt.Sprintf("%s/zones/%s", p.baseURL, url.PathEscape(cur))
		status, body, err := p.doJSON(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", fmt.Errorf("Hetzner Cloud Zone-Abfrage fehlgeschlagen: %w", err)
		}
		if status == http.StatusOK {
			var parsed struct {
				Zone struct {
					Name string `json:"name"`
				} `json:"zone"`
			}
			if json.Unmarshal(body, &parsed) == nil && parsed.Zone.Name != "" {
				return parsed.Zone.Name, nil
			}
			return cur, nil
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return "", fmt.Errorf("Hetzner Cloud API-Token abgelehnt (HTTP %d): %s", status, extractHetznerCloudError(body))
		}

		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return "", fmt.Errorf("keine Hetzner-Cloud-DNS-Zone für %q gefunden (Projekt-API-Token mit Lese-/Schreibrechten prüfen)", domain)
}

func (p *hetznerCloudProvider) doJSON(ctx context.Context, method, endpoint string, payload []byte) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, respBytes, err
}

func quoteTXTValue(v string) string {
	trimmed := strings.TrimSpace(v)
	if strings.HasPrefix(trimmed, `"`) && strings.HasSuffix(trimmed, `"`) && len(trimmed) >= 2 {
		return trimmed
	}
	escaped := strings.ReplaceAll(trimmed, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func extractHetznerCloudError(body []byte) string {
	var parsed struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil && parsed.Error.Message != "" {
		if parsed.Error.Code != "" {
			return fmt.Sprintf("%s: %s", parsed.Error.Code, parsed.Error.Message)
		}
		return parsed.Error.Message
	}
	return strings.TrimSpace(string(body))
}

// --- Legacy Hetzner DNS-01 Provider (dns.hetzner.com/api/v1) ---

type hetznerProvider struct {
	token      string
	baseURL    string
	httpClient *http.Client

	mu      sync.Mutex
	records map[string]string
}

func (p *hetznerProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	zoneID, zoneName, err := p.findZone(ctx, domain)
	if err != nil {
		return err
	}

	cleanFQDN := strings.TrimSuffix(fqdn, ".")
	relName := strings.TrimSuffix(cleanFQDN, "."+zoneName)

	payload, _ := json.Marshal(map[string]any{
		"zone_id": zoneID,
		"type":    "TXT",
		"name":    relName,
		"value":   value,
		"ttl":     120,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/records", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Auth-API-Token", p.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("Hetzner DNS API Fehler: %w", err)
	}
	defer resp.Body.Close()

	var body struct {
		Record struct {
			ID string `json:"id"`
		} `json:"record"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return fmt.Errorf("Hetzner Antwort ungültig: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || body.Record.ID == "" {
		return fmt.Errorf("Hetzner TXT-Record konnte nicht erstellt werden (HTTP %d)", resp.StatusCode)
	}

	p.mu.Lock()
	p.records[fqdn+"|"+value] = body.Record.ID
	p.mu.Unlock()
	return nil
}

func (p *hetznerProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	p.mu.Lock()
	id, ok := p.records[fqdn+"|"+value]
	delete(p.records, fqdn+"|"+value)
	p.mu.Unlock()
	if !ok {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, p.baseURL+"/records/"+id, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Auth-API-Token", p.token)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (p *hetznerProvider) findZone(ctx context.Context, domain string) (string, string, error) {
	cur := config.NormalizeDomain(domain)
	for cur != "" && strings.Contains(cur, ".") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/zones?name="+url.QueryEscape(cur), nil)
		if err != nil {
			return "", "", err
		}
		req.Header.Set("Auth-API-Token", p.token)
		resp, err := p.httpClient.Do(req)
		if err != nil {
			return "", "", fmt.Errorf("Hetzner Zone-Abfrage fehlgeschlagen: %w", err)
		}
		var body struct {
			Zones []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"zones"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
		_ = resp.Body.Close()

		if len(body.Zones) > 0 {
			return body.Zones[0].ID, body.Zones[0].Name, nil
		}

		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return "", "", fmt.Errorf("keine Hetzner-DNS-Zone für %q gefunden", domain)
}

// --- Generic Webhook DNS-01 Provider ---

type webhookProvider struct {
	endpoint   string
	token      string
	httpClient *http.Client
}

func (p *webhookProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	return p.call(ctx, "present", domain, fqdn, value)
}

func (p *webhookProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	return p.call(ctx, "cleanup", domain, fqdn, value)
}

func (p *webhookProvider) call(ctx context.Context, action, domain, fqdn, value string) error {
	payload, _ := json.Marshal(map[string]string{
		"action": action,
		"domain": domain,
		"fqdn":   strings.TrimSuffix(fqdn, "."),
		"value":  value,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("DNS-01 Webhook Fehler (%s): %w", action, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("DNS-01 Webhook (%s) HTTP %d: %s", action, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
