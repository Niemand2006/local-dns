package hetznerdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	ModeCloud  = "cloud"
	ModeLegacy = "legacy"

	defaultCloudBaseURL  = "https://api.hetzner.cloud/v1"
	defaultLegacyBaseURL = "https://dns.hetzner.com/api/v1"
	httpTimeout          = 20 * time.Second
	maxResponseBytes     = 4 * 1024 * 1024 // 4 MiB
)

// Zone represents a public DNS zone hosted at Hetzner.
type Zone struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TTL         int    `json:"ttl"`
	RecordCount int    `json:"record_count"`
	Status      string `json:"status,omitempty"`
	Mode        string `json:"mode"`
}

// RecordValue is a single value (with optional comment) inside a DNS RRSet.
type RecordValue struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

// RRSet represents a DNS record set (name + type + TTL + one or more values).
type RRSet struct {
	ID      string        `json:"id,omitempty"`
	ZoneID  string        `json:"zone_id,omitempty"`
	Name    string        `json:"name"`
	Type    string        `json:"type"`
	TTL     int           `json:"ttl"`
	Records []RecordValue `json:"records"`
}

// UpsertInput carries parameters for creating or updating a DNS record/RRSet.
type UpsertInput struct {
	ID      string        `json:"id,omitempty"`       // used in legacy mode for in-place edit
	OldName string        `json:"old_name,omitempty"` // used in cloud mode when renaming an RRSet
	OldType string        `json:"old_type,omitempty"` // used in cloud mode when changing RRSet type
	Name    string        `json:"name"`
	Type    string        `json:"type"`
	TTL     int           `json:"ttl"`
	Records []RecordValue `json:"records"`
}

// Client manages zones and DNS records at Hetzner Cloud Console DNS and Legacy Hetzner DNS.
type Client struct {
	httpClient    *http.Client
	cloudBaseURL  string
	legacyBaseURL string
}

// NewClient creates a new Hetzner DNS API client.
func NewClient() *Client {
	return &Client{
		httpClient:    &http.Client{Timeout: httpTimeout},
		cloudBaseURL:  defaultCloudBaseURL,
		legacyBaseURL: defaultLegacyBaseURL,
	}
}

// SetBaseURLs overrides the API base URLs (intended for unit tests).
func (c *Client) SetBaseURLs(cloudURL, legacyURL string) {
	if cloudURL != "" {
		c.cloudBaseURL = strings.TrimRight(cloudURL, "/")
	}
	if legacyURL != "" {
		c.legacyBaseURL = strings.TrimRight(legacyURL, "/")
	}
}

// ListZones retrieves all DNS zones accessible with the given Hetzner API token.
func (c *Client) ListZones(ctx context.Context, mode, token string) ([]Zone, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("kein Hetzner API-Token konfiguriert")
	}
	if normalizeMode(mode) == ModeLegacy {
		return c.listZonesLegacy(ctx, token)
	}
	return c.listZonesCloud(ctx, token)
}

// ListRecords retrieves all DNS records (RRSets) for a zone.
func (c *Client) ListRecords(ctx context.Context, mode, token, zone string) ([]RRSet, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("kein Hetzner API-Token konfiguriert")
	}
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return nil, errors.New("Zone darf nicht leer sein")
	}
	if normalizeMode(mode) == ModeLegacy {
		return c.listRecordsLegacy(ctx, token, zone)
	}
	return c.listRecordsCloud(ctx, token, zone)
}

// UpsertRecord creates a new DNS record/RRSet or updates an existing one.
func (c *Client) UpsertRecord(ctx context.Context, mode, token, zone string, in UpsertInput) (RRSet, error) {
	if strings.TrimSpace(token) == "" {
		return RRSet{}, errors.New("kein Hetzner API-Token konfiguriert")
	}
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return RRSet{}, errors.New("Zone darf nicht leer sein")
	}
	normIn, err := validateUpsertInput(in)
	if err != nil {
		return RRSet{}, err
	}
	if normalizeMode(mode) == ModeLegacy {
		return c.upsertRecordLegacy(ctx, token, zone, normIn)
	}
	return c.upsertRecordCloud(ctx, token, zone, normIn)
}

// DeleteRecord removes a DNS record/RRSet from a zone.
func (c *Client) DeleteRecord(ctx context.Context, mode, token, zone, name, rrType, recordID string) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("kein Hetzner API-Token konfiguriert")
	}
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return errors.New("Zone darf nicht leer sein")
	}
	if normalizeMode(mode) == ModeLegacy {
		if strings.TrimSpace(recordID) == "" {
			return errors.New("Record-ID zum Löschen fehlt")
		}
		return c.deleteRecordLegacy(ctx, token, recordID)
	}
	name = normalizeRecordName(name)
	rrType = strings.ToUpper(strings.TrimSpace(rrType))
	if name == "" || rrType == "" {
		return errors.New("Name und Typ zum Löschen erforderlich")
	}
	return c.deleteRecordCloud(ctx, token, zone, name, rrType)
}

// --- Hetzner Cloud Console DNS (api.hetzner.cloud/v1) ---

func (c *Client) listZonesCloud(ctx context.Context, token string) ([]Zone, error) {
	var all []Zone
	page := 1
	for page > 0 && page <= 50 {
		endpoint := fmt.Sprintf("%s/zones?per_page=100&page=%d", c.cloudBaseURL, page)
		status, body, err := c.doJSON(ctx, http.MethodGet, endpoint, "Authorization", "Bearer "+token, nil)
		if err != nil {
			return nil, fmt.Errorf("Hetzner Cloud API nicht erreichbar: %w", err)
		}
		if status < 200 || status >= 300 {
			return nil, formatHetznerError("Hetzner Cloud Zonen abrufen", status, body)
		}
		var resp struct {
			Zones []struct {
				ID          json.Number `json:"id"`
				Name        string      `json:"name"`
				TTL         int         `json:"ttl"`
				RecordCount int         `json:"record_count"`
				Status      string      `json:"status"`
			} `json:"zones"`
			Meta struct {
				Pagination struct {
					NextPage *int `json:"next_page"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("Hetzner Cloud Antwort ungültig: %w", err)
		}
		for _, z := range resp.Zones {
			all = append(all, Zone{
				ID:          z.ID.String(),
				Name:        z.Name,
				TTL:         z.TTL,
				RecordCount: z.RecordCount,
				Status:      z.Status,
				Mode:        ModeCloud,
			})
		}
		if resp.Meta.Pagination.NextPage != nil && *resp.Meta.Pagination.NextPage > page {
			page = *resp.Meta.Pagination.NextPage
		} else {
			break
		}
	}
	sort.Slice(all, func(i, j int) bool {
		return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name)
	})
	return all, nil
}

func (c *Client) listRecordsCloud(ctx context.Context, token, zone string) ([]RRSet, error) {
	var all []RRSet
	page := 1
	for page > 0 && page <= 50 {
		endpoint := fmt.Sprintf("%s/zones/%s/rrsets?per_page=100&page=%d",
			c.cloudBaseURL, url.PathEscape(zone), page)
		status, body, err := c.doJSON(ctx, http.MethodGet, endpoint, "Authorization", "Bearer "+token, nil)
		if err != nil {
			return nil, fmt.Errorf("Hetzner Cloud API nicht erreichbar: %w", err)
		}
		if status < 200 || status >= 300 {
			return nil, formatHetznerError("Hetzner Cloud Einträge abrufen", status, body)
		}
		var resp struct {
			RRSets []struct {
				ID      string        `json:"id"`
				Name    string        `json:"name"`
				Type    string        `json:"type"`
				TTL     *int          `json:"ttl"`
				Records []RecordValue `json:"records"`
			} `json:"rrsets"`
			Meta struct {
				Pagination struct {
					NextPage *int `json:"next_page"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("Hetzner Cloud RRSet-Antwort ungültig: %w", err)
		}
		for _, rr := range resp.RRSets {
			ttl := 0
			if rr.TTL != nil {
				ttl = *rr.TTL
			}
			recs := rr.Records
			if recs == nil {
				recs = []RecordValue{}
			}
			all = append(all, RRSet{
				ID:      rr.ID,
				ZoneID:  zone,
				Name:    rr.Name,
				Type:    strings.ToUpper(rr.Type),
				TTL:     ttl,
				Records: recs,
			})
		}
		if resp.Meta.Pagination.NextPage != nil && *resp.Meta.Pagination.NextPage > page {
			page = *resp.Meta.Pagination.NextPage
		} else {
			break
		}
	}
	sortRRSets(all)
	return all, nil
}

func (c *Client) upsertRecordCloud(ctx context.Context, token, zone string, in UpsertInput) (RRSet, error) {
	records := make([]map[string]string, 0, len(in.Records))
	cleanRecords := make([]RecordValue, 0, len(in.Records))
	for _, r := range in.Records {
		val := r.Value
		if in.Type == "TXT" {
			val = ensureQuotedTXT(val)
		}
		entry := map[string]string{"value": val}
		if r.Comment != "" {
			entry["comment"] = r.Comment
		}
		records = append(records, entry)
		cleanRecords = append(cleanRecords, RecordValue{Value: val, Comment: r.Comment})
	}

	// 1. Try updating existing RRSet via set_records action.
	setURL := fmt.Sprintf("%s/zones/%s/rrsets/%s/%s/actions/set_records",
		c.cloudBaseURL, url.PathEscape(zone), url.PathEscape(in.Name), url.PathEscape(in.Type))
	setPayload, _ := json.Marshal(map[string]any{"records": records})
	status, body, err := c.doJSON(ctx, http.MethodPost, setURL, "Authorization", "Bearer "+token, setPayload)
	if err != nil {
		return RRSet{}, fmt.Errorf("Hetzner Cloud API Fehler: %w", err)
	}

	if status == http.StatusNotFound {
		// 2. RRSet does not exist yet -> create it.
		createObj := map[string]any{
			"name":    in.Name,
			"type":    in.Type,
			"records": records,
		}
		if in.TTL > 0 {
			createObj["ttl"] = in.TTL
		}
		createPayload, _ := json.Marshal(createObj)
		createURL := fmt.Sprintf("%s/zones/%s/rrsets", c.cloudBaseURL, url.PathEscape(zone))
		cStatus, cBody, cErr := c.doJSON(ctx, http.MethodPost, createURL, "Authorization", "Bearer "+token, createPayload)
		if cErr != nil {
			return RRSet{}, fmt.Errorf("Hetzner Cloud RRSet erstellen fehlgeschlagen: %w", cErr)
		}
		if cStatus < 200 || cStatus >= 300 {
			return RRSet{}, formatHetznerError("Hetzner Cloud Eintrag anlegen", cStatus, cBody)
		}
	} else if status < 200 || status >= 300 {
		return RRSet{}, formatHetznerError("Hetzner Cloud Eintrag aktualisieren", status, body)
	} else if in.TTL > 0 {
		// Existing RRSet updated -> apply requested TTL via change_ttl action.
		ttlPayload, _ := json.Marshal(map[string]any{"ttl": in.TTL})
		ttlURL := fmt.Sprintf("%s/zones/%s/rrsets/%s/%s/actions/change_ttl",
			c.cloudBaseURL, url.PathEscape(zone), url.PathEscape(in.Name), url.PathEscape(in.Type))
		tStatus, tBody, tErr := c.doJSON(ctx, http.MethodPost, ttlURL, "Authorization", "Bearer "+token, ttlPayload)
		if tErr != nil {
			return RRSet{}, fmt.Errorf("Hetzner Cloud TTL-Änderung fehlgeschlagen: %w", tErr)
		}
		if tStatus < 200 || tStatus >= 300 {
			return RRSet{}, formatHetznerError("Hetzner Cloud TTL ändern", tStatus, tBody)
		}
	}

	// If user renamed the record or changed its type during edit, remove the old RRSet after the new one succeeded.
	oldName := normalizeRecordName(in.OldName)
	oldType := strings.ToUpper(strings.TrimSpace(in.OldType))
	if oldName != "" && oldType != "" && (oldName != in.Name || oldType != in.Type) {
		_ = c.deleteRecordCloud(ctx, token, zone, oldName, oldType)
	}

	return RRSet{
		ID:      in.Name + "/" + in.Type,
		ZoneID:  zone,
		Name:    in.Name,
		Type:    in.Type,
		TTL:     in.TTL,
		Records: cleanRecords,
	}, nil
}

func (c *Client) deleteRecordCloud(ctx context.Context, token, zone, name, rrType string) error {
	endpoint := fmt.Sprintf("%s/zones/%s/rrsets/%s/%s",
		c.cloudBaseURL, url.PathEscape(zone), url.PathEscape(name), url.PathEscape(rrType))
	status, body, err := c.doJSON(ctx, http.MethodDelete, endpoint, "Authorization", "Bearer "+token, nil)
	if err != nil {
		return fmt.Errorf("Hetzner Cloud API Fehler: %w", err)
	}
	if status < 200 || status >= 300 {
		return formatHetznerError("Hetzner Cloud Eintrag löschen", status, body)
	}
	return nil
}

// --- Legacy Hetzner DNS Console (dns.hetzner.com/api/v1) ---

func (c *Client) listZonesLegacy(ctx context.Context, token string) ([]Zone, error) {
	endpoint := c.legacyBaseURL + "/zones"
	status, body, err := c.doJSON(ctx, http.MethodGet, endpoint, "Auth-API-Token", token, nil)
	if err != nil {
		return nil, fmt.Errorf("Hetzner Legacy DNS API nicht erreichbar: %w", err)
	}
	if status < 200 || status >= 300 {
		return nil, formatHetznerError("Hetzner Legacy Zonen abrufen", status, body)
	}
	var resp struct {
		Zones []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			TTL          int    `json:"ttl"`
			RecordsCount int    `json:"records_count"`
			Status       string `json:"status"`
		} `json:"zones"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("Hetzner Legacy Antwort ungültig: %w", err)
	}
	out := make([]Zone, 0, len(resp.Zones))
	for _, z := range resp.Zones {
		out = append(out, Zone{
			ID:          z.ID,
			Name:        z.Name,
			TTL:         z.TTL,
			RecordCount: z.RecordsCount,
			Status:      z.Status,
			Mode:        ModeLegacy,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (c *Client) listRecordsLegacy(ctx context.Context, token, zoneID string) ([]RRSet, error) {
	endpoint := fmt.Sprintf("%s/records?zone_id=%s", c.legacyBaseURL, url.QueryEscape(zoneID))
	status, body, err := c.doJSON(ctx, http.MethodGet, endpoint, "Auth-API-Token", token, nil)
	if err != nil {
		return nil, fmt.Errorf("Hetzner Legacy DNS API nicht erreichbar: %w", err)
	}
	if status < 200 || status >= 300 {
		return nil, formatHetznerError("Hetzner Legacy Einträge abrufen", status, body)
	}
	var resp struct {
		Records []struct {
			ID     string `json:"id"`
			ZoneID string `json:"zone_id"`
			Name   string `json:"name"`
			Type   string `json:"type"`
			Value  string `json:"value"`
			TTL    int    `json:"ttl"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("Hetzner Legacy Record-Antwort ungültig: %w", err)
	}
	out := make([]RRSet, 0, len(resp.Records))
	for _, r := range resp.Records {
		out = append(out, RRSet{
			ID:      r.ID,
			ZoneID:  r.ZoneID,
			Name:    r.Name,
			Type:    strings.ToUpper(r.Type),
			TTL:     r.TTL,
			Records: []RecordValue{{Value: r.Value}},
		})
	}
	sortRRSets(out)
	return out, nil
}

func (c *Client) upsertRecordLegacy(ctx context.Context, token, zoneID string, in UpsertInput) (RRSet, error) {
	val := in.Records[0].Value
	payloadObj := map[string]any{
		"zone_id": zoneID,
		"name":    in.Name,
		"type":    in.Type,
		"value":   val,
	}
	if in.TTL > 0 {
		payloadObj["ttl"] = in.TTL
	}
	payload, _ := json.Marshal(payloadObj)

	method := http.MethodPost
	endpoint := c.legacyBaseURL + "/records"
	if strings.TrimSpace(in.ID) != "" {
		method = http.MethodPut
		endpoint = c.legacyBaseURL + "/records/" + url.PathEscape(strings.TrimSpace(in.ID))
	}

	status, body, err := c.doJSON(ctx, method, endpoint, "Auth-API-Token", token, payload)
	if err != nil {
		return RRSet{}, fmt.Errorf("Hetzner Legacy DNS API Fehler: %w", err)
	}
	if status < 200 || status >= 300 {
		return RRSet{}, formatHetznerError("Hetzner Legacy Eintrag speichern", status, body)
	}
	var resp struct {
		Record struct {
			ID     string `json:"id"`
			ZoneID string `json:"zone_id"`
			Name   string `json:"name"`
			Type   string `json:"type"`
			Value  string `json:"value"`
			TTL    int    `json:"ttl"`
		} `json:"record"`
	}
	_ = json.Unmarshal(body, &resp)
	recID := resp.Record.ID
	if recID == "" {
		recID = in.ID
	}
	return RRSet{
		ID:      recID,
		ZoneID:  zoneID,
		Name:    in.Name,
		Type:    in.Type,
		TTL:     in.TTL,
		Records: []RecordValue{{Value: val}},
	}, nil
}

func (c *Client) deleteRecordLegacy(ctx context.Context, token, recordID string) error {
	endpoint := c.legacyBaseURL + "/records/" + url.PathEscape(strings.TrimSpace(recordID))
	status, body, err := c.doJSON(ctx, http.MethodDelete, endpoint, "Auth-API-Token", token, nil)
	if err != nil {
		return fmt.Errorf("Hetzner Legacy DNS API Fehler: %w", err)
	}
	if status < 200 || status >= 300 {
		return formatHetznerError("Hetzner Legacy Eintrag löschen", status, body)
	}
	return nil
}

// --- Shared Helpers ---

func (c *Client) doJSON(ctx context.Context, method, endpoint, authHeader, authVal string, payload []byte) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set(authHeader, authVal)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return resp.StatusCode, raw, err
}

func normalizeMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), ModeLegacy) {
		return ModeLegacy
	}
	return ModeCloud
}

func normalizeRecordName(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "@"
	}
	return s
}

var allowedRecordTypes = map[string]struct{}{
	"A": {}, "AAAA": {}, "CNAME": {}, "TXT": {}, "MX": {},
	"NS": {}, "SRV": {}, "CAA": {}, "PTR": {}, "TLSA": {},
	"HTTPS": {}, "SVCB": {}, "DS": {},
}

func validateUpsertInput(in UpsertInput) (UpsertInput, error) {
	out := in
	out.Name = normalizeRecordName(in.Name)
	if strings.ContainsAny(out.Name, " \t\r\n/?#") {
		return UpsertInput{}, errors.New("Record-Name enthält ungültige Zeichen")
	}
	out.Type = strings.ToUpper(strings.TrimSpace(in.Type))
	if _, ok := allowedRecordTypes[out.Type]; !ok {
		return UpsertInput{}, fmt.Errorf("nicht unterstützter DNS-Typ %q (erlaubt: A, AAAA, CNAME, TXT, MX, NS, SRV, CAA, PTR, TLSA, HTTPS, SVCB)", out.Type)
	}
	if out.TTL < 0 || out.TTL > 2147483647 {
		return UpsertInput{}, errors.New("TTL muss >= 0 sein")
	}
	cleaned := make([]RecordValue, 0, len(in.Records))
	for _, r := range in.Records {
		v := strings.TrimSpace(r.Value)
		if v == "" {
			continue
		}
		cleaned = append(cleaned, RecordValue{
			Value:   v,
			Comment: strings.TrimSpace(r.Comment),
		})
	}
	if len(cleaned) == 0 {
		return UpsertInput{}, errors.New("mindestens ein Record-Wert muss angegeben sein")
	}
	out.Records = cleaned
	return out, nil
}

func ensureQuotedTXT(val string) string {
	v := strings.TrimSpace(val)
	if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
		return v
	}
	return strconv.Quote(v)
}

func formatHetznerError(action string, status int, body []byte) error {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("%s: API-Token abgelehnt (HTTP %d — bitte Token & Berechtigungen prüfen)", action, status)
	}
	var hcErr struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &hcErr) == nil {
		if hcErr.Error.Message != "" {
			return fmt.Errorf("%s fehlgeschlagen (HTTP %d): %s", action, status, hcErr.Error.Message)
		}
		if hcErr.Message != "" {
			return fmt.Errorf("%s fehlgeschlagen (HTTP %d): %s", action, status, hcErr.Message)
		}
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 220 {
		msg = msg[:220] + "..."
	}
	return fmt.Errorf("%s fehlgeschlagen (HTTP %d): %s", action, status, msg)
}

func sortRRSets(items []RRSet) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name != items[j].Name {
			if items[i].Name == "@" {
				return true
			}
			if items[j].Name == "@" {
				return false
			}
			return items[i].Name < items[j].Name
		}
		return items[i].Type < items[j].Type
	})
}
