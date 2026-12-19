package hetznerdns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestHetznerCloudCRUDPaginationTXTQuotingAndRename(t *testing.T) {
	var mu sync.Mutex
	rrsets := map[string]RRSet{
		"@/A": {ID: "@/A", Name: "@", Type: "A", TTL: 300, Records: []RecordValue{{Value: "203.0.113.1"}}},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hcloud-secret" {
			http.Error(w, `{"error":{"code":"unauthorized","message":"invalid token"}}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zones": []map[string]any{
					{"id": 101, "name": "example.com", "ttl": 3600, "record_count": len(rrsets), "status": "ok"},
				},
				"meta": map[string]any{"pagination": map[string]any{"next_page": nil}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/zones/example.com/rrsets":
			list := make([]RRSet, 0, len(rrsets))
			for _, v := range rrsets {
				list = append(list, v)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rrsets": list,
				"meta":   map[string]any{"pagination": map[string]any{"next_page": nil}},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/zones/example.com/rrsets":
			var body struct {
				Name    string        `json:"name"`
				Type    string        `json:"type"`
				TTL     int           `json:"ttl"`
				Records []RecordValue `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			k := body.Name + "/" + body.Type
			rrsets[k] = RRSet{ID: k, Name: body.Name, Type: body.Type, TTL: body.TTL, Records: body.Records}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"rrset":{"id":"` + k + `"}}`))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/set_records"):
			rest := strings.TrimPrefix(r.URL.Path, "/zones/example.com/rrsets/")
			key := strings.TrimSuffix(rest, "/actions/set_records")
			cur, ok := rrsets[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var body struct {
				Records []RecordValue `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cur.Records = body.Records
			rrsets[key] = cur
			_, _ = w.Write([]byte(`{"action":{"id":1}}`))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/change_ttl"):
			rest := strings.TrimPrefix(r.URL.Path, "/zones/example.com/rrsets/")
			key := strings.TrimSuffix(rest, "/actions/change_ttl")
			cur, ok := rrsets[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var body struct {
				TTL int `json:"ttl"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cur.TTL = body.TTL
			rrsets[key] = cur
			_, _ = w.Write([]byte(`{"action":{"id":2}}`))

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/example.com/rrsets/"):
			key := strings.TrimPrefix(r.URL.Path, "/zones/example.com/rrsets/")
			delete(rrsets, key)
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient()
	c.SetBaseURLs(srv.URL, "")
	ctx := context.Background()

	// 1. Unauthorized token returns clear error
	if _, err := c.ListZones(ctx, ModeCloud, "wrong-token"); err == nil {
		t.Fatalf("expected error on invalid token")
	}

	// 2. ListZones
	zones, err := c.ListZones(ctx, ModeCloud, "hcloud-secret")
	if err != nil || len(zones) != 1 || zones[0].Name != "example.com" {
		t.Fatalf("ListZones failed: err=%v zones=%+v", err, zones)
	}

	// 3. Create new Wildcard A record (*.dns -> 404 on set_records -> POST /rrsets)
	created, err := c.UpsertRecord(ctx, ModeCloud, "hcloud-secret", "example.com", UpsertInput{
		Name:    "*.dns",
		Type:    "A",
		TTL:     600,
		Records: []RecordValue{{Value: "198.51.100.7", Comment: "Android DoT"}},
	})
	if err != nil || created.Name != "*.dns" {
		t.Fatalf("create wildcard failed: err=%v rec=%+v", err, created)
	}

	// 4. Create unquoted TXT record -> client auto-quotes value for Hetzner Cloud
	txtRec, err := c.UpsertRecord(ctx, ModeCloud, "hcloud-secret", "example.com", UpsertInput{
		Name:    "_verify",
		Type:    "TXT",
		TTL:     300,
		Records: []RecordValue{{Value: "v=spf1 -all"}},
	})
	if err != nil || txtRec.Records[0].Value != `"v=spf1 -all"` {
		t.Fatalf("TXT auto-quote failed: err=%v rec=%+v", err, txtRec)
	}

	// 5. Update existing @/A record + change TTL
	if _, err := c.UpsertRecord(ctx, ModeCloud, "hcloud-secret", "example.com", UpsertInput{
		Name:    "@",
		Type:    "A",
		TTL:     120,
		Records: []RecordValue{{Value: "203.0.113.99"}},
	}); err != nil {
		t.Fatalf("update @/A failed: %v", err)
	}

	// 6. ListRecords verifies updated TTL & new entries
	recs, err := c.ListRecords(ctx, ModeCloud, "hcloud-secret", "example.com")
	if err != nil || len(recs) != 3 {
		t.Fatalf("expected 3 records, got err=%v len=%d recs=%+v", err, len(recs), recs)
	}
	if recs[0].Name != "@" || recs[0].TTL != 120 || recs[0].Records[0].Value != "203.0.113.99" {
		t.Fatalf("updated @/A mismatch: %+v", recs[0])
	}

	// 7. Delete *.dns/A
	if err := c.DeleteRecord(ctx, ModeCloud, "hcloud-secret", "example.com", "*.dns", "A", ""); err != nil {
		t.Fatalf("DeleteRecord failed: %v", err)
	}
	recsAfter, _ := c.ListRecords(ctx, ModeCloud, "hcloud-secret", "example.com")
	if len(recsAfter) != 2 {
		t.Fatalf("expected 2 records after delete, got %d", len(recsAfter))
	}
}

func TestHetznerLegacyCRUD(t *testing.T) {
	var createdID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Auth-API-Token") != "legacy-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zones": []map[string]any{{"id": "z1", "name": "legacy.de", "ttl": 3600, "records_count": 1}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"records": []map[string]any{{"id": "r1", "zone_id": "z1", "name": "www", "type": "A", "value": "198.51.100.1", "ttl": 300}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/records":
			createdID = "r2"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"record": map[string]any{"id": createdID, "zone_id": "z1", "name": "dns", "type": "A", "value": "198.51.100.2", "ttl": 300},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/records/r2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"record": map[string]any{"id": "r2", "zone_id": "z1", "name": "dns", "type": "A", "value": "198.51.100.3", "ttl": 60},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/records/r2":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient()
	c.SetBaseURLs("", srv.URL)
	ctx := context.Background()

	zones, err := c.ListZones(ctx, ModeLegacy, "legacy-tok")
	if err != nil || len(zones) != 1 || zones[0].ID != "z1" {
		t.Fatalf("legacy ListZones failed: err=%v zones=%+v", err, zones)
	}
	recs, err := c.ListRecords(ctx, ModeLegacy, "legacy-tok", "z1")
	if err != nil || len(recs) != 1 || recs[0].ID != "r1" {
		t.Fatalf("legacy ListRecords failed: err=%v recs=%+v", err, recs)
	}
	rNew, err := c.UpsertRecord(ctx, ModeLegacy, "legacy-tok", "z1", UpsertInput{
		Name: "dns", Type: "A", TTL: 300, Records: []RecordValue{{Value: "198.51.100.2"}},
	})
	if err != nil || rNew.ID != "r2" {
		t.Fatalf("legacy create failed: err=%v rec=%+v", err, rNew)
	}
	if _, err := c.UpsertRecord(ctx, ModeLegacy, "legacy-tok", "z1", UpsertInput{
		ID: "r2", Name: "dns", Type: "A", TTL: 60, Records: []RecordValue{{Value: "198.51.100.3"}},
	}); err != nil {
		t.Fatalf("legacy update failed: %v", err)
	}
	if err := c.DeleteRecord(ctx, ModeLegacy, "legacy-tok", "z1", "dns", "A", "r2"); err != nil {
		t.Fatalf("legacy delete failed: %v", err)
	}
}
