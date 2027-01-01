package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
)

func doWithRole(t *testing.T, srv *Server, cookie *http.Cookie, remoteAddr, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Buffer
	if body == "" {
		buf = &bytes.Buffer{}
	} else {
		buf = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, path, buf)
	req.RemoteAddr = remoteAddr
	req.Header.Set("X-Requested-With", "LocalDNS")
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	return rec
}

func TestChoresLifecycleRBACAndPortals(t *testing.T) {
	srv, store := newTestServer(t)
	mac := "aa:bb:cc:dd:ee:77"
	clientIP := "192.168.178.77"

	adminHash, _ := bcrypt.GenerateFromPassword([]byte("adminpass123"), bcrypt.MinCost)
	parentHash, _ := bcrypt.GenerateFromPassword([]byte("parentpass123"), bcrypt.MinCost)
	viewerHash, _ := bcrypt.GenerateFromPassword([]byte("viewerpass123"), bcrypt.MinCost)

	_ = store.Update(func(c *config.Config) error {
		c.Auth = config.AuthConfig{
			Enabled:      true,
			Username:     "admin",
			PasswordHash: string(adminHash),
			Users: []config.UserAccount{
				{Username: "mama", PasswordHash: string(parentHash), Role: "parent"},
				{Username: "gast", PasswordHash: string(viewerHash), Role: "viewer"},
			},
		}
		c.Groups = []config.Group{{
			ID:             "kids",
			Name:           "Kinder",
			BankMinutes:    225,
			BankMaxMinutes: 240,
			TimeBudgets: []config.GroupTimeBudget{{
				ID:             "tb-wm",
				Name:           "Gaming",
				Services:       []string{"roblox"},
				DailyMinutes:   60,
				WeeklyMinutes:  300,
				MonthlyMinutes: 900,
				Enabled:        true,
			}},
		}}
		c.Devices = []config.Device{{
			MAC:      mac,
			Name:     "Lenas-iPad",
			LastIP:   clientIP,
			GroupIDs: []string{"kids"},
		}}
		return nil
	})
	srv.devices.Rebuild()
	srv.devices.SetARPEntryForTest(clientIP, mac)

	login := func(user, pass string) *http.Cookie {
		r := doWithRole(t, srv, nil, "192.168.178.10:5555", http.MethodPost, "/api/auth/login",
			`{"username":"`+user+`","password":"`+pass+`"}`)
		if r.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", user, r.Code, r.Body.String())
		}
		for _, c := range r.Result().Cookies() {
			if c.Name == sessionCookieName {
				return c
			}
		}
		t.Fatalf("no session cookie for %s", user)
		return nil
	}
	adminCookie := login("admin", "adminpass123")
	parentCookie := login("mama", "parentpass123")
	viewerCookie := login("gast", "viewerpass123")

	// 1. RBAC: viewer cannot create chore or update fritzbox; parent can seed chores but NOT update fritzbox.
	if r := doWithRole(t, srv, viewerCookie, "192.168.178.10:5555", http.MethodPost, "/api/chores/presets", ""); r.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/chores/presets expected 403, got %d", r.Code)
	}
	if r := doWithRole(t, srv, parentCookie, "192.168.178.10:5555", http.MethodPut, "/api/fritzbox", `{"enabled":false}`); r.Code != http.StatusForbidden {
		t.Fatalf("parent PUT /api/fritzbox expected 403, got %d", r.Code)
	}
	if r := doWithRole(t, srv, parentCookie, "192.168.178.10:5555", http.MethodPost, "/api/chores/presets", ""); r.Code != http.StatusOK {
		t.Fatalf("parent POST /api/chores/presets expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 2. FRITZ!Box password masking & preservation.
	if r := doWithRole(t, srv, adminCookie, "192.168.178.10:5555", http.MethodPut, "/api/fritzbox",
		`{"enabled":true,"host":"fritz.box","username":"localdns","password":"super-secret-password","use_https":true,"insecure_skip_verify":true,"interval_seconds":60,"register_dns":true,"include_inactive":true,"hard_timeout_enabled":true}`); r.Code != http.StatusOK {
		t.Fatalf("admin PUT /api/fritzbox failed: %d %s", r.Code, r.Body.String())
	}
	if strings.Contains(store.Snapshot().FritzBox.Password, "super-secret-password") == false {
		t.Fatalf("expected password persisted in config")
	}
	getFB := doWithRole(t, srv, adminCookie, "192.168.178.10:5555", http.MethodGet, "/api/fritzbox", "")
	if getFB.Code != http.StatusOK || strings.Contains(getFB.Body.String(), "super-secret-password") || !strings.Contains(getFB.Body.String(), `"has_password":true`) {
		t.Fatalf("expected masked password with has_password=true, got: %s", getFB.Body.String())
	}

	// 3. Create custom chore task (20m, group kids, max 1/day).
	createRes := doWithRole(t, srv, parentCookie, "192.168.178.10:5555", http.MethodPost, "/api/chores",
		`{"title":"Mathe üben","icon":"📚","minutes":20,"group_id":"kids","max_per_day":1,"enabled":true}`)
	if createRes.Code != http.StatusOK {
		t.Fatalf("create chore failed: %d %s", createRes.Code, createRes.Body.String())
	}
	var cResp struct {
		Task config.ChoreTask `json:"task"`
	}
	_ = json.Unmarshal(createRes.Body.Bytes(), &cResp)

	// 4. /blocked HTML contains weekly/monthly budget labels and eligible chore button.
	bReq := httptest.NewRequest(http.MethodGet, "/blocked", nil)
	bReq.RemoteAddr = clientIP + ":40000"
	bRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(bRec, bReq)
	bHTML := bRec.Body.String()
	if !strings.Contains(bHTML, "Woche:") || !strings.Contains(bHTML, "Monat:") {
		t.Fatalf("expected weekly/monthly budget breakdown on /blocked")
	}
	if !strings.Contains(bHTML, "Aufgaben fürs Sparkonto") || !strings.Contains(bHTML, "Mathe üben") {
		t.Fatalf("expected chore task on /blocked")
	}

	// 5. /parent HTML includes chores section.
	pReq := httptest.NewRequest(http.MethodGet, "/parent", nil)
	pReq.RemoteAddr = "192.168.178.10:40001"
	pRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(pRec, pReq)
	if !strings.Contains(pRec.Body.String(), "Aufgaben fürs Sparkonto") {
		t.Fatalf("expected chores card on /parent")
	}

	// 6. Public IP cannot claim chore (403).
	pubClaim := doWithRole(t, srv, nil, "203.0.113.55:4444", http.MethodPost, "/api/chores/claim",
		`{"task_id":"`+cResp.Task.ID+`","group_id":"kids"}`)
	if pubClaim.Code != http.StatusForbidden {
		t.Fatalf("public IP chore claim expected 403, got %d", pubClaim.Code)
	}

	// 7. LAN child claims chore -> 200; duplicate claim same day -> 409 Conflict.
	claimRes := doWithRole(t, srv, nil, clientIP+":4444", http.MethodPost, "/api/chores/claim",
		`{"task_id":"`+cResp.Task.ID+`","group_id":"kids"}`)
	if claimRes.Code != http.StatusOK {
		t.Fatalf("LAN child chore claim failed: %d %s", claimRes.Code, claimRes.Body.String())
	}
	var clResp struct {
		Claim config.ChoreClaim `json:"claim"`
	}
	_ = json.Unmarshal(claimRes.Body.Bytes(), &clResp)
	dupRes := doWithRole(t, srv, nil, clientIP+":4444", http.MethodPost, "/api/chores/claim",
		`{"task_id":"`+cResp.Task.ID+`","group_id":"kids"}`)
	if dupRes.Code != http.StatusConflict {
		t.Fatalf("duplicate daily chore claim expected 409, got %d: %s", dupRes.Code, dupRes.Body.String())
	}

	// 8. Parent approves -> credits Sparkonto (225 + 20 = 245, capped at 240!).
	decRes := doWithRole(t, srv, parentCookie, "192.168.178.10:5555", http.MethodPost,
		"/api/chores/claims/"+clResp.Claim.ID+"/decide", `{"action":"approve"}`)
	if decRes.Code != http.StatusOK {
		t.Fatalf("parent approve chore failed: %d %s", decRes.Code, decRes.Body.String())
	}
	var dResp struct {
		BankMinutes int `json:"bank_minutes"`
	}
	_ = json.Unmarshal(decRes.Body.Bytes(), &dResp)
	if dResp.BankMinutes != 240 {
		t.Fatalf("expected Sparkonto capped at 240, got %d", dResp.BankMinutes)
	}

	// 9. Second decision fails with 409 Conflict (First-Decider-Wins).
	decAgain := doWithRole(t, srv, adminCookie, "192.168.178.10:5555", http.MethodPost,
		"/api/chores/claims/"+clResp.Claim.ID+"/decide", `{"action":"deny"}`)
	if decAgain.Code != http.StatusConflict {
		t.Fatalf("expected 409 on already-decided claim, got %d: %s", decAgain.Code, decAgain.Body.String())
	}

	// 10. Delete chore task.
	delRes := doWithRole(t, srv, parentCookie, "192.168.178.10:5555", http.MethodDelete, "/api/chores/"+cResp.Task.ID, "")
	if delRes.Code != http.StatusOK {
		t.Fatalf("delete chore failed: %d %s", delRes.Code, delRes.Body.String())
	}
}
