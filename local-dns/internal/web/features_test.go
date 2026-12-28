package web

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local-dns/internal/blocklist"
	"local-dns/internal/config"
	"local-dns/internal/devices"
	"local-dns/internal/dnsserver"
	"local-dns/internal/notify"
	"local-dns/internal/proxy"
	"local-dns/internal/querylog"
	"local-dns/internal/tlsmanager"
)

func newTestFeatureServer(t *testing.T) (*Server, *config.Store, *querylog.Log) {
	t.Helper()
	tmp := t.TempDir()
	store, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	bl := blocklist.NewManager(store)
	devMgr := devices.NewManager(store)
	devMgr.Rebuild()
	ql := querylog.New(200)
	dnsSrv := dnsserver.New(":0", store, bl, devMgr, ql)
	notifier := notify.New(store)
	tlsMgr := tlsmanager.New(store)
	proxyRouter := proxy.New(store, notifier)
	srv, err := New(":0", store, bl, devMgr, dnsSrv, tlsMgr, proxyRouter, notifier, ql)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	return srv, store, ql
}

func TestScopedAPITokensAndMiddleware(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)

	// Enable password auth so unauthenticated requests are rejected.
	if err := store.Update(func(c *config.Config) error {
		c.Auth.Enabled = true
		c.Auth.Username = "admin"
		c.Auth.PasswordHash = "$2a$10$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		return nil
	}); err != nil {
		t.Fatalf("enable auth: %v", err)
	}

	// Create token via handler directly.
	body := bytes.NewBufferString(`{"name":"Home Assistant","scopes":["read:status","write:pause"]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", body)
	rec := httptest.NewRecorder()
	srv.handleCreateAPIToken(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Token string `json:"token"`
		Entry struct {
			ID string `json:"id"`
		} `json:"entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !strings.HasPrefix(created.Token, "ldns_") {
		t.Fatalf("unexpected token format: %q", created.Token)
	}

	// Verify plaintext token is NEVER persisted in config.
	snap := store.Snapshot()
	if len(snap.Auth.APITokens) != 1 || snap.Auth.APITokens[0].TokenHash == created.Token {
		t.Fatalf("token must be stored hashed only")
	}

	// Allowed GET /api/status with Bearer token.
	r1 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	r1.RemoteAddr = "192.168.1.50:12345"
	r1.Header.Set("Authorization", "Bearer "+created.Token)
	w1 := httptest.NewRecorder()
	srv.handler.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("GET /api/status with valid token got %d: %s", w1.Code, w1.Body.String())
	}

	// Forbidden GET /api/queries (missing read:queries scope).
	r2 := httptest.NewRequest(http.MethodGet, "/api/queries", nil)
	r2.RemoteAddr = "192.168.1.50:12345"
	r2.Header.Set("Authorization", "Bearer "+created.Token)
	w2 := httptest.NewRecorder()
	srv.handler.ServeHTTP(w2, r2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("GET /api/queries without scope expected 403, got %d", w2.Code)
	}

	// Allowed POST /api/blocking/pause with Bearer token (no cookie/CSRF header needed).
	r3 := httptest.NewRequest(http.MethodPost, "/api/blocking/pause", bytes.NewBufferString(`{"duration_seconds":60}`))
	r3.RemoteAddr = "192.168.1.50:12345"
	r3.Header.Set("Authorization", "Bearer "+created.Token)
	w3 := httptest.NewRecorder()
	srv.handler.ServeHTTP(w3, r3)
	if w3.Code != http.StatusOK {
		t.Fatalf("POST /api/blocking/pause with valid scope got %d: %s", w3.Code, w3.Body.String())
	}

	// Revoke token and confirm 401 afterwards.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/auth/tokens/"+created.Entry.ID, nil)
	delReq.SetPathValue("id", created.Entry.ID)
	delRec := httptest.NewRecorder()
	srv.handleDeleteAPIToken(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete token got %d", delRec.Code)
	}
	r4 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	r4.RemoteAddr = "192.168.1.50:12345"
	r4.Header.Set("Authorization", "Bearer "+created.Token)
	w4 := httptest.NewRecorder()
	srv.handler.ServeHTTP(w4, r4)
	if w4.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token expected 401, got %d", w4.Code)
	}
}

func TestDiagnoseClient(t *testing.T) {
	srv, _, ql := newTestFeatureServer(t)
	now := time.Now()
	ql.Record(querylog.Entry{Timestamp: now.Add(-120 * time.Second), ClientIP: "192.168.1.42", Domain: "old.example.com", QueryType: "A", Status: "blocked", Reason: "OISD"})
	ql.Record(querylog.Entry{Timestamp: now.Add(-10 * time.Second), ClientIP: "192.168.1.42", Domain: "ads.example.com", QueryType: "A", Status: "blocked", Reason: "OISD"})
	ql.Record(querylog.Entry{Timestamp: now.Add(-5 * time.Second), ClientIP: "192.168.1.42", Domain: "ads.example.com", QueryType: "AAAA", Status: "blocked", Reason: "OISD"})
	ql.Record(querylog.Entry{Timestamp: now.Add(-4 * time.Second), ClientIP: "192.168.1.42", Domain: "ok.example.com", QueryType: "A", Status: "allowed"})

	req := httptest.NewRequest(http.MethodGet, "/api/clients/diagnose?client=192.168.1.42&window_sec=60", nil)
	rec := httptest.NewRecorder()
	srv.handleDiagnoseClient(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("diagnose status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total   int               `json:"total"`
		Domains []diagnosedDomain `json:"domains"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Total != 2 || len(resp.Domains) != 1 || resp.Domains[0].Domain != "ads.example.com" || resp.Domains[0].Count != 2 {
		t.Fatalf("unexpected diagnose response: %+v", resp)
	}
}

func TestConfigAuditMasksSecrets(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	if err := store.Update(func(c *config.Config) error {
		c.BlockMode = config.BlockModeNXDomain
		c.Notify.NtfyToken = "super-secret-token-value"
		return nil
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	// OnChange callbacks run in a goroutine; wait briefly.
	deadline := time.Now().Add(2 * time.Second)
	var entries []AuditEntry
	for time.Now().Before(deadline) {
		entries = srv.audit.List()
		if len(entries) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(entries) == 0 {
		t.Fatalf("expected audit entry to be recorded")
	}
	raw, _ := json.Marshal(entries)
	if strings.Contains(string(raw), "super-secret-token-value") {
		t.Fatalf("secret leaked into audit log: %s", string(raw))
	}
}

func TestProbeLiveTLSTarget(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	target := config.CertDeployTarget{
		ID:   "test",
		Name: "Test Host",
		Type: config.DeployTypeWebhook,
		URL:  ts.URL,
	}
	res := probeLiveTLSTarget(context.Background(), target, leafPEM)
	if !res.Reachable {
		t.Fatalf("expected reachable, got err=%s", res.Error)
	}
	if !res.MatchesLocal {
		t.Fatalf("expected MatchesLocal=true, live=%s local=%s", res.FingerprintSHA256, res.LocalFingerprint)
	}

	// Default port mapping checks
	for _, tc := range []struct {
		typ  string
		want int
	}{
		{config.DeployTypeFritzBox, 443},
		{config.DeployTypeSynology, 5001},
		{config.DeployTypeProxmox, 8006},
	} {
		_, p, err := resolveDeployTargetHostPort(config.CertDeployTarget{Name: "x", Type: tc.typ, URL: "https://example.local"})
		if err != nil || p != tc.want {
			t.Fatalf("type %s expected port %d, got %d err=%v", tc.typ, tc.want, p, err)
		}
	}
}

func TestPauseGroupEndpoint(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{{ID: "kids", Name: "Kinder"}}
		return nil
	}); err != nil {
		t.Fatalf("seed group: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/groups/kids/pause", bytes.NewBufferString(`{"minutes":15}`))
	req.SetPathValue("id", "kids")
	rec := httptest.NewRecorder()
	srv.handlePauseGroup(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pause group status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		BypassUntil string         `json:"bypass_until"`
		Groups      []config.Group `json:"groups"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.BypassUntil == "" || len(resp.Groups) != 1 || resp.Groups[0].BypassUntil == "" {
		t.Fatalf("expected bypass_until to be set, got %+v", resp)
	}
	if _, err := time.Parse(time.RFC3339, resp.BypassUntil); err != nil {
		t.Fatalf("bypass_until not valid RFC3339: %q (%v)", resp.BypassUntil, err)
	}

	// Resume group with minutes: 0
	req2 := httptest.NewRequest(http.MethodPost, "/api/groups/kids/pause", bytes.NewBufferString(`{"minutes":0}`))
	req2.SetPathValue("id", "kids")
	rec2 := httptest.NewRecorder()
	srv.handlePauseGroup(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("resume group status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if store.Snapshot().Groups[0].BypassUntil != "" {
		t.Fatalf("expected bypass_until cleared after minutes=0")
	}
}

func TestGroupTimeBudgetEndpointsAndTokenScopes(t *testing.T) {
	srv, store, _ := newTestFeatureServer(t)
	if err := store.Update(func(c *config.Config) error {
		c.Groups = []config.Group{{ID: "kids", Name: "Kinder"}}
		return nil
	}); err != nil {
		t.Fatalf("seed group: %v", err)
	}

	// 1. Save time budget via PUT /api/groups/{id}/budgets
	saveBody := `{"time_budgets":[{"name":"Gaming & Video","services":["youtube","invalid_svc"],"custom_domains":["poki.com"],"daily_minutes":30,"enabled":true,"notify_on_exhausted":true}]}`
	req := httptest.NewRequest(http.MethodPut, "/api/groups/kids/budgets", bytes.NewBufferString(saveBody))
	req.SetPathValue("id", "kids")
	rec := httptest.NewRecorder()
	srv.handleSaveGroupBudgets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save budgets status=%d body=%s", rec.Code, rec.Body.String())
	}
	var saveResp struct {
		Budgets []struct {
			BudgetID     string   `json:"budget_id"`
			Services     []string `json:"services"`
			LimitMinutes int      `json:"limit_minutes"`
		} `json:"budgets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saveResp); err != nil {
		t.Fatalf("unmarshal saveResp: %v", err)
	}
	if len(saveResp.Budgets) != 1 || saveResp.Budgets[0].LimitMinutes != 30 || len(saveResp.Budgets[0].Services) != 1 || saveResp.Budgets[0].Services[0] != "youtube" {
		t.Fatalf("unexpected saved budget: %+v", saveResp.Budgets)
	}
	budgetID := saveResp.Budgets[0].BudgetID

	// 2. Grant +15m bonus
	bonusReq := httptest.NewRequest(http.MethodPost, "/api/groups/kids/budgets/"+budgetID+"/bonus", bytes.NewBufferString(`{"minutes":15}`))
	bonusReq.SetPathValue("id", "kids")
	bonusReq.SetPathValue("budgetId", budgetID)
	bonusRec := httptest.NewRecorder()
	srv.handleGroupBudgetBonus(bonusRec, bonusReq)
	if bonusRec.Code != http.StatusOK {
		t.Fatalf("bonus status=%d body=%s", bonusRec.Code, bonusRec.Body.String())
	}
	var bonusResp struct {
		BonusMinutes int `json:"bonus_minutes"`
	}
	_ = json.Unmarshal(bonusRec.Body.Bytes(), &bonusResp)
	if bonusResp.BonusMinutes != 15 {
		t.Fatalf("expected bonus_minutes=15, got %d", bonusResp.BonusMinutes)
	}

	// 3. Reset budget usage
	resetReq := httptest.NewRequest(http.MethodPost, "/api/groups/kids/budgets/"+budgetID+"/reset", bytes.NewBufferString(`{}`))
	resetReq.SetPathValue("id", "kids")
	resetReq.SetPathValue("budgetId", budgetID)
	resetRec := httptest.NewRecorder()
	srv.handleGroupBudgetReset(resetRec, resetReq)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", resetRec.Code, resetRec.Body.String())
	}

	// 4. GET /api/groups/budgets
	getReq := httptest.NewRequest(http.MethodGet, "/api/groups/budgets", nil)
	getRec := httptest.NewRecorder()
	srv.handleGetGroupBudgets(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get budgets status=%d", getRec.Code)
	}

	// 5. PUT /api/groups/{id} without time_budgets must preserve existing budgets
	updReq := httptest.NewRequest(http.MethodPut, "/api/groups/kids", bytes.NewBufferString(`{"name":"Kinder Neu"}`))
	updReq.SetPathValue("id", "kids")
	updRec := httptest.NewRecorder()
	srv.handleUpdateGroup(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update group status=%d body=%s", updRec.Code, updRec.Body.String())
	}
	if len(store.Snapshot().Groups[0].TimeBudgets) != 1 {
		t.Fatalf("expected existing TimeBudgets preserved on group update")
	}

	// 6. Verify API token scope mapping for new endpoints
	if got := requiredScopeForRequest(http.MethodGet, "/api/groups/budgets"); got != ScopeReadStatus {
		t.Fatalf("expected GET /api/groups/budgets -> %s, got %q", ScopeReadStatus, got)
	}
	for _, p := range []string{
		"/api/groups/kids/pause",
		"/api/groups/kids/focus",
		"/api/groups/kids/budgets/tb-1/bonus",
		"/api/groups/kids/budgets/tb-1/reset",
	} {
		if got := requiredScopeForRequest(http.MethodPost, p); got != ScopeWritePause {
			t.Fatalf("expected POST %s -> %s, got %q", p, ScopeWritePause, got)
		}
	}

	// 7. Verify /api/blocking/pause includes cluster_sync key cleanly
	pauseReq := httptest.NewRequest(http.MethodPost, "/api/blocking/pause", bytes.NewBufferString(`{"duration_seconds":60}`))
	pauseRec := httptest.NewRecorder()
	srv.handleBlockingPause(pauseRec, pauseReq)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("blocking pause status=%d body=%s", pauseRec.Code, pauseRec.Body.String())
	}
	if !bytes.Contains(pauseRec.Body.Bytes(), []byte(`"cluster_sync"`)) {
		t.Fatalf("expected cluster_sync key in pause response: %s", pauseRec.Body.String())
	}
}
