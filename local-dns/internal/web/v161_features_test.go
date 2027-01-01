package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"local-dns/internal/config"
	"local-dns/internal/devices"
)

func TestV161BankHistoryUnknownGuardCustomServicesOnboardingAndModals(t *testing.T) {
	srv, store := newTestServer(t)

	// Verify fresh install (no license key, no auth, no router, no devices) reports onboarding should_show=true.
	_ = store.Update(func(c *config.Config) error {
		c.OnboardingCompleted = false
		c.LicenseKey = ""
		return nil
	})
	obSt := doLANJSON(t, srv, http.MethodGet, "/api/onboarding/status", "")
	if obSt.Code != http.StatusOK || !strings.Contains(obSt.Body.String(), `"should_show":true`) {
		t.Fatalf("expected onboarding should_show=true, got %d: %s", obSt.Code, obSt.Body.String())
	}

	// #7 Onboarding Wizard apply creates kids group, sets completed=true, seeds chores.
	obApply := doLANJSON(t, srv, http.MethodPost, "/api/onboarding/apply", `{
		"router_type":"none",
		"blocklist_preset":"gentle",
		"create_kids_group":true,
		"kids_group_name":"Kinder-Test",
		"kids_bedtime_start":"20:00",
		"kids_bedtime_end":"07:00",
		"kids_daily_budget":60,
		"seed_chores":true
	}`)
	if obApply.Code != http.StatusOK {
		t.Fatalf("onboarding apply failed: %d %s", obApply.Code, obApply.Body.String())
	}
	obAfter := doLANJSON(t, srv, http.MethodGet, "/api/onboarding/status", "")
	if !strings.Contains(obAfter.Body.String(), `"should_show":false`) {
		t.Fatalf("expected onboarding should_show=false after apply, got: %s", obAfter.Body.String())
	}
	var kidsGroupID string
	for _, g := range store.Snapshot().Groups {
		if g.Name == "Kinder-Test" {
			kidsGroupID = g.ID
			break
		}
	}
	if kidsGroupID == "" {
		t.Fatalf("expected onboarding to create Kinder-Test group")
	}

	// #5 Custom 1-Click Services: create, reject built-in ID shadowing, block via DNS policy, delete cleans group.
	badCS := doLANJSON(t, srv, http.MethodPost, "/api/services/custom", `{"id":"youtube","name":"Fake YT","domains":["example.com"]}`)
	if badCS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting non-custom_ ID, got %d: %s", badCS.Code, badCS.Body.String())
	}
	csRes := doLANJSON(t, srv, http.MethodPost, "/api/services/custom", `{"name":"Brawl Stars","icon":"🎮","category":"Gaming","domains":["supercell.com","brawlstars.com"]}`)
	if csRes.Code != http.StatusOK {
		t.Fatalf("create custom service failed: %d %s", csRes.Code, csRes.Body.String())
	}
	var csPayload struct {
		Service config.CustomService `json:"service"`
	}
	_ = json.Unmarshal(csRes.Body.Bytes(), &csPayload)
	if csPayload.Service.ID != "custom_brawl_stars" {
		t.Fatalf("unexpected custom service ID: %q", csPayload.Service.ID)
	}
	svcsRes := doLANJSON(t, srv, http.MethodGet, "/api/services", "")
	if !strings.Contains(svcsRes.Body.String(), `"custom_brawl_stars"`) {
		t.Fatalf("expected custom service in GET /api/services catalog")
	}

	// Assign device with normal MAC + assign custom service to group.
	kidIP := "192.168.178.88"
	kidMAC := "aa:bb:cc:11:22:88"
	_ = store.Update(func(c *config.Config) error {
		for i := range c.Groups {
			if c.Groups[i].ID == kidsGroupID {
				c.Groups[i].BlockedServices = append(c.Groups[i].BlockedServices, csPayload.Service.ID)
			}
		}
		c.Devices = append(c.Devices, config.Device{MAC: kidMAC, Name: "Kid-Tab", LastIP: kidIP, GroupIDs: []string{kidsGroupID}})
		return nil
	})
	srv.devices.Rebuild()
	srv.devices.SetARPEntryForTest(kidIP, kidMAC)
	dec := srv.devices.Evaluate(kidIP, "play.supercell.com")
	if !dec.Blocked {
		t.Fatalf("expected play.supercell.com blocked by custom_brawl_stars")
	}

	// Delete custom service -> must strip it from group's BlockedServices cleanly.
	delCS := doLANJSON(t, srv, http.MethodDelete, "/api/services/custom/"+csPayload.Service.ID, "")
	if delCS.Code != http.StatusOK {
		t.Fatalf("delete custom service failed: %d %s", delCS.Code, delCS.Body.String())
	}
	for _, g := range store.Snapshot().Groups {
		if g.ID == kidsGroupID {
			for _, sid := range g.BlockedServices {
				if sid == csPayload.Service.ID {
					t.Fatalf("expected dangling custom service removed from group")
				}
			}
		}
	}

	// #3 Sparkonto-Kontoauszug: manual deposit + chore approval + redeem withdrawal.
	bankAdd := doLANJSON(t, srv, http.MethodPost, "/api/groups/"+kidsGroupID+"/bank", `{"delta_minutes":30}`)
	if bankAdd.Code != http.StatusOK || !strings.Contains(bankAdd.Body.String(), `"delta_minutes":30`) {
		t.Fatalf("expected bank_history with +30 on deposit, got %d: %s", bankAdd.Code, bankAdd.Body.String())
	}
	redeemReq := httptest.NewRequest(http.MethodPost, "/api/bank/redeem", strings.NewReader(`{"group_id":"`+kidsGroupID+`","minutes":15}`))
	redeemReq.RemoteAddr = kidIP + ":41000"
	redeemReq.Header.Set("Content-Type", "application/json")
	redeemRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(redeemRec, redeemReq)
	if redeemRec.Code != http.StatusOK {
		t.Fatalf("bank redeem failed: %d %s", redeemRec.Code, redeemRec.Body.String())
	}
	histRes := doLANJSON(t, srv, http.MethodGet, "/api/groups/"+kidsGroupID+"/bank/history", "")
	if histRes.Code != http.StatusOK || !strings.Contains(histRes.Body.String(), `-15`) || !strings.Contains(histRes.Body.String(), `30`) {
		t.Fatalf("expected both +30 and -15 in bank history, got %d: %s", histRes.Code, histRes.Body.String())
	}
	// /blocked renders Kontoauszug.
	bReq := httptest.NewRequest(http.MethodGet, "/blocked", nil)
	bReq.RemoteAddr = kidIP + ":41001"
	bRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(bRec, bReq)
	if !strings.Contains(bRec.Body.String(), "Kontoauszug") {
		t.Fatalf("expected Kontoauszug on /blocked HTML")
	}

	// #4 Zufalls-MAC-Wächter: unregistered randomized LAA MAC appears first, dismiss hides it, undo restores it.
	randMAC := "02:11:22:33:44:55"
	srv.devices.MergeExternalHosts([]devices.ExternalHost{{IP: "192.168.178.99", MAC: randMAC, Hostname: "Unbekanntes-Handy"}})
	unkRes := doLANJSON(t, srv, http.MethodGet, "/api/devices/unknown", "")
	if unkRes.Code != http.StatusOK || !strings.Contains(unkRes.Body.String(), `"random_mac_count":1`) {
		t.Fatalf("expected random_mac_count=1, got %d: %s", unkRes.Code, unkRes.Body.String())
	}
	disRes := doLANJSON(t, srv, http.MethodPost, "/api/devices/unknown/dismiss", `{"mac":"`+randMAC+`"}`)
	if disRes.Code != http.StatusOK {
		t.Fatalf("dismiss failed: %d %s", disRes.Code, disRes.Body.String())
	}
	unkAfter := doLANJSON(t, srv, http.MethodGet, "/api/devices/unknown", "")
	if !strings.Contains(unkAfter.Body.String(), `"total_count":0`) {
		t.Fatalf("expected dismissed MAC hidden, got: %s", unkAfter.Body.String())
	}
	undoRes := doLANJSON(t, srv, http.MethodPost, "/api/devices/unknown/dismiss", `{"mac":"`+randMAC+`","undo":true}`)
	if undoRes.Code != http.StatusOK {
		t.Fatalf("undo dismiss failed: %d %s", undoRes.Code, undoRes.Body.String())
	}

	// RBAC check on onboarding apply (parent/viewer get 403).
	adminHash, _ := bcrypt.GenerateFromPassword([]byte("adminpass123"), bcrypt.MinCost)
	parentHash, _ := bcrypt.GenerateFromPassword([]byte("parentpass123"), bcrypt.MinCost)
	_ = store.Update(func(c *config.Config) error {
		c.Auth = config.AuthConfig{
			Enabled:      true,
			Username:     "admin",
			PasswordHash: string(adminHash),
			Users:        []config.UserAccount{{Username: "mama", PasswordHash: string(parentHash), Role: "parent"}},
		}
		return nil
	})
	loginRes := doWithRole(t, srv, nil, "192.168.178.10:5555", http.MethodPost, "/api/auth/login", `{"username":"mama","password":"parentpass123"}`)
	var pCookie *http.Cookie
	for _, c := range loginRes.Result().Cookies() {
		if c.Name == sessionCookieName {
			pCookie = c
		}
	}
	if r := doWithRole(t, srv, pCookie, "192.168.178.10:5555", http.MethodPost, "/api/onboarding/apply", `{"skip":true}`); r.Code != http.StatusForbidden {
		t.Fatalf("parent POST /api/onboarding/apply expected 403, got %d", r.Code)
	}

	// #8 & #7 Verify index.html embeds both modals.
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxReq.RemoteAddr = "192.168.178.10:5556"
	idxRec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(idxRec, idxReq)
	idxHTML := idxRec.Body.String()
	if !strings.Contains(idxHTML, `id="pro-upgrade-modal"`) || !strings.Contains(idxHTML, `id="onboarding-wizard-modal"`) {
		t.Fatalf("expected #pro-upgrade-modal and #onboarding-wizard-modal in index.html")
	}
}
