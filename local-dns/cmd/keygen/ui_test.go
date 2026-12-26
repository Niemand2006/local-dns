package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsLoopbackAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787"} {
		if !isLoopbackAddr(ok) {
			t.Errorf("expected loopback addr %q to be allowed", ok)
		}
	}
	for _, bad := range []string{"0.0.0.0:8787", "192.168.1.5:8787", ":8787", "invalid"} {
		if isLoopbackAddr(bad) {
			t.Errorf("expected non-loopback addr %q to be rejected", bad)
		}
	}
}

func TestKeygenUIEndToEnd(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "test-private.key")
	h := newKeygenUIHandler(keyPath)

	postJSON := func(path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(keygenCSRFHeader, keygenCSRFValue)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// CSRF check rejects missing header
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/init", strings.NewReader("{}"))
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", noCSRFRec.Code)
	}

	// Init keypair
	initRec := postJSON("/api/init", map[string]any{"key_path": keyPath})
	if initRec.Code != http.StatusOK {
		t.Fatalf("init failed: %d %s", initRec.Code, initRec.Body.String())
	}

	// Get state
	stReq := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	var st map[string]any
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	pubHex, _ := st["public_key_hex"].(string)
	if st["has_key"] != true || len(pubHex) != 64 {
		t.Fatalf("unexpected state: %+v", st)
	}

	// Sign single key
	signRec := postJSON("/api/sign", map[string]any{
		"tier":  "pro",
		"email": "test@example.de",
	})
	if signRec.Code != http.StatusOK {
		t.Fatalf("sign failed: %d %s", signRec.Code, signRec.Body.String())
	}
	var signOut struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(signRec.Body.Bytes(), &signOut); err != nil || !strings.HasPrefix(signOut.Key, "LDNS1.") {
		t.Fatalf("unexpected signed key: %q err=%v", signOut.Key, err)
	}

	// Verify valid key
	verRec := postJSON("/api/verify", map[string]any{"license": signOut.Key})
	var verOut struct {
		Valid bool `json:"valid"`
	}
	if err := json.Unmarshal(verRec.Body.Bytes(), &verOut); err != nil || !verOut.Valid {
		t.Fatalf("expected valid verify result, got %s", verRec.Body.String())
	}

	// Verify tampered key rejected
	badRec := postJSON("/api/verify", map[string]any{"license": signOut.Key + "x"})
	var badOut struct {
		Valid bool `json:"valid"`
	}
	if err := json.Unmarshal(badRec.Body.Bytes(), &badOut); err != nil || badOut.Valid {
		t.Fatalf("expected tampered key rejected, got %s", badRec.Body.String())
	}

	// Batch 5 unique keys
	batchRec := postJSON("/api/batch", map[string]any{"tier": "pro", "count": 5, "prefix": "POOL"})
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch failed: %d %s", batchRec.Code, batchRec.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(batchRec.Body.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 batch keys, got %d", len(lines))
	}
	seen := map[string]bool{}
	for _, line := range lines {
		if !strings.HasPrefix(line, "LDNS1.") || seen[line] {
			t.Fatalf("invalid or duplicate batch key: %q", line)
		}
		seen[line] = true
	}

	// Sign and verify owner key
	ownerSignRec := postJSON("/api/sign", map[string]any{"tier": "owner", "email": "owner@local"})
	if ownerSignRec.Code != http.StatusOK {
		t.Fatalf("owner sign failed: %d %s", ownerSignRec.Code, ownerSignRec.Body.String())
	}
	var ownerSignOut struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(ownerSignRec.Body.Bytes(), &ownerSignOut); err != nil {
		t.Fatal(err)
	}
	ownerVerRec := postJSON("/api/verify", map[string]any{"license": ownerSignOut.Key})
	var ownerVerOut struct {
		Valid  bool `json:"valid"`
		Status struct {
			IsOwner bool   `json:"is_owner"`
			Tier    string `json:"tier"`
		} `json:"status"`
	}
	if err := json.Unmarshal(ownerVerRec.Body.Bytes(), &ownerVerOut); err != nil || !ownerVerOut.Valid || !ownerVerOut.Status.IsOwner || ownerVerOut.Status.Tier != "owner" {
		t.Fatalf("expected valid owner verify result, got %s", ownerVerRec.Body.String())
	}
}
