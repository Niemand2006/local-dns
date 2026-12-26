package main

import (
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"local-dns/internal/license"
)

//go:embed ui.html
var uiHTML []byte

const (
	keygenCSRFHeader = "X-Requested-With"
	keygenCSRFValue  = "LocalDNS-Keygen"
)

type keygenUIServer struct {
	mu      sync.Mutex
	keyPath string
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func newKeygenUIHandler(initialKeyPath string) http.Handler {
	kp := strings.TrimSpace(initialKeyPath)
	if kp == "" {
		kp = "license-private.key"
	}
	srv := &keygenUIServer{keyPath: kp}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", srv.handleIndex)
	mux.HandleFunc("GET /api/state", srv.handleState)
	mux.HandleFunc("POST /api/init", srv.handleInit)
	mux.HandleFunc("POST /api/select-key", srv.handleSelectKey)
	mux.HandleFunc("POST /api/sign", srv.handleSign)
	mux.HandleFunc("POST /api/batch", srv.handleBatch)
	mux.HandleFunc("POST /api/verify", srv.handleVerify)
	return keygenSecurityMiddleware(mux)
}

func keygenSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
				if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
					writeKeygenError(w, http.StatusForbidden, "Cross-Site-Anfrage blockiert")
					return
				}
				if r.Header.Get(keygenCSRFHeader) != keygenCSRFValue {
					writeKeygenError(w, http.StatusForbidden, "Fehlender Sicherheits-Header (X-Requested-With: LocalDNS-Keygen)")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeKeygenJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeKeygenError(w http.ResponseWriter, code int, msg string) {
	writeKeygenJSON(w, code, map[string]any{"error": msg})
}

func decodeKeygenJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 256*1024))
	return dec.Decode(dst)
}

func (s *keygenUIServer) stateSnapshot() map[string]any {
	s.mu.Lock()
	kp := s.keyPath
	s.mu.Unlock()

	proFeatures, proLimits := license.DefaultTierFeatures(license.TierPro)
	bizFeatures, bizLimits := license.DefaultTierFeatures(license.TierBusiness)
	ownerFeatures, ownerLimits := license.DefaultTierFeatures(license.TierOwner)

	hasKey := false
	pubHex := ""
	keyErr := ""
	if priv, err := loadPrivateKey(kp); err == nil {
		hasKey = true
		pub := priv.Public().(ed25519.PublicKey)
		pubHex = hex.EncodeToString(pub)
	} else if !errors.Is(err, os.ErrNotExist) {
		keyErr = err.Error()
	}

	absPath := kp
	if abs, err := filepath.Abs(kp); err == nil {
		absPath = abs
	}

	return map[string]any{
		"key_path":                  absPath,
		"has_key":                   hasKey,
		"public_key_hex":            pubHex,
		"key_error":                 keyErr,
		"default_pro_features":      proFeatures,
		"default_pro_limits":        proLimits,
		"default_business_features": bizFeatures,
		"default_business_limits":   bizLimits,
		"default_owner_features":    ownerFeatures,
		"default_owner_limits":      ownerLimits,
	}
}

func (s *keygenUIServer) activePrivateKey() (ed25519.PrivateKey, string, error) {
	s.mu.Lock()
	kp := s.keyPath
	s.mu.Unlock()
	priv, err := loadPrivateKey(kp)
	if err != nil {
		return nil, kp, fmt.Errorf("kein gültiger Private Key unter %s geladen (%v)", kp, err)
	}
	return priv, kp, nil
}

func (s *keygenUIServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(uiHTML)
}

func (s *keygenUIServer) handleState(w http.ResponseWriter, r *http.Request) {
	writeKeygenJSON(w, http.StatusOK, s.stateSnapshot())
}

func (s *keygenUIServer) handleSelectKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyPath string `json:"key_path"`
	}
	if err := decodeKeygenJSON(r, &body); err != nil {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	kp := strings.TrimSpace(body.KeyPath)
	if kp == "" {
		writeKeygenError(w, http.StatusBadRequest, "Dateipfad darf nicht leer sein")
		return
	}
	s.mu.Lock()
	s.keyPath = kp
	s.mu.Unlock()
	writeKeygenJSON(w, http.StatusOK, s.stateSnapshot())
}

func (s *keygenUIServer) handleInit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyPath string `json:"key_path"`
		Force   bool   `json:"force"`
	}
	if err := decodeKeygenJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	kp := strings.TrimSpace(body.KeyPath)
	if kp == "" {
		kp = s.keyPath
	}
	s.mu.Unlock()

	if !body.Force {
		if _, err := os.Stat(kp); err == nil {
			writeKeygenError(w, http.StatusConflict, fmt.Sprintf("%s existiert bereits — zum Überschreiben bestätigen", kp))
			return
		}
	}
	if dir := filepath.Dir(kp); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			writeKeygenError(w, http.StatusInternalServerError, fmt.Sprintf("Ordner konnte nicht erstellt werden: %v", err))
			return
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		writeKeygenError(w, http.StatusInternalServerError, err.Error())
		return
	}
	seedHex := hex.EncodeToString(priv.Seed()) + "\n"
	if err := os.WriteFile(kp, []byte(seedHex), 0o600); err != nil {
		writeKeygenError(w, http.StatusInternalServerError, fmt.Sprintf("Private Key konnte nicht gespeichert werden: %v", err))
		return
	}
	s.mu.Lock()
	s.keyPath = kp
	s.mu.Unlock()
	writeKeygenJSON(w, http.StatusOK, s.stateSnapshot())
}

type uiSignRequest struct {
	Tier      string          `json:"tier"`
	Email     string          `json:"email"`
	ID        string          `json:"id"`
	ExpiresAt string          `json:"expires_at"`
	Features  []string        `json:"features"`
	Limits    *license.Limits `json:"limits"`
}

func (s *keygenUIServer) handleSign(w http.ResponseWriter, r *http.Request) {
	priv, _, err := s.activePrivateKey()
	if err != nil {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	var body uiSignRequest
	if err := decodeKeygenJSON(r, &body); err != nil {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	tier := strings.ToLower(strings.TrimSpace(body.Tier))
	if tier != license.TierPro && tier != license.TierBusiness && tier != license.TierOwner {
		tier = license.TierPro
	}
	defFeatures, defLimits := license.DefaultTierFeatures(tier)
	features := body.Features
	if features == nil {
		features = defFeatures
	}
	limits := defLimits
	if body.Limits != nil {
		limits = *body.Limits
	}
	licID := strings.TrimSpace(body.ID)
	if licID == "" {
		licID = fmt.Sprintf("LDNS-%d-%s", time.Now().UTC().Year(), randomHex(4))
	}
	tok, err := license.Sign(license.Claims{
		ID:        licID,
		Tier:      tier,
		Email:     strings.TrimSpace(body.Email),
		ExpiresAt: strings.TrimSpace(body.ExpiresAt),
		Features:  features,
		Limits:    limits,
	}, priv)
	if err != nil {
		writeKeygenError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pub := priv.Public().(ed25519.PublicKey)
	st, _ := license.VerifyWithPublicKey(tok, pub, time.Now())
	writeKeygenJSON(w, http.StatusOK, map[string]any{
		"key":    tok,
		"status": st,
	})
}

func (s *keygenUIServer) handleBatch(w http.ResponseWriter, r *http.Request) {
	priv, _, err := s.activePrivateKey()
	if err != nil {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	var body struct {
		Tier      string          `json:"tier"`
		Count     int             `json:"count"`
		Prefix    string          `json:"prefix"`
		ExpiresAt string          `json:"expires_at"`
		Features  []string        `json:"features"`
		Limits    *license.Limits `json:"limits"`
	}
	if err := decodeKeygenJSON(r, &body); err != nil {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Count <= 0 || body.Count > 10000 {
		writeKeygenError(w, http.StatusBadRequest, "Anzahl muss zwischen 1 und 10000 liegen")
		return
	}
	tier := strings.ToLower(strings.TrimSpace(body.Tier))
	if tier != license.TierPro && tier != license.TierBusiness && tier != license.TierOwner {
		tier = license.TierPro
	}
	prefix := strings.ToUpper(strings.TrimSpace(body.Prefix))
	if prefix == "" {
		prefix = "LDNS"
	}
	defFeatures, defLimits := license.DefaultTierFeatures(tier)
	features := body.Features
	if features == nil {
		features = defFeatures
	}
	limits := defLimits
	if body.Limits != nil {
		limits = *body.Limits
	}

	var b strings.Builder
	year := time.Now().UTC().Year()
	for i := 0; i < body.Count; i++ {
		tok, err := license.Sign(license.Claims{
			ID:        fmt.Sprintf("%s-%d-%04d-%s", prefix, year, i+1, randomHex(3)),
			Tier:      tier,
			ExpiresAt: strings.TrimSpace(body.ExpiresAt),
			Features:  features,
			Limits:    limits,
		}, priv)
		if err != nil {
			writeKeygenError(w, http.StatusInternalServerError, err.Error())
			return
		}
		b.WriteString(tok)
		b.WriteByte('\n')
	}

	filename := fmt.Sprintf("license-keys-%s-%d.txt", tier, body.Count)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (s *keygenUIServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		License      string `json:"license"`
		PublicKeyHex string `json:"public_key_hex"`
	}
	if err := decodeKeygenJSON(r, &body); err != nil {
		writeKeygenError(w, http.StatusBadRequest, err.Error())
		return
	}
	pubHex := strings.TrimSpace(body.PublicKeyHex)
	var pub ed25519.PublicKey
	if pubHex != "" {
		raw, err := hex.DecodeString(pubHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			writeKeygenError(w, http.StatusBadRequest, "Public Key muss 64 Hex-Zeichen lang sein")
			return
		}
		pub = ed25519.PublicKey(raw)
	} else {
		priv, _, err := s.activePrivateKey()
		if err != nil {
			writeKeygenError(w, http.StatusBadRequest, "Kein Public Key angegeben und kein aktiver Private Key geladen")
			return
		}
		pub = priv.Public().(ed25519.PublicKey)
	}
	st, verr := license.VerifyWithPublicKey(body.License, pub, time.Now())
	errMsg := ""
	if verr != nil {
		errMsg = verr.Error()
	}
	writeKeygenJSON(w, http.StatusOK, map[string]any{
		"valid":  verr == nil && st.Active,
		"status": st,
		"error":  errMsg,
	})
}

func openBrowser(urlStr string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", urlStr)
	case "darwin":
		cmd = exec.Command("open", urlStr)
	default:
		cmd = exec.Command("xdg-open", urlStr)
	}
	_ = cmd.Start()
}

func runUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8787", "Lokale Adresse (nur Loopback: 127.0.0.1 / localhost / ::1)")
	keyPath := fs.String("key", "license-private.key", "Pfad zum geheimen Ed25519 Private Key")
	noOpen := fs.Bool("no-open", false, "Browser nicht automatisch öffnen")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isLoopbackAddr(*addr) {
		return fmt.Errorf("aus Sicherheitsgründen darf die Keygen-UI nur auf Loopback gebunden werden (z. B. 127.0.0.1:8787), nicht %q", *addr)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("lokaler Port %s nicht verfügbar: %w", *addr, err)
	}
	urlStr := "http://" + *addr
	fmt.Println("============================================================")
	fmt.Println(" LocalDNS Offline-Lizenzkey-Generator (nur lokal erreichbar)")
	fmt.Printf(" Browser-URL: %s\n", urlStr)
	fmt.Printf(" Key-Datei:   %s\n", *keyPath)
	fmt.Println(" Beenden mit: Strg+C")
	fmt.Println("============================================================")
	if !*noOpen {
		go func() {
			time.Sleep(250 * time.Millisecond)
			openBrowser(urlStr)
		}()
	}
	httpSrv := &http.Server{
		Handler:           newKeygenUIHandler(*keyPath),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return httpSrv.Serve(ln)
}
