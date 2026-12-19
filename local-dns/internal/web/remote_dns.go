package web

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"local-dns/internal/config"
	"local-dns/internal/dnsserver"
	"local-dns/internal/dyndns"
	"local-dns/internal/proxy"
)

const setupTokenTTL = 15 * time.Minute

type setupTokenEntry struct {
	clientID  string
	expiresAt time.Time
}

type setupTokenStore struct {
	mu     sync.Mutex
	tokens map[string]setupTokenEntry
}

func newSetupTokenStore() *setupTokenStore {
	return &setupTokenStore{tokens: make(map[string]setupTokenEntry)}
}

func (st *setupTokenStore) Issue(clientID string) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	tok := hex.EncodeToString(raw[:])
	now := time.Now().UTC()

	st.mu.Lock()
	for k, v := range st.tokens {
		if now.After(v.expiresAt) {
			delete(st.tokens, k)
		}
	}
	for len(st.tokens) >= 128 {
		var oldestKey string
		var oldestExp time.Time
		for k, v := range st.tokens {
			if oldestKey == "" || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(st.tokens, oldestKey)
	}
	st.tokens[tok] = setupTokenEntry{clientID: clientID, expiresAt: now.Add(setupTokenTTL)}
	st.mu.Unlock()
	return tok
}

func (st *setupTokenStore) Resolve(tok string) (string, bool) {
	if len(tok) != 32 {
		return "", false
	}
	now := time.Now().UTC()
	st.mu.Lock()
	defer st.mu.Unlock()
	entry, ok := st.tokens[tok]
	if !ok {
		return "", false
	}
	if now.After(entry.expiresAt) {
		delete(st.tokens, tok)
		return "", false
	}
	return entry.clientID, true
}

// effectiveRemoteBaseDomain resolves the base domain used for Android DoT SNI (<token>.<base>) and DoH URLs.
func effectiveRemoteBaseDomain(cfg config.Config) string {
	if d := strings.TrimPrefix(config.NormalizeDomain(cfg.RemoteDNS.BaseDomain), "*."); d != "" {
		return d
	}
	if d := cfg.TLS.PrimaryHost(); d != "" {
		return d
	}
	if d := strings.TrimPrefix(config.NormalizeDomain(cfg.DynDNS.Domain), "*."); d != "" {
		return d
	}
	return ""
}

func buildClientEndpoints(cfg config.Config, client config.RemoteDNSClient) (dotHost, dohURL, baseDomain string) {
	baseDomain = effectiveRemoteBaseDomain(cfg)
	if baseDomain == "" {
		return "", "", ""
	}
	dotHost = client.Token + "." + baseDomain

	httpsHost := cfg.TLS.PrimaryHost()
	if httpsHost == "" {
		httpsHost = baseDomain
	}
	_, httpsPort, _ := net.SplitHostPort(cfg.TLS.HTTPSAddr)
	hostPort := httpsHost
	if httpsPort != "" && httpsPort != "443" {
		hostPort = net.JoinHostPort(httpsHost, httpsPort)
	}
	dohURL = fmt.Sprintf("https://%s/dns-query/%s", hostPort, client.Token)
	return dotHost, dohURL, baseDomain
}

// generateQRSVG renders content as a crisp, self-contained SVG QR code (with white quiet zone for Dark & Light UIs).
func generateQRSVG(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	qr.DisableBorder = false
	bm := qr.Bitmap()
	size := len(bm)
	if size == 0 {
		return "", fmt.Errorf("leere QR-Bitmap")
	}

	var path strings.Builder
	for y := 0; y < size; y++ {
		row := bm[y]
		for x := 0; x < len(row); x++ {
			if row[x] {
				fmt.Fprintf(&path, "M%d,%dh1v1h-1z", x, y)
			}
		}
	}
	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR-Code">`+
			`<rect width="%d" height="%d" fill="#ffffff" rx="2"/>`+
			`<path d="%s" fill="#0b101b"/></svg>`,
		size, size, size, size, path.String(),
	), nil
}

// --- Remote DNS (DoT / DoH) REST API ---

func (s *Server) ApplyDoT() error {
	if s.dns == nil {
		return nil
	}
	if s.tlsMgr == nil {
		return s.dns.ApplyDoT(nil, nil)
	}
	var ipGuard func(string) (bool, string)
	if s.proxy != nil {
		ipGuard = s.proxy.CheckIPBlocked
		s.dns.SetSuspiciousCallback(s.proxy.RecordSuspicious)
	}
	return s.dns.ApplyDoT(s.tlsMgr.GetCertificate, ipGuard)
}

func (s *Server) handleGetRemoteDNS(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	baseDom := effectiveRemoteBaseDomain(cfg)

	var dotStatus dnsserver.DoTStatus
	stats := map[string]dnsserver.RemoteClientStats{}
	if s.dns != nil {
		dotStatus = s.dns.DoTStatus()
		stats = s.dns.RemoteStatsSnapshot()
	}

	type clientView struct {
		config.RemoteDNSClient
		DoTHost string                      `json:"dot_host"`
		DoHURL  string                      `json:"doh_url"`
		Stats   dnsserver.RemoteClientStats `json:"stats"`
	}

	clients := make([]clientView, 0, len(cfg.RemoteDNS.Clients))
	for _, c := range cfg.RemoteDNS.Clients {
		dotHost, dohURL, _ := buildClientEndpoints(cfg, c)
		clients = append(clients, clientView{
			RemoteDNSClient: c,
			DoTHost:         dotHost,
			DoHURL:          dohURL,
			Stats:           stats[c.ID],
		})
	}

	hasCert := false
	hasWildcard := false
	if s.tlsMgr != nil {
		hasCert = s.tlsMgr.HasAnyCert()
		if baseDom != "" {
			hasWildcard = s.tlsMgr.HasWildcardForDomain(baseDom)
		} else {
			st := s.tlsMgr.Status()
			for _, dn := range st.DNSNames {
				if strings.HasPrefix(dn, "*.") {
					hasWildcard = true
					break
				}
			}
			if !hasWildcard {
				for _, ms := range s.tlsMgr.ListManagedStatus() {
					if !ms.HasCert {
						continue
					}
					for _, dn := range ms.DNSNames {
						if strings.HasPrefix(dn, "*.") {
							hasWildcard = true
							break
						}
					}
					if hasWildcard {
						break
					}
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"doh_enabled":  cfg.RemoteDNS.DoHEnabled,
		"dot_enabled":  cfg.RemoteDNS.DoTEnabled,
		"dot_addr":     cfg.RemoteDNS.DoTAddr,
		"base_domain":  cfg.RemoteDNS.BaseDomain,
		"effective_bd": baseDom,
		"dot_status":   dotStatus,
		"has_cert":     hasCert,
		"has_wildcard": hasWildcard,
		"https_addr":   cfg.TLS.HTTPSAddr,
		"clients":      clients,
		"groups":       cfg.Groups,
	})
}

func (s *Server) handleUpdateRemoteDNSSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DoHEnabled bool   `json:"doh_enabled"`
		DoTEnabled bool   `json:"dot_enabled"`
		DoTAddr    string `json:"dot_addr"`
		BaseDomain string `json:"base_domain"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	dotAddr := strings.TrimSpace(body.DoTAddr)
	if dotAddr == "" {
		dotAddr = ":853"
	}
	normDoT, err := config.NormalizeListenAddr(dotAddr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "DoT-Port ungültig: "+err.Error())
		return
	}

	baseDom := strings.TrimPrefix(config.NormalizeDomain(body.BaseDomain), "*.")
	if baseDom != "" {
		if err := config.ValidateDomain(baseDom); err != nil {
			writeError(w, http.StatusBadRequest, "Basis-Domain ungültig: "+err.Error())
			return
		}
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.RemoteDNS.DoHEnabled = body.DoHEnabled
		c.RemoteDNS.DoTEnabled = body.DoTEnabled
		c.RemoteDNS.DoTAddr = normDoT
		c.RemoteDNS.BaseDomain = baseDom
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	warning := ""
	if err := s.ApplyDoT(); err != nil {
		warning = err.Error()
	}

	// Return updated view with optional warning
	cfg := s.store.Snapshot()
	var dotStatus dnsserver.DoTStatus
	if s.dns != nil {
		dotStatus = s.dns.DoTStatus()
	}
	resp := map[string]any{
		"doh_enabled": cfg.RemoteDNS.DoHEnabled,
		"dot_enabled": cfg.RemoteDNS.DoTEnabled,
		"dot_addr":    cfg.RemoteDNS.DoTAddr,
		"base_domain": cfg.RemoteDNS.BaseDomain,
		"dot_status":  dotStatus,
	}
	if warning != "" {
		resp["warning"] = warning
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpsertRemoteDNSClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		GroupIDs []string `json:"group_ids"`
		Enabled  *bool    `json:"enabled,omitempty"`
		Notes    string   `json:"notes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Gerätename darf nicht leer sein")
		return
	}

	var saved config.RemoteDNSClient
	if err := s.store.Update(func(c *config.Config) error {
		if body.ID != "" {
			for i := range c.RemoteDNS.Clients {
				if c.RemoteDNS.Clients[i].ID == body.ID {
					c.RemoteDNS.Clients[i].Name = name
					c.RemoteDNS.Clients[i].Notes = strings.TrimSpace(body.Notes)
					if body.GroupIDs != nil {
						c.RemoteDNS.Clients[i].GroupIDs = body.GroupIDs
					}
					if body.Enabled != nil {
						c.RemoteDNS.Clients[i].Enabled = *body.Enabled
					}
					saved = c.RemoteDNS.Clients[i]
					return nil
				}
			}
		}

		tok, err := config.GenerateRemoteToken()
		if err != nil {
			return err
		}
		enabled := true
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		groupIDs := body.GroupIDs
		if groupIDs == nil {
			groupIDs = []string{}
		}
		saved = config.RemoteDNSClient{
			ID:        makeUniqueRemoteClientID(name, c.RemoteDNS.Clients),
			Name:      name,
			Token:     tok,
			GroupIDs:  groupIDs,
			Enabled:   enabled,
			Notes:     strings.TrimSpace(body.Notes),
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		c.RemoteDNS.Clients = append(c.RemoteDNS.Clients, saved)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"client": saved})
}

func (s *Server) handleToggleRemoteDNSClient(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	found := false
	if err := s.store.Update(func(c *config.Config) error {
		for i := range c.RemoteDNS.Clients {
			if c.RemoteDNS.Clients[i].ID == id {
				c.RemoteDNS.Clients[i].Enabled = body.Enabled
				found = true
				break
			}
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Gerät nicht gefunden")
		return
	}
	s.handleGetRemoteDNS(w, r)
}

func (s *Server) handleRotateRemoteDNSClientToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	newTok, err := config.GenerateRemoteToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Token konnte nicht erzeugt werden")
		return
	}
	found := false
	if err := s.store.Update(func(c *config.Config) error {
		for i := range c.RemoteDNS.Clients {
			if c.RemoteDNS.Clients[i].ID == id {
				c.RemoteDNS.Clients[i].Token = newTok
				found = true
				break
			}
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Gerät nicht gefunden")
		return
	}
	s.handleGetRemoteDNS(w, r)
}

func (s *Server) handleDeleteRemoteDNSClient(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.Update(func(c *config.Config) error {
		next := make([]config.RemoteDNSClient, 0, len(c.RemoteDNS.Clients))
		for _, cl := range c.RemoteDNS.Clients {
			if cl.ID != id {
				next = append(next, cl)
			}
		}
		c.RemoteDNS.Clients = next
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetRemoteDNS(w, r)
}

// handleGetRemoteDNSClientQR returns locally generated SVG QR codes for Android DoT hostname,
// temporary mobile setup page (1-tap copy on smartphone), and direct iOS .mobileconfig profile.
func (s *Server) handleGetRemoteDNSClientQR(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	cfg := s.store.Snapshot()
	var client config.RemoteDNSClient
	found := false
	for _, c := range cfg.RemoteDNS.Clients {
		if c.ID == id {
			client = c
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "Gerät nicht gefunden")
		return
	}

	dotHost, dohURL, baseDom := buildClientEndpoints(cfg, client)
	if dotHost == "" {
		writeError(w, http.StatusBadRequest, "Bitte zuerst eine Basis-Domain (z. B. meinedomain.de) eintragen")
		return
	}

	// Issue a short-lived 15-minute mobile setup URL so the user can scan from PC and tap "Copy" on Android/iOS.
	setupTok := s.setupTokens.Issue(client.ID)
	setupBase := s.determineSetupBaseURL(r, cfg)
	setupURL := setupBase + "/setup/" + setupTok
	iosProfileURL := setupBase + "/setup/" + setupTok + "/profile.mobileconfig"

	androidSVG, err := generateQRSVG(dotHost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "QR-Code Fehler: "+err.Error())
		return
	}
	setupSVG, err := generateQRSVG(setupURL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Setup-QR Fehler: "+err.Error())
		return
	}
	iosSVG, err := generateQRSVG(iosProfileURL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "iOS-QR Fehler: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"client":          client,
		"base_domain":     baseDom,
		"dot_host":        dotHost,
		"doh_url":         dohURL,
		"setup_url":       setupURL,
		"ios_profile_url": iosProfileURL,
		"qr_android_svg":  androidSVG,
		"qr_setup_svg":    setupSVG,
		"qr_ios_svg":      iosSVG,
		"expires_minutes": int(setupTokenTTL.Minutes()),
	})
}

func (s *Server) determineSetupBaseURL(r *http.Request, cfg config.Config) string {
	// 1. If the admin UI is accessed through a reverse proxy (e.g. Caddy on OPNsense) over HTTPS,
	// honor X-Forwarded-Proto / X-Forwarded-Host from private/LAN proxy peers.
	if isPrivateOrLoopback(r.RemoteAddr) {
		xfProto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		if xfProto == "https" {
			host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
			if host == "" {
				host = strings.TrimSpace(r.Host)
			}
			if host != "" && !strings.ContainsAny(host, " \t\r\n/@\\") {
				return "https://" + host
			}
		}
	}

	// 2. If the current request itself arrived over HTTPS, reuse its exact HTTPS host.
	if r.TLS != nil && r.Host != "" && !strings.ContainsAny(r.Host, " \t\r\n/@\\") {
		return "https://" + r.Host
	}

	// 3. If LocalDNS's built-in HTTPS listener is enabled (including Wildcard *.domain certs),
	// build the canonical https:// URL using the configured domain or base domain.
	if cfg.TLS.Enabled {
		tlsHost := cfg.TLS.PrimaryHost()
		if tlsHost == "" {
			tlsHost = effectiveRemoteBaseDomain(cfg)
		}
		if tlsHost != "" {
			_, httpsPort, _ := net.SplitHostPort(cfg.TLS.HTTPSAddr)
			hp := tlsHost
			if httpsPort != "" && httpsPort != "443" {
				hp = net.JoinHostPort(hp, httpsPort)
			}
			return "https://" + hp
		}
	}

	// 4. Fallback to LAN IP + admin web port so a phone in the same Wi-Fi can open the setup page immediately.
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@\\") {
		host = "localhost"
	}
	if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") {
		if lanIP := proxy.DetectLocalIP(); lanIP != "" {
			_, port, _ := net.SplitHostPort(cfg.WebAddr)
			if port != "" && port != "80" {
				host = net.JoinHostPort(lanIP, port)
			} else {
				host = lanIP
			}
		}
	}
	return "http://" + host
}

func (s *Server) handleDownloadMobileConfig(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	s.serveMobileConfigForClientID(w, r, id)
}

func (s *Server) serveMobileConfigForClientID(w http.ResponseWriter, r *http.Request, clientID string) {
	cfg := s.store.Snapshot()
	var client config.RemoteDNSClient
	found := false
	for _, c := range cfg.RemoteDNS.Clients {
		if c.ID == clientID && c.Enabled {
			client = c
			found = true
			break
		}
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	_, dohURL, baseDom := buildClientEndpoints(cfg, client)
	if dohURL == "" {
		http.Error(w, "Basis-Domain nicht konfiguriert", http.StatusBadRequest)
		return
	}

	plist := buildAppleMobileConfig(client, dohURL, baseDom)
	filename := fmt.Sprintf("localdns-%s.mobileconfig", client.ID)
	w.Header().Set("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(plist))
}

func buildAppleMobileConfig(client config.RemoteDNSClient, dohURL, baseDomain string) string {
	uuid1 := randomUUIDv4()
	uuid2 := randomUUIDv4()
	displayName := fmt.Sprintf("LocalDNS (%s)", client.Name)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>%s</string>
      </dict>
      <key>PayloadDescription</key>
      <string>Verschluesseltes DNS-over-HTTPS ueber deinen eigenen LocalDNS-Server</string>
      <key>PayloadDisplayName</key>
      <string>%s</string>
      <key>PayloadIdentifier</key>
      <string>de.localdns.profile.%s.dns</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>%s</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>LocalDNS AdBlocker fuer unterwegs (%s)</string>
  <key>PayloadDisplayName</key>
  <string>%s</string>
  <key>PayloadIdentifier</key>
  <string>de.localdns.profile.%s</string>
  <key>PayloadOrganization</key>
  <string>%s</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>%s</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`,
		html.EscapeString(dohURL),
		html.EscapeString(displayName),
		html.EscapeString(client.ID),
		uuid1,
		html.EscapeString(baseDomain),
		html.EscapeString(displayName),
		html.EscapeString(client.ID),
		html.EscapeString(baseDomain),
		uuid2,
	)
}

func randomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// handlePublicMobileSetup serves the short-lived, smartphone-friendly 1-tap copy & iOS install page
// under /setup/<setupToken> and /setup/<setupToken>/profile.mobileconfig without requiring admin login.
func (s *Server) handlePublicMobileSetup(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/setup/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	setupTok := parts[0]
	clientID, ok := s.setupTokens.Resolve(setupTok)
	if !ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<!DOCTYPE html><html lang='de'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Link abgelaufen</title>" +
			"<style>body{font-family:system-ui,sans-serif;background:#070b14;color:#edf2fb;display:grid;place-items:center;min-height:100vh;margin:0;padding:20px}" +
			".box{background:#121a2c;border:1px solid rgba(148,163,184,0.2);border-radius:16px;padding:28px;max-width:420px;text-align:center}h1{font-size:19px;margin:0 0 10px;color:#fb7185}p{color:#8fa3bf;font-size:14px;line-height:1.5}</style></head>" +
			"<body><div class='box'><h1>Einrichtungs-Link abgelaufen</h1><p>Dieser QR-Code war 15 Minuten gültig. Öffne in LocalDNS einfach erneut „QR-Code &amp; Einrichtung“, um einen neuen Code anzuzeigen.</p></div></body></html>"))
		return
	}

	if len(parts) == 2 && parts[1] == "profile.mobileconfig" {
		s.serveMobileConfigForClientID(w, r, clientID)
		return
	}

	cfg := s.store.Snapshot()
	var client config.RemoteDNSClient
	found := false
	for _, c := range cfg.RemoteDNS.Clients {
		if c.ID == clientID && c.Enabled {
			client = c
			found = true
			break
		}
	}
	if !found {
		http.NotFound(w, r)
		return
	}

	dotHost, dohURL, _ := buildClientEndpoints(cfg, client)
	profileHref := "/setup/" + setupTok + "/profile.mobileconfig"

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LocalDNS Einrichtung — %s</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;padding:20px 16px 40px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#070b14;color:#edf2fb;line-height:1.5}
  .wrap{max-width:460px;margin:0 auto;display:flex;flex-direction:column;gap:16px}
  .head{text-align:center;padding:8px 0}
  .head h1{margin:0;font-size:21px;letter-spacing:-0.02em}
  .head p{margin:4px 0 0;color:#8fa3bf;font-size:13.5px}
  .card{background:rgba(18,26,44,0.92);border:1px solid rgba(148,163,184,0.18);border-radius:14px;padding:18px;display:flex;flex-direction:column;gap:12px}
  .card h2{margin:0;font-size:15.5px;display:flex;align-items:center;justify-content:space-between}
  .badge{font-size:11px;padding:2px 9px;border-radius:999px;background:rgba(56,189,248,0.16);color:#38bdf8;font-weight:600}
  .code-box{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13.5px;background:#0a101c;border:1px solid rgba(148,163,184,0.22);border-radius:10px;padding:12px;word-break:break-all;color:#38bdf8;user-select:all}
  .btn{display:flex;align-items:center;justify-content:center;width:100%%;padding:13px 16px;border-radius:10px;border:none;font:inherit;font-weight:650;font-size:14.5px;cursor:pointer;text-decoration:none;background:linear-gradient(135deg,#38bdf8,#0284c7);color:#fff}
  .btn-sec{background:rgba(148,163,184,0.12);border:1px solid rgba(148,163,184,0.25);color:#edf2fb}
  ol{margin:0;padding-left:20px;color:#9fb2cc;font-size:13.5px;display:flex;flex-direction:column;gap:6px}
  .hint{font-size:12px;color:#8fa3bf;text-align:center}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <h1>LocalDNS für unterwegs</h1>
    <p>Gerät: <strong>%s</strong></p>
  </div>

  <div class="card">
    <h2>Android — Privates DNS <span class="badge">DoT · Port 853</span></h2>
    <div class="code-box" id="android-host">%s</div>
    <button type="button" class="btn" data-copy-target="android-host">Android-Hostname kopieren</button>
    <ol>
      <li>Auf dem Handy <strong>Einstellungen</strong> öffnen.</li>
      <li><strong>Netzwerk &amp; Internet → Privates DNS</strong> (bei Samsung: <em>Verbindungen → Weitere Verbindungseinstellungen → Privates DNS</em>).</li>
      <li><strong>Hostname des privaten DNS-Anbieters</strong> wählen, kopierten Hostnamen einfügen &amp; <strong>Speichern</strong>.</li>
    </ol>
  </div>

  <div class="card">
    <h2>iPhone / iPad / macOS <span class="badge">DoH · 1-Tap</span></h2>
    <a class="btn" href="%s">Apple DNS-Profil (.mobileconfig) laden</a>
    <ol>
      <li>Auf „Laden“ &amp; „Erlauben“ tippen.</li>
      <li>In <strong>Einstellungen → Profil geladen</strong> (oder <em>Allgemein → VPN &amp; Geräteverwaltung</em>) installieren.</li>
    </ol>
  </div>

  <div class="card">
    <h2>Browser / Windows 11 <span class="badge">DoH · Port 443</span></h2>
    <div class="code-box" id="doh-url">%s</div>
    <button type="button" class="btn btn-sec" data-copy-target="doh-url">DoH-URL kopieren</button>
  </div>

  <div class="hint">Dieser Einrichtungs-Link läuft aus Sicherheitsgründen nach 15 Minuten automatisch ab.</div>
</div>
<script src="/setup.js"></script>
</body>
</html>`,
		html.EscapeString(client.Name),
		html.EscapeString(client.Name),
		html.EscapeString(dotHost),
		html.EscapeString(profileHref),
		html.EscapeString(dohURL),
	)
}

func makeUniqueRemoteClientID(name string, existing []config.RemoteDNSClient) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "device"
	}
	used := make(map[string]struct{}, len(existing))
	for _, c := range existing {
		used[c.ID] = struct{}{}
	}
	if _, ok := used[base]; !ok {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, ok := used[cand]; !ok {
			return cand
		}
	}
}

// --- Built-in DynDNS REST API ---

func (s *Server) handleGetDynDNS(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot().DynDNS
	hasToken := cfg.Token != ""
	safeCfg := cfg
	safeCfg.Token = ""

	var history []dyndns.UpdateRecord
	if s.dyndns != nil {
		history = s.dyndns.History()
	} else {
		history = []dyndns.UpdateRecord{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"config":    safeCfg,
		"has_token": hasToken,
		"history":   history,
	})
}

func (s *Server) handleUpdateDynDNS(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.DynDNSConfig
		ClearToken bool `json:"clear_token,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().DynDNS
	cand := body.DynDNSConfig
	if cand.Token == "" && !body.ClearToken {
		cand.Token = prev.Token
	}
	cand.LastIPv4 = prev.LastIPv4
	cand.LastIPv6 = prev.LastIPv6
	cand.LastUpdated = prev.LastUpdated
	cand.LastError = prev.LastError

	if err := config.ValidateDynDNSConfig(&cand); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.DynDNS = cand
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.handleGetDynDNS(w, r)
}

func (s *Server) handleRunDynDNSNow(w http.ResponseWriter, r *http.Request) {
	if s.dyndns == nil {
		writeError(w, http.StatusInternalServerError, "DynDNS-Updater nicht initialisiert")
		return
	}
	rec, err := s.dyndns.RunCheck(r.Context(), true)
	cfg := s.store.Snapshot().DynDNS
	hasToken := cfg.Token != ""
	cfg.Token = ""
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":     err.Error(),
			"record":    rec,
			"config":    cfg,
			"has_token": hasToken,
			"history":   s.dyndns.History(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"record":    rec,
		"config":    cfg,
		"has_token": hasToken,
		"history":   s.dyndns.History(),
	})
}
