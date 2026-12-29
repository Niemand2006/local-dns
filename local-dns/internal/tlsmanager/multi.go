package tlsmanager

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

// ManagedCertStatus reports live status metadata for an additional managed certificate.
type ManagedCertStatus struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Mode      string   `json:"mode"`
	Domains   []string `json:"domains"`
	HasCert   bool     `json:"has_cert"`
	Subject   string   `json:"subject,omitempty"`
	DNSNames  []string `json:"dns_names,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	DaysLeft  int      `json:"days_left,omitempty"`
	Staging   bool     `json:"staging"`
	AutoRenew bool     `json:"auto_renew"`
	LastError string   `json:"last_error,omitempty"`
}

// ClusterManagedCert carries one managed certificate PEM pair for Multi-Site Cluster Sync.
type ClusterManagedCert struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	CertPEM string   `json:"cert_pem"`
	KeyPEM  string   `json:"key_pem"`
	Hash    string   `json:"hash"`
}

type managedCertEntry struct {
	cfg         config.ManagedCertificate
	cert        *tls.Certificate
	certPath    string
	keyPath     string
	certModTime time.Time
	keyModTime  time.Time
	lastError   string
}

func managedCertDir(baseCertDir, id string) string {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, strings.ToLower(strings.TrimSpace(id)))
	if safe == "" {
		safe = "cert"
	}
	return filepath.Join(baseCertDir, "managed", safe)
}

func managedCertPrimaryDomain(mc config.ManagedCertificate) string {
	if len(mc.Domains) > 0 && strings.TrimSpace(mc.Domains[0]) != "" {
		return mc.Domains[0]
	}
	return mc.ID
}

func filePairExists(certPath, keyPath string) bool {
	if certPath == "" || keyPath == "" {
		return false
	}
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	return true
}

func findExistingCertPairInDir(dir string) (string, string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", ""
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".crt") {
			cp := filepath.Join(dir, name)
			kp := filepath.Join(dir, strings.TrimSuffix(name, ".crt")+".key")
			if filePairExists(cp, kp) {
				return cp, kp
			}
		}
	}
	cp := filepath.Join(dir, "cert.pem")
	kp := filepath.Join(dir, "key.pem")
	if filePairExists(cp, kp) {
		return cp, kp
	}
	return "", ""
}

func managedCertFilePaths(globalTLS config.TLSConfig, mc config.ManagedCertificate) (certPath, keyPath string) {
	switch mc.Mode {
	case config.TLSModeManual:
		return mc.CertFile, mc.KeyFile
	case config.TLSModeDNS01:
		dir := managedCertDir(globalTLS.CertDir, mc.ID)
		primaryDom := managedCertPrimaryDomain(mc)
		cp, kp := dns01CertPaths(dir, primaryDom)
		if filePairExists(cp, kp) {
			return cp, kp
		}
		// Recover any existing cert/key pair already issued inside managed/<id>/ (e.g. under another SAN filename).
		if foundCP, foundKP := findExistingCertPairInDir(dir); foundCP != "" {
			return foundCP, foundKP
		}
		// Fallback if this cert was previously received via cluster sync into cluster-managed/<id>/.
		clusterDir := filepath.Join(globalTLS.CertDir, "cluster-managed", filepath.Base(dir))
		if foundCP, foundKP := findExistingCertPairInDir(clusterDir); foundCP != "" {
			return foundCP, foundKP
		}
		// Fallback for seamlessly migrated legacy certificates stored directly in globalTLS.CertDir:
		// check every configured domain (and stripped wildcard apex + legacy TLS.Domain).
		if globalTLS.CertDir != "" {
			candidates := make([]string, 0, len(mc.Domains)*2+1)
			for _, d := range mc.Domains {
				candidates = append(candidates, d)
				if stripped := strings.TrimPrefix(config.NormalizeDomain(d), "*."); stripped != "" && stripped != d {
					candidates = append(candidates, stripped)
				}
			}
			if globalTLS.Domain != "" {
				candidates = append(candidates, globalTLS.Domain)
			}
			for _, cand := range candidates {
				lcp, lkp := dns01CertPaths(globalTLS.CertDir, cand)
				if filePairExists(lcp, lkp) {
					return lcp, lkp
				}
			}
			// Fallback: scan sibling managed/* directories for a valid, non-expired cert covering all configured domains
			// (prevents redundant ACME orders after certificate ID changes or migrations).
			if foundCP, foundKP := findCoveringCertInManagedDirs(filepath.Join(globalTLS.CertDir, "managed"), mc.Domains); foundCP != "" {
				return foundCP, foundKP
			}
		}
		return cp, kp
	default:
		return "", ""
	}
}

func findCoveringCertInManagedDirs(managedRoot string, wantDomains []string) (string, string) {
	if len(wantDomains) == 0 {
		return "", ""
	}
	entries, err := os.ReadDir(managedRoot)
	if err != nil {
		return "", ""
	}
	now := time.Now()
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		cp, kp := findExistingCertPairInDir(filepath.Join(managedRoot, ent.Name()))
		if cp == "" || kp == "" {
			continue
		}
		cert, _, _, err := loadCertWithModTime(cp, kp)
		if err != nil {
			continue
		}
		leaf := parseLeaf(cert)
		if leaf == nil || !leaf.NotAfter.After(now) {
			continue
		}
		if certCoversAllDomains(leaf, wantDomains) {
			return cp, kp
		}
	}
	return "", ""
}

func certCoversAllDomains(leaf *x509.Certificate, wantDomains []string) bool {
	if leaf == nil || len(wantDomains) == 0 {
		return false
	}
	names := make([]string, 0, len(leaf.DNSNames)+1)
	for _, dn := range leaf.DNSNames {
		if n := config.NormalizeDomain(dn); n != "" {
			names = append(names, n)
		}
	}
	if cn := config.NormalizeDomain(leaf.Subject.CommonName); cn != "" {
		names = append(names, cn)
	}
	for _, rawWant := range wantDomains {
		w := config.NormalizeDomain(rawWant)
		if w == "" {
			continue
		}
		covered := false
		for _, n := range names {
			if n == w {
				covered = true
				break
			}
			if !strings.HasPrefix(w, "*.") && strings.HasPrefix(n, "*.") && wildcardCovers(n, w) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func (m *Manager) reloadManagedLocked(cfg config.TLSConfig) {
	prevErrs := make(map[string]string, len(m.managed))
	for id, e := range m.managed {
		if e.lastError != "" {
			prevErrs[id] = e.lastError
		}
	}
	m.managed = make(map[string]*managedCertEntry, len(cfg.Certificates))

	needAutocert := m.autocertMgr == nil && cfg.Enabled
	hasHTTP01Managed := false

	for _, mc := range cfg.Certificates {
		entry := &managedCertEntry{cfg: mc}
		if mc.Mode == config.TLSModeHTTP01 {
			hasHTTP01Managed = true
		} else {
			cp, kp := managedCertFilePaths(cfg, mc)
			entry.certPath = cp
			entry.keyPath = kp
			if cp != "" && kp != "" {
				if cert, ct, kt, err := loadCertWithModTime(cp, kp); err == nil {
					entry.cert = cert
					entry.certModTime = ct
					entry.keyModTime = kt
				} else if mc.Mode == config.TLSModeManual {
					entry.lastError = fmt.Sprintf("Zertifikat konnte nicht geladen werden: %v", err)
				} else if prev, ok := prevErrs[mc.ID]; ok {
					entry.lastError = prev
				}
			}
		}
		m.managed[mc.ID] = entry
	}

	// Ensure shared autocert.Manager is initialized if any managed cert uses HTTP-01,
	// even if the primary cert uses DNS-01 or Manual!
	if needAutocert && hasHTTP01Managed {
		if err := os.MkdirAll(cfg.CertDir, 0o700); err == nil {
			dirURL := letsEncryptProdURL
			if cfg.Staging {
				dirURL = letsEncryptStagingURL
			}
			m.autocertMgr = &autocert.Manager{
				Prompt: autocert.AcceptTOS,
				Cache:  autocert.DirCache(cfg.CertDir),
				Email:  cfg.Email,
				HostPolicy: func(ctx context.Context, host string) error {
					norm := config.NormalizeDomain(host)
					for _, allowed := range collectAllHTTP01Domains(m.store.Snapshot()) {
						if allowed == norm {
							return nil
						}
					}
					return fmt.Errorf("acme/autocert: host %q nicht konfiguriert", host)
				},
				Client: &acme.Client{DirectoryURL: dirURL},
			}
		}
	}
}

func collectAllHTTP01Domains(snap config.Config) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(d string) {
		n := config.NormalizeDomain(d)
		if n == "" || strings.HasPrefix(n, "*.") {
			return
		}
		if _, dup := seen[n]; dup {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	if snap.TLS.Mode == config.TLSModeHTTP01 {
		for _, d := range collectTLSDomains(snap) {
			add(d)
		}
	}
	for _, mc := range snap.TLS.Certificates {
		if mc.Mode == config.TLSModeHTTP01 {
			for _, d := range mc.Domains {
				add(d)
			}
		}
	}
	return out
}

// selectManagedOrPrimaryCert chooses the best matching certificate for hello.ServerName:
//  1. Exact SAN / CN match across all managed & primary certificates
//  2. Longest-suffix wildcard match (*.dns.example.de beats *.example.de)
//  3. HTTP-01 autocert if SNI is an HTTP-01 domain
//  4. Designated default certificate fallback (or first loaded managed cert)
func (m *Manager) selectManagedOrPrimaryCert(hello *tls.ClientHelloInfo, snap config.Config) (*tls.Certificate, error) {
	sni := ""
	if hello != nil {
		sni = config.NormalizeDomain(hello.ServerName)
	}

	// Refresh primary & managed certs lazily if files changed on disk.
	primaryCert := m.loadFreshPrimaryLocked()
	managedCerts := m.loadFreshManagedCerts()

	// 1. Score all available certificates (managed + primary) by SNI match quality:
	//    exact match = 10000; wildcard match = 1000 + len(wildcardPattern) so deeper wildcards win!
	if sni != "" {
		var bestCert *tls.Certificate
		bestScore := 0

		scoreCert := func(c *tls.Certificate) int {
			if c == nil {
				return 0
			}
			leaf := parseLeaf(c)
			if leaf == nil {
				return 0
			}
			best := 0
			candidates := append([]string(nil), leaf.DNSNames...)
			if leaf.Subject.CommonName != "" {
				candidates = append(candidates, leaf.Subject.CommonName)
			}
			for _, raw := range candidates {
				pat := config.NormalizeDomain(raw)
				if pat == "" {
					continue
				}
				if pat == sni {
					return 10000
				}
				if strings.HasPrefix(pat, "*.") && wildcardCovers(pat, sni) {
					sc := 1000 + len(pat)
					if sc > best {
						best = sc
					}
				}
			}
			return best
		}

		// Evaluate managed certs first, then primary cert.
		for _, mc := range snap.TLS.Certificates {
			if c := managedCerts[mc.ID]; c != nil {
				if sc := scoreCert(c); sc > bestScore {
					bestScore = sc
					bestCert = c
				}
			}
		}
		if primaryCert != nil {
			if sc := scoreCert(primaryCert); sc > bestScore {
				bestScore = sc
				bestCert = primaryCert
			}
		}
		if bestCert != nil {
			return bestCert, nil
		}

		// 3. Check if SNI belongs to an HTTP-01 managed cert or primary HTTP-01 cert.
		m.mu.RLock()
		am := m.autocertMgr
		m.mu.RUnlock()
		if am != nil {
			for _, d := range collectAllHTTP01Domains(snap) {
				if d == sni {
					return am.GetCertificate(hello)
				}
			}
		}

		// 3b. Optional Local Blockpage-CA: serve a dynamically signed leaf certificate for foreign/blocked SNIs
		// without affecting any configured LocalDNS certificate domain above.
		if snap.BlockMode == config.BlockModePage && snap.BlockPageHTTPSCA {
			if leaf, err := m.GetBlockpageLeafCert(sni); err == nil {
				return leaf, nil
			}
		}
	}

	// 4. Fallback to designated default cert, primary loaded cert, HTTP-01 autocert, or any loaded managed cert.
	if def := snap.TLS.EffectiveDefaultCert(); def != nil {
		if c := managedCerts[def.ID]; c != nil {
			return c, nil
		}
	}
	if primaryCert != nil {
		return primaryCert, nil
	}
	m.mu.RLock()
	am := m.autocertMgr
	m.mu.RUnlock()
	if snap.TLS.Mode == config.TLSModeHTTP01 && am != nil && len(snap.TLS.Certificates) == 0 {
		return am.GetCertificate(hello)
	}
	for _, mc := range snap.TLS.Certificates {
		if c := managedCerts[mc.ID]; c != nil {
			return c, nil
		}
	}
	if am != nil {
		return am.GetCertificate(hello)
	}
	return nil, errors.New("noch kein Zertifikat vorhanden — bitte unter Einstellungen anfordern")
}

func (m *Manager) loadFreshPrimaryLocked() *tls.Certificate {
	m.mu.RLock()
	cert := m.cachedCert
	cp := m.certPath
	kp := m.keyPath
	ct := m.certModTime
	kt := m.keyModTime
	m.mu.RUnlock()

	if cp != "" && kp != "" && (cert == nil || fileChanged(cp, ct) || fileChanged(kp, kt)) {
		if fresh, newCT, newKT, err := loadCertWithModTime(cp, kp); err == nil {
			m.mu.Lock()
			m.cachedCert = fresh
			m.certModTime = newCT
			m.keyModTime = newKT
			m.lastError = ""
			m.mu.Unlock()
			return fresh
		}
	}
	return cert
}

func (m *Manager) loadFreshManagedCerts() map[string]*tls.Certificate {
	m.mu.RLock()
	entries := make([]*managedCertEntry, 0, len(m.managed))
	for _, e := range m.managed {
		entries = append(entries, e)
	}
	m.mu.RUnlock()

	out := make(map[string]*tls.Certificate, len(entries))
	for _, e := range entries {
		m.mu.RLock()
		cert := e.cert
		cp, kp := e.certPath, e.keyPath
		ct, kt := e.certModTime, e.keyModTime
		mc := e.cfg
		id := mc.ID
		m.mu.RUnlock()

		if cert == nil && mc.Mode == config.TLSModeDNS01 && !filePairExists(cp, kp) {
			if rcp, rkp := managedCertFilePaths(m.store.Snapshot().TLS, mc); filePairExists(rcp, rkp) {
				cp, kp = rcp, rkp
			}
		}

		if cp != "" && kp != "" && (cert == nil || fileChanged(cp, ct) || fileChanged(kp, kt)) {
			if fresh, newCT, newKT, err := loadCertWithModTime(cp, kp); err == nil {
				m.mu.Lock()
				if cur, ok := m.managed[id]; ok {
					cur.cert = fresh
					cur.certPath = cp
					cur.keyPath = kp
					cur.certModTime = newCT
					cur.keyModTime = newKT
					cur.lastError = ""
				}
				m.mu.Unlock()
				cert = fresh
			}
		}
		if cert != nil {
			out[id] = cert
		}
	}
	return out
}

// HasAnyCert reports whether at least one valid certificate (primary or managed) is currently loaded.
func (m *Manager) HasAnyCert() bool {
	if m.Status().HasCert {
		return true
	}
	for _, st := range m.ListManagedStatus() {
		if st.HasCert {
			return true
		}
	}
	return false
}

// HasWildcardForDomain reports whether any active certificate (primary or managed) covers "*.<baseDomain>".
func (m *Manager) HasWildcardForDomain(baseDomain string) bool {
	target := "*." + strings.TrimPrefix(config.NormalizeDomain(baseDomain), "*.")
	if target == "*." {
		return false
	}
	checkNames := func(names []string) bool {
		for _, dn := range names {
			n := config.NormalizeDomain(dn)
			if n == target || (strings.HasPrefix(n, "*.") && target == "*.") {
				return true
			}
		}
		return false
	}
	if checkNames(m.Status().DNSNames) {
		return true
	}
	for _, st := range m.ListManagedStatus() {
		if st.HasCert && checkNames(st.DNSNames) {
			return true
		}
	}
	return false
}

// ListManagedStatus returns live certificate metadata for every configured ManagedCertificate.
func (m *Manager) ListManagedStatus() []ManagedCertStatus {
	cfg := m.store.Snapshot().TLS
	fresh := m.loadFreshManagedCerts()

	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]ManagedCertStatus, 0, len(cfg.Certificates))
	for _, mc := range cfg.Certificates {
		st := ManagedCertStatus{
			ID:        mc.ID,
			Name:      mc.Name,
			Mode:      mc.Mode,
			Domains:   append([]string(nil), mc.Domains...),
			Staging:   mc.Staging,
			AutoRenew: mc.AutoRenew,
		}
		if e, ok := m.managed[mc.ID]; ok {
			st.LastError = e.lastError
		}
		cert := fresh[mc.ID]
		var leaf *x509.Certificate
		if cert != nil {
			leaf = parseLeaf(cert)
		} else if mc.Mode == config.TLSModeHTTP01 && len(mc.Domains) > 0 {
			for _, dom := range mc.Domains {
				if raw, err := os.ReadFile(filepath.Join(cfg.CertDir, dom)); err == nil {
					if c, err := tls.X509KeyPair(raw, raw); err == nil {
						leaf = parseLeaf(&c)
						break
					}
				}
			}
		}
		if leaf != nil {
			st.HasCert = true
			st.Subject = leaf.Subject.CommonName
			if st.Subject == "" && len(leaf.DNSNames) > 0 {
				st.Subject = leaf.DNSNames[0]
			}
			st.DNSNames = append([]string(nil), leaf.DNSNames...)
			st.Issuer = leaf.Issuer.CommonName
			if st.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
				st.Issuer = leaf.Issuer.Organization[0]
			}
			st.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
			st.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
		}
		out = append(out, st)
	}
	return out
}

// ObtainManaged immediately issues, renews, or reloads a single ManagedCertificate by ID.
func (m *Manager) ObtainManaged(ctx context.Context, id string) (ManagedCertStatus, error) {
	if !m.opMu.TryLock() {
		return m.findManagedStatus(id), errors.New("es läuft bereits eine Zertifikat-Anforderung oder Erneuerung — bitte kurz warten und erneut versuchen")
	}
	defer m.opMu.Unlock()

	snap := m.store.Snapshot()
	var mc config.ManagedCertificate
	found := false
	for _, item := range snap.TLS.Certificates {
		if item.ID == id {
			mc = item
			found = true
			break
		}
	}
	if !found {
		return ManagedCertStatus{}, fmt.Errorf("Zertifikat %q nicht gefunden", id)
	}
	if err := config.ValidateManagedCertificate(&mc, snap.TLS); err != nil {
		m.setManagedError(id, err.Error())
		return m.findManagedStatus(id), err
	}

	switch mc.Mode {
	case config.TLSModeDNS01:
		effCfg := snap.TLS
		effCfg.Mode = config.TLSModeDNS01
		effCfg.Domain = managedCertPrimaryDomain(mc)
		effCfg.CertDir = managedCertDir(snap.TLS.CertDir, mc.ID)
		effCfg.Staging = mc.Staging
		if mc.Email != "" {
			effCfg.Email = mc.Email
		}
		if mc.DNSProvider != "" {
			effCfg.DNSProvider = mc.DNSProvider
			if mc.DNSToken != "" {
				effCfg.DNSToken = mc.DNSToken
			}
			if mc.DNSWebhookURL != "" {
				effCfg.DNSWebhookURL = mc.DNSWebhookURL
			}
		} else if mc.DNSToken != "" {
			effCfg.DNSToken = mc.DNSToken
		}
		domains := deduplicateWithWildcards(mc.Domains)
		rootCertDir := snap.TLS.CertDir
		if snap := m.store.Snapshot(); snap.Cluster.Role == config.ClusterRoleSecondary && snap.Cluster.Scopes.SyncTLSCert && !effCfg.Staging {
			err := errors.New("Cluster-Secondary: Zertifikate werden vom Primary synchronisiert (eigene ACME-Anforderung gesperrt, um Let's Encrypt Rate-Limits zu vermeiden)")
			m.setManagedError(id, err.Error())
			return m.findManagedStatus(id), err
		}
		if rlErr := CheckRateLimit(rootCertDir, domains, effCfg.Staging); rlErr != nil {
			m.setManagedError(id, rlErr.Error())
			return m.findManagedStatus(id), rlErr
		}
		certPath, keyPath, err := obtainDNS01Certificate(ctx, effCfg, domains)
		if err != nil {
			RecordRateLimitError(rootCertDir, domains, err.Error())
			log.Printf("[tls] Zertifikat %q (%s) fehlgeschlagen: %v", mc.Name, strings.Join(domains, ", "), err)
			m.setManagedError(id, err.Error())
			m.notifyTLSEvent(notify.EventTLSError, notify.LevelError,
				fmt.Sprintf("Zertifikat %q fehlgeschlagen", mc.Name),
				fmt.Sprintf("DNS-01 für %s fehlgeschlagen: %s", strings.Join(domains, ", "), err.Error()))
			return m.findManagedStatus(id), err
		}
		RecordIssuance(rootCertDir, domains, effCfg.Staging)
		cert, ct, kt, loadErr := loadCertWithModTime(certPath, keyPath)
		m.mu.Lock()
		if m.managed == nil {
			m.managed = make(map[string]*managedCertEntry)
		}
		e, ok := m.managed[id]
		if !ok {
			e = &managedCertEntry{cfg: mc}
			m.managed[id] = e
		}
		e.cfg = mc
		e.certPath = certPath
		e.keyPath = keyPath
		if loadErr != nil {
			e.lastError = loadErr.Error()
		} else {
			e.cert = cert
			e.certModTime = ct
			e.keyModTime = kt
			e.lastError = ""
		}
		m.mu.Unlock()
		st := m.findManagedStatus(id)
		if loadErr == nil {
			m.notifyTLSEvent(notify.EventTLSRenewed, notify.LevelSuccess,
				fmt.Sprintf("Zertifikat %q aktualisiert", mc.Name),
				fmt.Sprintf("Ausgestellt für %s (gültig noch %d Tage).", strings.Join(domains, ", "), st.DaysLeft))
			go m.DeployAutoForCert(context.Background(), id)
			m.fireCertUpdated()
		}
		return st, loadErr

	case config.TLSModeManual:
		m.Reload()
		st := m.findManagedStatus(id)
		if !st.HasCert {
			if st.LastError != "" {
				return st, errors.New(st.LastError)
			}
			return st, errors.New("Zertifikat konnte nicht geladen werden")
		}
		return st, nil

	case config.TLSModeHTTP01:
		m.mu.RLock()
		am := m.autocertMgr
		m.mu.RUnlock()
		if am == nil {
			m.Reload()
			m.mu.RLock()
			am = m.autocertMgr
			m.mu.RUnlock()
		}
		if am == nil {
			return m.findManagedStatus(id), errors.New("HTTP-01 Manager nicht aktiv — bitte HTTPS zuerst aktivieren")
		}
		for _, dom := range mc.Domains {
			if _, err := am.GetCertificate(&tls.ClientHelloInfo{ServerName: dom}); err != nil {
				m.setManagedError(id, err.Error())
				return m.findManagedStatus(id), fmt.Errorf("HTTP-01 für %s fehlgeschlagen (Port 80 erreichbar?): %w", dom, err)
			}
		}
		m.setManagedError(id, "")
		go m.DeployAutoForCert(context.Background(), id)
		m.fireCertUpdated()
		return m.findManagedStatus(id), nil

	default:
		return m.findManagedStatus(id), fmt.Errorf("unbekannter Modus %q", mc.Mode)
	}
}

func (m *Manager) findManagedStatus(id string) ManagedCertStatus {
	for _, st := range m.ListManagedStatus() {
		if st.ID == id {
			return st
		}
	}
	return ManagedCertStatus{ID: id}
}

func (m *Manager) setManagedError(id, msg string) {
	m.mu.Lock()
	if e, ok := m.managed[id]; ok {
		e.lastError = msg
	}
	m.mu.Unlock()
}

func (m *Manager) notifyTLSEvent(event, level, title, body string) {
	m.mu.RLock()
	n := m.notifier
	m.mu.RUnlock()
	if n != nil {
		n.NotifyAsync(notify.Message{
			Event: event,
			Level: level,
			Title: title,
			Body:  body,
		})
	}
}

func deduplicateWithWildcards(domains []string) []string {
	var wildcards []string
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			wildcards = append(wildcards, d)
		}
	}
	if len(wildcards) == 0 {
		return domains
	}
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if !strings.HasPrefix(d, "*.") {
			covered := false
			for _, wc := range wildcards {
				if wildcardCovers(wc, d) {
					covered = true
					break
				}
			}
			if covered {
				continue
			}
		}
		out = append(out, d)
	}
	return out
}

// ExportBundleForCert exports the PEM bundle for either the default/primary cert (certID == "" or "default")
// or a specific ManagedCertificate by ID.
func (m *Manager) ExportBundleForCert(certID string) (*CertBundle, error) {
	cfg := m.store.Snapshot().TLS
	id := strings.TrimSpace(certID)
	if id == "" || id == "default" {
		// If a legacy standalone primary cert is loaded, prefer it for backwards compatibility;
		// otherwise export the unified default certificate from TLS.Certificates.
		if b, err := m.ExportBundle(); err == nil {
			return b, nil
		}
		if def := cfg.EffectiveDefaultCert(); def != nil {
			id = def.ID
		} else {
			return nil, errors.New("noch kein gültiges Zertifikat vorhanden — bitte zuerst ein Zertifikat anfordern")
		}
	}
	var mc config.ManagedCertificate
	found := false
	for _, item := range cfg.Certificates {
		if item.ID == id {
			mc = item
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("zugeordnetes Zertifikat %q nicht gefunden", id)
	}

	var certRaw, keyRaw []byte
	var err error
	switch mc.Mode {
	case config.TLSModeDNS01, config.TLSModeManual:
		cp, kp := managedCertFilePaths(cfg, mc)
		certRaw, err = os.ReadFile(cp)
		if err != nil {
			return nil, fmt.Errorf("Zertifikat %q noch nicht ausgestellt oder Datei nicht lesbar (%s)", mc.Name, cp)
		}
		keyRaw, err = os.ReadFile(kp)
		if err != nil {
			return nil, fmt.Errorf("Private-Key für %q nicht lesbar (%s)", mc.Name, kp)
		}
	case config.TLSModeHTTP01:
		if len(mc.Domains) == 0 {
			return nil, fmt.Errorf("Zertifikat %q hat keine Domain", mc.Name)
		}
		combinedPath := filepath.Join(cfg.CertDir, mc.Domains[0])
		raw, rerr := os.ReadFile(combinedPath)
		if rerr != nil {
			return nil, fmt.Errorf("HTTP-01 Zertifikat %q nicht gefunden (%s)", mc.Name, combinedPath)
		}
		certRaw = raw
		keyRaw = raw
	default:
		return nil, fmt.Errorf("unbekannter Modus %q", mc.Mode)
	}
	return parseCertBundle(certRaw, keyRaw)
}

// checkAutoRenewManaged renews any additional ManagedCertificate with AutoRenew enabled and <= renewBeforeDays left.
func (m *Manager) checkAutoRenewManaged(ctx context.Context) {
	rootCertDir := m.store.Snapshot().TLS.CertDir
	statuses := m.ListManagedStatus()
	for _, st := range statuses {
		if !st.AutoRenew {
			continue
		}
		if st.Mode != config.TLSModeDNS01 && st.Mode != config.TLSModeHTTP01 {
			continue
		}
		if st.HasCert && st.DaysLeft > renewBeforeDays {
			continue
		}
		if st.Mode == config.TLSModeDNS01 {
			if rlErr := CheckRateLimit(rootCertDir, deduplicateWithWildcards(st.Domains), st.Staging); rlErr != nil {
				log.Printf("[tls] Auto-Renewal für %q übersprungen (Rate-Limit aktiv): %v", st.Name, rlErr)
				m.setManagedError(st.ID, rlErr.Error())
				continue
			}
		}
		log.Printf("[tls] Auto-Renewal fällig für Zusatz-Zertifikat %q (%s, HasCert=%v, DaysLeft=%d)...",
			st.Name, strings.Join(st.Domains, ","), st.HasCert, st.DaysLeft)
		reqCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		if _, err := m.ObtainManaged(reqCtx, st.ID); err != nil {
			log.Printf("[tls] Auto-Renewal für %q fehlgeschlagen: %v", st.Name, err)
		}
		cancel()
	}
}

// ExportAllClusterManagedCerts exports all available managed certificate PEM bundles for Multi-Site Cluster Sync.
func (m *Manager) ExportAllClusterManagedCerts() []ClusterManagedCert {
	cfg := m.store.Snapshot().TLS
	out := make([]ClusterManagedCert, 0, len(cfg.Certificates))
	for _, mc := range cfg.Certificates {
		bundle, err := m.ExportBundleForCert(mc.ID)
		if err != nil || len(bundle.FullChainPEM) == 0 || len(bundle.KeyPEM) == 0 {
			continue
		}
		sum := sha256.New()
		sum.Write(bundle.FullChainPEM)
		sum.Write([]byte("\n---\n"))
		sum.Write(bundle.KeyPEM)
		out = append(out, ClusterManagedCert{
			ID:      mc.ID,
			Name:    mc.Name,
			Domains: append([]string(nil), mc.Domains...),
			CertPEM: string(bundle.FullChainPEM),
			KeyPEM:  string(bundle.KeyPEM),
			Hash:    hex.EncodeToString(sum.Sum(nil)),
		})
	}
	return out
}

// InstallSyncedManagedCerts installs managed certificates received from the Cluster Primary onto a Secondary,
// updates their manual file pointers, reloads TLS, and triggers local AutoDeploy targets bound to each cert.
func (m *Manager) InstallSyncedManagedCerts(incoming []ClusterManagedCert) []string {
	if len(incoming) == 0 {
		return nil
	}
	cfg := m.store.Snapshot().TLS
	certDir := strings.TrimSpace(cfg.CertDir)
	if certDir == "" {
		certDir = "certs"
	}

	var updatedIDs []string
	var syncedEntries []config.ManagedCertificate

	for _, item := range incoming {
		if err := config.ValidateSafeCertID(item.ID); err != nil {
			log.Printf("[tls] Synchronisiertes Zertifikat mit ungültiger ID %q abgelehnt: %v", item.ID, err)
			continue
		}
		if len(item.CertPEM) < 32 || len(item.KeyPEM) < 32 {
			continue
		}
		safeID := strings.ToLower(strings.TrimSpace(item.ID))
		certBytes := []byte(strings.TrimSpace(item.CertPEM) + "\n")
		keyBytes := []byte(strings.TrimSpace(item.KeyPEM) + "\n")
		if _, err := tls.X509KeyPair(certBytes, keyBytes); err != nil {
			log.Printf("[tls] Ungültiges synchronisiertes Zusatz-Zertifikat %q übersprungen: %v", safeID, err)
			continue
		}

		dir := filepath.Join(certDir, "cluster-managed", safeID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			continue
		}
		cp := filepath.Join(dir, "cert.pem")
		kp := filepath.Join(dir, "key.pem")

		changed := true
		if oldCert, err1 := os.ReadFile(cp); err1 == nil {
			if oldKey, err2 := os.ReadFile(kp); err2 == nil {
				if string(oldCert) == string(certBytes) && string(oldKey) == string(keyBytes) {
					changed = false
				}
			}
		}
		if changed {
			if err := writeFileAtomic(cp, certBytes, 0o644); err != nil {
				continue
			}
			if err := writeFileAtomic(kp, keyBytes, 0o600); err != nil {
				continue
			}
			updatedIDs = append(updatedIDs, safeID)
		}

		syncedEntries = append(syncedEntries, config.ManagedCertificate{
			ID:        safeID,
			Name:      item.Name,
			Mode:      config.TLSModeManual,
			Domains:   item.Domains,
			CertFile:  cp,
			KeyFile:   kp,
			AutoRenew: false, // Primary renews and pushes
		})
	}

	if len(syncedEntries) == 0 {
		return nil
	}

	_ = m.store.Update(func(c *config.Config) error {
		byID := make(map[string]int, len(c.TLS.Certificates))
		for i, existing := range c.TLS.Certificates {
			byID[existing.ID] = i
		}
		for _, se := range syncedEntries {
			if idx, ok := byID[se.ID]; ok {
				c.TLS.Certificates[idx] = se
			} else {
				byID[se.ID] = len(c.TLS.Certificates)
				c.TLS.Certificates = append(c.TLS.Certificates, se)
			}
		}
		return nil
	})

	if len(updatedIDs) > 0 {
		m.Reload()
		for _, id := range updatedIDs {
			go m.DeployAutoForCert(context.Background(), id)
		}
	}
	return updatedIDs
}
