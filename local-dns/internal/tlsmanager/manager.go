package tlsmanager

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

const (
	renewBeforeDays   = 30
	renewCheckEvery   = 12 * time.Hour
)

// CertStatus reports live HTTPS & certificate metadata for the UI.
type CertStatus struct {
	Enabled      bool     `json:"enabled"`
	Mode         string   `json:"mode"`
	Domain       string   `json:"domain"`
	HasCert      bool     `json:"has_cert"`
	Subject      string   `json:"subject,omitempty"`
	DNSNames     []string `json:"dns_names,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	NotAfter     string   `json:"not_after,omitempty"`
	DaysLeft     int      `json:"days_left,omitempty"`
	Staging      bool     `json:"staging"`
	LastError    string   `json:"last_error,omitempty"`
	HTTPSAddr    string   `json:"https_addr"`
	HTTPAddr     string   `json:"http_addr"`
	RedirectHTTP bool     `json:"redirect_http"`
}

// Manager coordinates HTTPS certificates across HTTP-01 (autocert), DNS-01, and manual PEM files.
type Manager struct {
	store    *config.Store
	notifier *notify.Manager

	opMu sync.Mutex // serializes certificate issuance / renewals
	mu   sync.RWMutex

	autocertMgr *autocert.Manager
	cachedCert  *tls.Certificate
	certPath    string
	keyPath     string
	certModTime   time.Time
	keyModTime    time.Time
	lastError     string
	managed       map[string]*managedCertEntry
	onCertUpdated func()

	caMu      sync.Mutex
	caCert    *x509.Certificate
	caKey     crypto.Signer
	caCertPEM []byte
	leafCache map[string]*tls.Certificate
}

// SetOnCertUpdated registers a hook invoked after a certificate is obtained or renewed (used by Cluster Primary).
func (m *Manager) SetOnCertUpdated(fn func()) {
	m.mu.Lock()
	m.onCertUpdated = fn
	m.mu.Unlock()
}

func (m *Manager) fireCertUpdated() {
	m.mu.RLock()
	fn := m.onCertUpdated
	m.mu.RUnlock()
	if fn != nil {
		go fn()
	}
}

// New creates a new thread-safe TLS certificate manager.
func New(store *config.Store) *Manager {
	m := &Manager{store: store}
	m.Reload()
	return m
}

// SetNotifier attaches a push notification manager for certificate renewal and error alerts.
func (m *Manager) SetNotifier(n *notify.Manager) {
	m.mu.Lock()
	m.notifier = n
	m.mu.Unlock()
}

// Start launches the background renewal checker for DNS-01 certificates.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		// Initial delayed check after startup.
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		m.checkAutoRenew(ctx)

		ticker := time.NewTicker(renewCheckEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.checkAutoRenew(ctx)
			}
		}
	}()
}

// Reload reconfigures internal certificate sources from the current store snapshot.
func (m *Manager) Reload() {
	cfg := m.store.Snapshot().TLS

	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastError = ""
	m.autocertMgr = nil
	m.cachedCert = nil
	m.certPath = ""
	m.keyPath = ""
	m.certModTime = time.Time{}
	m.keyModTime = time.Time{}

	if !cfg.Enabled {
		return
	}

	switch cfg.Mode {
	case config.TLSModeHTTP01:
		if err := os.MkdirAll(cfg.CertDir, 0o700); err != nil {
			m.lastError = fmt.Sprintf("CertDir erstellen: %v", err)
			return
		}
		dirURL := letsEncryptProdURL
		if cfg.Staging {
			dirURL = letsEncryptStagingURL
		}
		am := &autocert.Manager{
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
		m.autocertMgr = am

	case config.TLSModeDNS01:
		certPath, keyPath := dns01CertPaths(cfg.CertDir, cfg.Domain)
		m.certPath = certPath
		m.keyPath = keyPath
		if cert, ct, kt, err := loadCertWithModTime(certPath, keyPath); err == nil {
			m.cachedCert = cert
			m.certModTime = ct
			m.keyModTime = kt
		}

	case config.TLSModeManual:
		m.certPath = cfg.CertFile
		m.keyPath = cfg.KeyFile
		if cert, ct, kt, err := loadCertWithModTime(cfg.CertFile, cfg.KeyFile); err == nil {
			m.cachedCert = cert
			m.certModTime = ct
			m.keyModTime = kt
		} else {
			m.lastError = fmt.Sprintf("Zertifikat konnte nicht geladen werden: %v", err)
		}
	}

	m.reloadManagedLocked(cfg)
}

// GetCertificate implements tls.Config.GetCertificate dynamically across the primary certificate
// and all additional ManagedCertificates (explicit route binding -> exact SNI -> longest wildcard -> fallback).
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	snap := m.store.Snapshot()
	blockPageCA := snap.BlockMode == config.BlockModePage && snap.BlockPageHTTPSCA
	if !snap.TLS.Enabled && !blockPageCA {
		return nil, errors.New("HTTPS ist deaktiviert")
	}
	if !snap.TLS.Enabled && blockPageCA {
		return m.GetBlockpageLeafCert(hello.ServerName)
	}
	return m.selectManagedOrPrimaryCert(hello, snap)
}

// HTTPChallengeHandler wraps fallback (typically an HTTP->HTTPS redirect handler) with
// ACME HTTP-01 challenge handling when HTTP-01 mode is active.
func (m *Manager) HTTPChallengeHandler(fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		am := m.autocertMgr
		m.mu.RUnlock()

		if am != nil && strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			am.HTTPHandler(fallback).ServeHTTP(w, r)
			return
		}
		fallback.ServeHTTP(w, r)
	})
}

// ObtainNow triggers immediate certificate issuance/reload depending on the active TLS mode.
func (m *Manager) ObtainNow(ctx context.Context) (CertStatus, error) {
	snap := m.store.Snapshot()
	// Unified certificate mode: delegate to the default certificate in TLS.Certificates when present.
	if def := snap.TLS.EffectiveDefaultCert(); def != nil && snap.TLS.CertFile == "" && snap.TLS.KeyFile == "" {
		if _, err := m.ObtainManaged(ctx, def.ID); err != nil {
			return m.Status(), err
		}
		return m.Status(), nil
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	cfg := snap.TLS
	if err := config.ValidateTLSConfig(&cfg); err != nil {
		return m.Status(), err
	}

	switch cfg.Mode {
	case config.TLSModeDNS01:
		domains := collectTLSDomains(m.store.Snapshot())
		if rlErr := CheckRateLimit(cfg.CertDir, domains, cfg.Staging); rlErr != nil {
			m.mu.Lock()
			m.lastError = rlErr.Error()
			m.mu.Unlock()
			return m.Status(), rlErr
		}
		certPath, keyPath, err := obtainDNS01Certificate(ctx, cfg, domains)
		if err != nil {
			RecordRateLimitError(cfg.CertDir, domains, err.Error())
			m.mu.Lock()
			m.lastError = err.Error()
			n := m.notifier
			m.mu.Unlock()
			if n != nil {
				n.NotifyAsync(notify.Message{
					Event: notify.EventTLSError,
					Level: notify.LevelError,
					Title: "Let's Encrypt Zertifikat fehlgeschlagen",
					Body:  fmt.Sprintf("DNS-01 Ausstellung für %s fehlgeschlagen: %s", strings.Join(domains, ", "), err.Error()),
				})
			}
			return m.Status(), err
		}
		RecordIssuance(cfg.CertDir, domains, cfg.Staging)
		cert, ct, kt, loadErr := loadCertWithModTime(certPath, keyPath)
		m.mu.Lock()
		m.certPath = certPath
		m.keyPath = keyPath
		n := m.notifier
		if loadErr != nil {
			m.lastError = loadErr.Error()
		} else {
			m.cachedCert = cert
			m.certModTime = ct
			m.keyModTime = kt
			m.lastError = ""
		}
		m.mu.Unlock()
		st := m.Status()
		if loadErr == nil {
			if n != nil {
				n.NotifyAsync(notify.Message{
					Event: notify.EventTLSRenewed,
					Level: notify.LevelSuccess,
					Title: "Let's Encrypt Zertifikat aktualisiert",
					Body:  fmt.Sprintf("Zertifikat für %s erfolgreich ausgestellt (gültig noch %d Tage).", strings.Join(domains, ", "), st.DaysLeft),
				})
			}
			go m.DeployAllAuto(context.Background())
			m.fireCertUpdated()
		}
		return st, loadErr

	case config.TLSModeManual:
		m.Reload()
		st := m.Status()
		if !st.HasCert {
			if st.LastError != "" {
				return st, errors.New(st.LastError)
			}
			return st, errors.New("Zertifikat konnte nicht geladen werden")
		}
		return st, nil

	case config.TLSModeHTTP01:
		// HTTP-01 issues automatically on the first HTTPS request, or proactively via GetCertificate.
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
			return m.Status(), errors.New("HTTP-01 Manager nicht aktiv — bitte HTTPS zuerst aktivieren")
		}
		_, err := am.GetCertificate(&tls.ClientHelloInfo{ServerName: cfg.Domain})
		if err != nil {
			m.mu.Lock()
			m.lastError = err.Error()
			m.mu.Unlock()
			return m.Status(), fmt.Errorf("HTTP-01 Ausstellung fehlgeschlagen (Port 80 aus dem Internet erreichbar?): %w", err)
		}
		m.mu.Lock()
		m.lastError = ""
		m.mu.Unlock()
		go m.DeployAllAuto(context.Background())
		m.fireCertUpdated()
		return m.Status(), nil

	default:
		return m.Status(), fmt.Errorf("unbekannter TLS-Modus %q", cfg.Mode)
	}
}

// Status inspects the currently loaded (or cached) certificate and returns its metadata.
func (m *Manager) Status() CertStatus {
	cfg := m.store.Snapshot().TLS
	st := CertStatus{
		Enabled:      cfg.Enabled,
		Mode:         cfg.Mode,
		Domain:       cfg.Domain,
		Staging:      cfg.Staging,
		HTTPSAddr:    cfg.HTTPSAddr,
		HTTPAddr:     cfg.HTTPAddr,
		RedirectHTTP: cfg.RedirectHTTP,
	}

	m.mu.RLock()
	st.LastError = m.lastError
	cert := m.cachedCert
	m.mu.RUnlock()

	var leaf *x509.Certificate
	if cert != nil {
		leaf = parseLeaf(cert)
	} else if cfg.Mode == config.TLSModeHTTP01 && cfg.Domain != "" {
		// Check if autocert has already cached a certificate on disk.
		if raw, err := os.ReadFile(filepath.Join(cfg.CertDir, cfg.Domain)); err == nil {
			if c, err := tls.X509KeyPair(raw, raw); err == nil {
				leaf = parseLeaf(&c)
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
		return st
	}

	// Unified mode fallback: reflect the designated default certificate (or first active cert) from TLS.Certificates.
	managedList := m.ListManagedStatus()
	if len(managedList) > 0 {
		var pick *ManagedCertStatus
		if def := cfg.EffectiveDefaultCert(); def != nil {
			for i := range managedList {
				if managedList[i].ID == def.ID {
					pick = &managedList[i]
					break
				}
			}
		}
		if pick == nil || !pick.HasCert {
			for i := range managedList {
				if managedList[i].HasCert {
					pick = &managedList[i]
					break
				}
			}
		}
		if pick == nil {
			pick = &managedList[0]
		}
		st.Mode = pick.Mode
		if st.Domain == "" && len(pick.Domains) > 0 {
			st.Domain = pick.Domains[0]
		}
		st.HasCert = pick.HasCert
		st.Subject = pick.Subject
		st.DNSNames = pick.DNSNames
		st.Issuer = pick.Issuer
		st.NotAfter = pick.NotAfter
		st.DaysLeft = pick.DaysLeft
		st.Staging = pick.Staging
		if st.LastError == "" {
			st.LastError = pick.LastError
		}
	}

	return st
}

// ExportClusterCert returns the active certificate chain + private key PEM and a deterministic SHA-256 fingerprint
// so a Cluster Primary can distribute Let's Encrypt / Wildcard certificates to Multi-Site Secondaries.
func (m *Manager) ExportClusterCert() (certPEM, keyPEM, hash string, ok bool) {
	bundle, err := m.ExportBundle()
	if err != nil || len(bundle.FullChainPEM) == 0 || len(bundle.KeyPEM) == 0 {
		return "", "", "", false
	}
	sum := sha256.New()
	sum.Write(bundle.FullChainPEM)
	sum.Write([]byte("\n---\n"))
	sum.Write(bundle.KeyPEM)
	return string(bundle.FullChainPEM), string(bundle.KeyPEM), hex.EncodeToString(sum.Sum(nil)), true
}

// InstallSyncedCertificate validates and installs a certificate received from the Cluster Primary,
// reloads the active TLS server certificate, and triggers local AutoDeploy targets (FRITZ!Box / Synology / etc.).
func (m *Manager) InstallSyncedCertificate(certPEM, keyPEM string) (bool, error) {
	certBytes := []byte(strings.TrimSpace(certPEM) + "\n")
	keyBytes := []byte(strings.TrimSpace(keyPEM) + "\n")
	if len(certBytes) < 32 || len(keyBytes) < 32 {
		return false, errors.New("synchronisiertes Zertifikat oder Key ist leer")
	}
	if _, err := tls.X509KeyPair(certBytes, keyBytes); err != nil {
		return false, fmt.Errorf("synchronisiertes Zertifikat ungültig: %w", err)
	}

	// Compute incoming hash and skip disk write + auto-deploy if unchanged.
	inSum := sha256.New()
	inSum.Write(certBytes)
	inSum.Write([]byte("\n---\n"))
	inSum.Write(keyBytes)
	inHash := hex.EncodeToString(inSum.Sum(nil))

	if _, _, curHash, ok := m.ExportClusterCert(); ok && curHash == inHash {
		return false, nil
	}

	cfg := m.store.Snapshot().TLS
	certDir := strings.TrimSpace(cfg.CertDir)
	if certDir == "" {
		certDir = "certs"
	}
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return false, fmt.Errorf("Zertifikat-Ordner erstellen: %w", err)
	}
	certPath := filepath.Join(certDir, "cluster-synced-cert.pem")
	keyPath := filepath.Join(certDir, "cluster-synced-key.pem")

	if err := writeFileAtomic(certPath, certBytes, 0644); err != nil {
		return false, fmt.Errorf("cluster-cert schreiben: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyBytes, 0600); err != nil {
		return false, fmt.Errorf("cluster-key schreiben: %w", err)
	}

	if err := m.store.Update(func(c *config.Config) error {
		c.TLS.Mode = config.TLSModeManual
		c.TLS.CertFile = certPath
		c.TLS.KeyFile = keyPath
		return nil
	}); err != nil {
		return false, err
	}

	m.Reload()
	log.Printf("[tls] Cluster-Zertifikat erfolgreich übernommen (%s)", certPath)
	go m.DeployAllAuto(context.Background())
	return true, nil
}

func (m *Manager) checkAutoRenew(ctx context.Context) {
	snap := m.store.Snapshot()
	// Avoid Let's Encrypt rate-limit fights when Secondary receives synced certificates from Primary.
	if snap.Cluster.Role == config.ClusterRoleSecondary && snap.Cluster.Scopes.SyncTLSCert {
		return
	}
	cfg := snap.TLS
	if len(cfg.Certificates) == 0 && cfg.Enabled && cfg.Mode == config.TLSModeDNS01 {
		st := m.Status()
		if !st.HasCert || st.DaysLeft <= renewBeforeDays {
			log.Printf("[tls] Auto-Renewal fällig für %s (HasCert=%v, DaysLeft=%d)...", cfg.Domain, st.HasCert, st.DaysLeft)
			if _, err := m.ObtainNow(ctx); err != nil {
				log.Printf("[tls] Auto-Renewal fehlgeschlagen: %v", err)
			}
		}
	}
	// Check auto-renewal for all unified certificates in TLS.Certificates.
	m.checkAutoRenewManaged(ctx)
}

func loadCertWithModTime(certPath, keyPath string) (*tls.Certificate, time.Time, time.Time, error) {
	cInfo, err := os.Stat(certPath)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	kInfo, err := os.Stat(keyPath)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	if len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			cert.Leaf = leaf
		}
	}
	return &cert, cInfo.ModTime(), kInfo.ModTime(), nil
}

func fileChanged(path string, prev time.Time) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.ModTime().Equal(prev)
}

func parseLeaf(cert *tls.Certificate) *x509.Certificate {
	if cert == nil {
		return nil
	}
	if cert.Leaf != nil {
		return cert.Leaf
	}
	if len(cert.Certificate) == 0 {
		return nil
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	return leaf
}

func collectTLSDomains(cfg config.Config) []string {
	seen := make(map[string]struct{})
	var raw []string
	add := func(s string) {
		d := config.NormalizeDomain(s)
		if d == "" {
			return
		}
		if _, dup := seen[d]; dup {
			return
		}
		seen[d] = struct{}{}
		raw = append(raw, d)
	}

	add(cfg.TLS.Domain)
	for _, extra := range cfg.TLS.ExtraDomains {
		add(extra)
	}

	// Collect all configured wildcards so redundant 1-level subdomains (already covered by *.base)
	// are not sent redundantly to Let's Encrypt in DNS-01 mode.
	var wildcards []string
	for _, d := range raw {
		if strings.HasPrefix(d, "*.") {
			wildcards = append(wildcards, d)
		}
	}
	if len(wildcards) == 0 {
		return raw
	}

	filtered := make([]string, 0, len(raw))
	for _, d := range raw {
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
		filtered = append(filtered, d)
	}
	return filtered
}

// wildcardCovers reports whether a TLS wildcard (e.g. "*.example.org") covers a single-level subdomain
// (e.g. "ha.example.org" -> true, "example.org" -> false, "a.b.example.org" -> false) per RFC 6125.
func wildcardCovers(wildcard, domain string) bool {
	if !strings.HasPrefix(wildcard, "*.") || strings.HasPrefix(domain, "*.") {
		return false
	}
	suffix := wildcard[1:] // ".example.org"
	if !strings.HasSuffix(domain, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(domain, suffix)
	return prefix != "" && !strings.Contains(prefix, ".")
}
