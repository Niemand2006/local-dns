package tlsmanager

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	blockpageCACertFile   = "blockpage-ca.crt"
	blockpageCAKeyFile    = "blockpage-ca.key"
	blockpageLeafCacheMax = 256
)

// BlockpageCAStatus describes the local Root-CA used for HTTPS block pages.
type BlockpageCAStatus struct {
	Exists            bool   `json:"exists"`
	Subject           string `json:"subject,omitempty"`
	NotBefore         string `json:"not_before,omitempty"`
	NotAfter          string `json:"not_after,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	CachedLeaves      int    `json:"cached_leaves"`
}

func (m *Manager) blockpageCAPaths() (certPath, keyPath string) {
	dir := strings.TrimSpace(m.store.Snapshot().TLS.CertDir)
	if dir == "" {
		dir = "certs"
	}
	return filepath.Join(dir, blockpageCACertFile), filepath.Join(dir, blockpageCAKeyFile)
}

func formatSHA256Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(hexStr); i += 2 {
		parts = append(parts, hexStr[i:i+2])
	}
	return strings.Join(parts, ":")
}

func (m *Manager) loadBlockpageCALocked() error {
	if m.caCert != nil && m.caKey != nil && len(m.caCertPEM) > 0 {
		return nil
	}
	certPath, keyPath := m.blockpageCAPaths()
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return errors.New("ungültiges Blockpage-CA-Zertifikat (PEM)")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return fmt.Errorf("Blockpage-CA-Zertifikat ungültig: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return errors.New("ungültiger Blockpage-CA-Schlüssel (PEM)")
	}
	var signer crypto.Signer
	if pk, err := x509.ParsePKCS8PrivateKey(kb.Bytes); err == nil {
		if s, ok := pk.(crypto.Signer); ok {
			signer = s
		}
	}
	if signer == nil {
		if pk, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
			signer = pk
		}
	}
	if signer == nil {
		return errors.New("Blockpage-CA-Schlüssel konnte nicht geparst werden")
	}
	m.caCert = cert
	m.caKey = signer
	m.caCertPEM = certPEM
	if m.leafCache == nil {
		m.leafCache = make(map[string]*tls.Certificate)
	}
	return nil
}

func (m *Manager) caStatusLocked() BlockpageCAStatus {
	if m.caCert == nil {
		return BlockpageCAStatus{Exists: false}
	}
	return BlockpageCAStatus{
		Exists:            true,
		Subject:           m.caCert.Subject.CommonName,
		NotBefore:         m.caCert.NotBefore.UTC().Format("2006-01-02"),
		NotAfter:          m.caCert.NotAfter.UTC().Format("2006-01-02"),
		FingerprintSHA256: formatSHA256Fingerprint(m.caCert.Raw),
		CachedLeaves:      len(m.leafCache),
	}
}

// BlockpageCAStatus returns the current status of the local Blockpage Root-CA without creating one.
func (m *Manager) BlockpageCAStatus() BlockpageCAStatus {
	m.caMu.Lock()
	defer m.caMu.Unlock()
	_ = m.loadBlockpageCALocked()
	return m.caStatusLocked()
}

// EnsureBlockpageCA loads the existing local Blockpage Root-CA or generates a new 10-year ECDSA P-256 CA.
func (m *Manager) EnsureBlockpageCA() (BlockpageCAStatus, error) {
	m.caMu.Lock()
	defer m.caMu.Unlock()
	if err := m.loadBlockpageCALocked(); err == nil {
		return m.caStatusLocked(), nil
	}

	certPath, keyPath := m.blockpageCAPaths()
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Verzeichnis anlegen: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Schlüssel erzeugen: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Seriennummer erzeugen: %w", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	ski := sha1.Sum(pubDER)
	now := time.Now().UTC().Add(-10 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "LocalDNS Blockpage Root CA",
			Organization: []string{"LocalDNS"},
		},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          ski[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Zertifikat signieren: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Zertifikat parsen: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Schlüssel kodieren: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Schlüssel speichern: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return BlockpageCAStatus{}, fmt.Errorf("CA-Zertifikat speichern: %w", err)
	}

	m.caCert = parsed
	m.caKey = key
	m.caCertPEM = certPEM
	m.leafCache = make(map[string]*tls.Certificate)
	return m.caStatusLocked(), nil
}

// RegenerateBlockpageCA replaces the local Blockpage Root-CA and clears all cached leaf certificates.
func (m *Manager) RegenerateBlockpageCA() (BlockpageCAStatus, error) {
	m.caMu.Lock()
	certPath, keyPath := m.blockpageCAPaths()
	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	m.caCert = nil
	m.caKey = nil
	m.caCertPEM = nil
	m.leafCache = make(map[string]*tls.Certificate)
	m.caMu.Unlock()
	return m.EnsureBlockpageCA()
}

// BlockpageCACertPEM returns the public Root-CA certificate PEM (never the private key), creating the CA if needed.
func (m *Manager) BlockpageCACertPEM() ([]byte, error) {
	if _, err := m.EnsureBlockpageCA(); err != nil {
		return nil, err
	}
	m.caMu.Lock()
	defer m.caMu.Unlock()
	out := make([]byte, len(m.caCertPEM))
	copy(out, m.caCertPEM)
	return out, nil
}

// GetBlockpageLeafCert returns a cached or freshly signed 30-day TLS leaf certificate for serverName
// signed by the local Blockpage Root-CA.
func (m *Manager) GetBlockpageLeafCert(serverName string) (*tls.Certificate, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(serverName)), ".")
	if host == "" {
		return nil, errors.New("kein SNI-Hostname vorhanden")
	}
	if net.ParseIP(host) != nil {
		return nil, errors.New("IP-Literale werden nicht über die Blockpage-CA signiert")
	}
	if strings.ContainsAny(host, " \t\r\n/\\:*?\"<>|") {
		return nil, errors.New("ungültiger SNI-Hostname")
	}

	if _, err := m.EnsureBlockpageCA(); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	m.caMu.Lock()
	defer m.caMu.Unlock()

	if m.leafCache == nil {
		m.leafCache = make(map[string]*tls.Certificate)
	}
	if cached, ok := m.leafCache[host]; ok && cached.Leaf != nil && cached.Leaf.NotAfter.After(now.Add(24*time.Hour)) {
		return cached, nil
	}
	if len(m.leafCache) >= blockpageLeafCacheMax {
		m.leafCache = make(map[string]*tls.Certificate)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("Leaf-Schlüssel erzeugen: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("Leaf-Seriennummer erzeugen: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		DNSNames:    []string{host},
		NotBefore:   now.Add(-10 * time.Minute),
		NotAfter:    now.AddDate(0, 0, 30),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &leafKey.PublicKey, m.caKey)
	if err != nil {
		return nil, fmt.Errorf("Leaf-Zertifikat signieren: %w", err)
	}
	parsedLeaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("Leaf-Zertifikat parsen: %w", err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{leafDER, m.caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	m.leafCache[host] = tlsCert
	return tlsCert, nil
}
