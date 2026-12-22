package web

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"local-dns/internal/config"
)

type tlsVerifyResult struct {
	TargetID            string   `json:"target_id"`
	TargetName          string   `json:"target_name"`
	TargetType          string   `json:"target_type"`
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Reachable           bool     `json:"reachable"`
	Issuer              string   `json:"issuer,omitempty"`
	SubjectCN           string   `json:"subject_cn,omitempty"`
	DNSNames            []string `json:"dns_names,omitempty"`
	NotAfter            string   `json:"not_after,omitempty"`
	DaysLeft            int      `json:"days_left"`
	FingerprintSHA256   string   `json:"fingerprint_sha256,omitempty"`
	LocalFingerprint    string   `json:"local_fingerprint_sha256,omitempty"`
	MatchesLocal        bool     `json:"matches_local"`
	CheckedAt           string   `json:"checked_at"`
	Error               string   `json:"error,omitempty"`
}

func resolveDeployTargetHostPort(t config.CertDeployTarget) (string, int, error) {
	raw := strings.TrimSpace(t.URL)
	if raw == "" {
		return "", 0, fmt.Errorf("keine URL für Deploy-Ziel %q konfiguriert", t.Name)
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", 0, fmt.Errorf("ungültige Ziel-URL %q", t.URL)
	}
	host := u.Hostname()
	port := 443
	if p := u.Port(); p != "" {
		if n, perr := strconv.Atoi(p); perr == nil && n > 0 && n <= 65535 {
			port = n
		}
	} else {
		switch strings.ToLower(t.Type) {
		case config.DeployTypeSynology:
			port = 5001
		case config.DeployTypeProxmox:
			port = 8006
		default:
			port = 443
		}
	}
	return host, port, nil
}

func certFingerprintSHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func parseFirstCertPEM(pemBytes []byte) *x509.Certificate {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

func probeLiveTLSTarget(ctx context.Context, target config.CertDeployTarget, localLeafPEM []byte) tlsVerifyResult {
	res := tlsVerifyResult{
		TargetID:   target.ID,
		TargetName: target.Name,
		TargetType: target.Type,
		CheckedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	if len(localLeafPEM) > 0 {
		if localCert := parseFirstCertPEM(localLeafPEM); localCert != nil {
			res.LocalFingerprint = certFingerprintSHA256(localCert)
		}
	}

	host, port, err := resolveDeployTargetHostPort(target)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Host = host
	res.Port = port

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // Intentionally inspect self-signed/expired LAN certs too.
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
	}
	if net.ParseIP(host) != nil {
		tlsCfg.ServerName = ""
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = fmt.Sprintf("TCP-Verbindung zu %s fehlgeschlagen: %v", addr, err)
		return res
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, tlsCfg)
	if dl, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(dl)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.Error = fmt.Sprintf("TLS-Handshake mit %s fehlgeschlagen: %v", addr, err)
		return res
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		res.Error = "Zielhost hat kein Zertifikat geliefert"
		return res
	}
	leaf := state.PeerCertificates[0]
	res.Reachable = true
	res.SubjectCN = leaf.Subject.CommonName
	res.Issuer = leaf.Issuer.CommonName
	if res.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		res.Issuer = leaf.Issuer.Organization[0]
	}
	res.DNSNames = leaf.DNSNames
	res.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	res.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	res.FingerprintSHA256 = certFingerprintSHA256(leaf)
	if res.LocalFingerprint != "" {
		res.MatchesLocal = strings.EqualFold(res.FingerprintSHA256, res.LocalFingerprint)
	}
	return res
}

func (s *Server) handleVerifyTLSDeployTarget(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Ziel-ID fehlt")
		return
	}

	var target config.CertDeployTarget
	found := false
	for _, t := range s.store.Snapshot().TLS.DeployTargets {
		if t.ID == id {
			target = t
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "Deploy-Ziel nicht gefunden")
		return
	}

	var localLeafPEM []byte
	if s.tlsMgr != nil {
		if bundle, err := s.tlsMgr.ExportBundleForCert(target.CertID); err == nil && bundle != nil {
			localLeafPEM = bundle.LeafCertPEM
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()

	res := probeLiveTLSTarget(ctx, target, localLeafPEM)
	writeJSON(w, http.StatusOK, res)
}
