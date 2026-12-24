package tlsmanager

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"local-dns/internal/config"
	"local-dns/internal/notify"
)

const (
	deployTimeout    = 30 * time.Second
	maxDeployHistory = 15
)

var deployRetryBackoffs = []time.Duration{
	5 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
	6 * time.Hour,
}

// CertBundle holds the separated and combined PEM components of the active TLS certificate.
type CertBundle struct {
	KeyPEM       []byte // Private key PEM block
	LeafCertPEM  []byte // Primary leaf CERTIFICATE PEM block
	InterCertPEM []byte // Intermediate CA CERTIFICATE PEM blocks (may be empty)
	FullChainPEM []byte // Leaf + Intermediate CERTIFICATE PEM blocks
	CombinedPEM  []byte // Private key + FullChain (used by FRITZ!Box BoxCertImportFile)
	Subject      string
	NotAfter     time.Time
}

// DeployResult describes the outcome of a single certificate deployment attempt.
type DeployResult struct {
	TargetID   string `json:"target_id"`
	TargetName string `json:"target_name"`
	TargetType string `json:"target_type"`
	Success    bool   `json:"success"`
	Message    string `json:"message"`
	DeployedAt string `json:"deployed_at,omitempty"`
}

// ExportBundle reads the active certificate and private key from disk (supporting DNS-01, HTTP-01, and Manual modes)
// and splits them into leaf cert, intermediate chain, key, and combined PEM.
func (m *Manager) ExportBundle() (*CertBundle, error) {
	cfg := m.store.Snapshot().TLS

	var certRaw, keyRaw []byte
	var err error

	switch cfg.Mode {
	case config.TLSModeDNS01:
		certPath, keyPath := dns01CertPaths(cfg.CertDir, cfg.Domain)
		certRaw, err = os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("kein DNS-01 Zertifikat gefunden (%s) — bitte zuerst ein Zertifikat anfordern", certPath)
		}
		keyRaw, err = os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("kein DNS-01 Private-Key gefunden (%s)", keyPath)
		}

	case config.TLSModeManual:
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("keine Zertifikats-Dateien im manuellen Modus konfiguriert")
		}
		certRaw, err = os.ReadFile(cfg.CertFile)
		if err != nil {
			return nil, fmt.Errorf("Zertifikat %s konnte nicht gelesen werden: %w", cfg.CertFile, err)
		}
		keyRaw, err = os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("Private-Key %s konnte nicht gelesen werden: %w", cfg.KeyFile, err)
		}

	case config.TLSModeHTTP01:
		if cfg.Domain == "" {
			return nil, errors.New("keine Domain für HTTP-01 konfiguriert")
		}
		combinedPath := filepath.Join(cfg.CertDir, cfg.Domain)
		raw, rerr := os.ReadFile(combinedPath)
		if rerr != nil {
			return nil, fmt.Errorf("noch kein gecachtes HTTP-01 Zertifikat für %s vorhanden — bitte zuerst anfordern", cfg.Domain)
		}
		certRaw = raw
		keyRaw = raw

	default:
		return nil, fmt.Errorf("unbekannter TLS-Modus %q", cfg.Mode)
	}

	return parseCertBundle(certRaw, keyRaw)
}

func parseCertBundle(certRaw, keyRaw []byte) (*CertBundle, error) {
	var keyBlocks []*pem.Block
	rest := keyRaw
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			keyBlocks = append(keyBlocks, blk)
		}
	}
	if len(keyBlocks) == 0 {
		return nil, errors.New("kein gültiger Private-Key (PEM) im Zertifikatspaket gefunden")
	}

	var certBlocks []*pem.Block
	rest = certRaw
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			certBlocks = append(certBlocks, blk)
		}
	}
	if len(certBlocks) == 0 {
		return nil, errors.New("kein gültiges X.509-Zertifikat (PEM) gefunden")
	}

	keyPEM := pem.EncodeToMemory(keyBlocks[0])
	leafPEM := pem.EncodeToMemory(certBlocks[0])

	var interBuf bytes.Buffer
	var fullBuf bytes.Buffer
	fullBuf.Write(leafPEM)
	for i := 1; i < len(certBlocks); i++ {
		enc := pem.EncodeToMemory(certBlocks[i])
		interBuf.Write(enc)
		fullBuf.Write(enc)
	}

	fullChainPEM := fullBuf.Bytes()
	interPEM := interBuf.Bytes()

	// Verify that key and certificate match cleanly before uploading to external devices.
	pair, err := tls.X509KeyPair(fullChainPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("Zertifikat und Private-Key passen nicht zusammen: %w", err)
	}

	var subject string
	var notAfter time.Time
	if len(pair.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(pair.Certificate[0]); perr == nil {
			subject = leaf.Subject.CommonName
			if subject == "" && len(leaf.DNSNames) > 0 {
				subject = leaf.DNSNames[0]
			}
			notAfter = leaf.NotAfter
		}
	}

	var combined bytes.Buffer
	combined.Write(keyPEM)
	if !bytes.HasSuffix(keyPEM, []byte("\n")) {
		combined.WriteByte('\n')
	}
	combined.Write(fullChainPEM)

	return &CertBundle{
		KeyPEM:       keyPEM,
		LeafCertPEM:  leafPEM,
		InterCertPEM: interPEM,
		FullChainPEM: fullChainPEM,
		CombinedPEM:  combined.Bytes(),
		Subject:      subject,
		NotAfter:     notAfter,
	}, nil
}

// DeployToTarget pushes the active certificate immediately to the specified target.
func (m *Manager) DeployToTarget(ctx context.Context, targetID string) (DeployResult, error) {
	return m.DeployToTargetWithTrigger(ctx, targetID, "manual")
}

// DeployToTargetWithTrigger executes a certificate deployment and records history & retry state.
func (m *Manager) DeployToTargetWithTrigger(ctx context.Context, targetID, trigger string) (DeployResult, error) {
	if trigger == "" {
		trigger = "manual"
	}
	snap := m.store.Snapshot()
	var target config.CertDeployTarget
	found := false
	for _, t := range snap.TLS.DeployTargets {
		if t.ID == targetID {
			target = t
			found = true
			break
		}
	}
	if !found {
		return DeployResult{}, fmt.Errorf("Deploy-Ziel %q nicht gefunden", targetID)
	}

	bundle, err := m.ExportBundleForCert(target.CertID)
	if err != nil {
		m.recordDeployOutcome(target.ID, "", err.Error(), trigger, false)
		return DeployResult{
			TargetID:   target.ID,
			TargetName: target.Name,
			TargetType: target.Type,
			Success:    false,
			Message:    err.Error(),
		}, err
	}

	dctx, cancel := context.WithTimeout(ctx, deployTimeout)
	defer cancel()

	var msg string
	switch target.Type {
	case config.DeployTypeFritzBox:
		msg, err = deployFritzBox(dctx, target, bundle)
	case config.DeployTypeSynology:
		msg, err = deploySynology(dctx, target, bundle)
	case config.DeployTypeProxmox:
		msg, err = deployProxmox(dctx, target, bundle)
	case config.DeployTypeTrueNAS:
		msg, err = deployTrueNAS(dctx, target, bundle)
	case config.DeployTypeOPNsense:
		msg, err = deployOPNsense(dctx, target, bundle)
	case config.DeployTypeUniFi:
		msg, err = deployUniFi(dctx, target, bundle)
	case config.DeployTypeSSH:
		msg, err = deploySSH(dctx, target, bundle)
	case config.DeployTypeQNAP:
		msg, err = deployQNAP(dctx, target, bundle)
	case config.DeployTypeUnraid:
		msg, err = deployUnraid(dctx, target, bundle)
	case config.DeployTypePfSense:
		msg, err = deployPfSense(dctx, target, bundle)
	case config.DeployTypeNPM:
		msg, err = deployNPM(dctx, target, bundle)
	case config.DeployTypePortainer:
		msg, err = deployPortainer(dctx, target, bundle)
	case config.DeployTypeWebhook:
		msg, err = deployWebhook(dctx, target, bundle)
	default:
		err = fmt.Errorf("nicht unterstützter Ziel-Typ %q", target.Type)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		log.Printf("[tls-deploy] Fehler bei %s (%s): %v", target.Name, target.Type, err)
		m.recordDeployOutcome(target.ID, "", err.Error(), trigger, trigger == "auto" || trigger == "retry")
		return DeployResult{
			TargetID:   target.ID,
			TargetName: target.Name,
			TargetType: target.Type,
			Success:    false,
			Message:    err.Error(),
		}, err
	}

	log.Printf("[tls-deploy] Zertifikat erfolgreich auf %s (%s) eingespielt: %s", target.Name, target.Type, msg)
	m.recordDeployOutcome(target.ID, nowStr, msg, trigger, false)
	return DeployResult{
		TargetID:   target.ID,
		TargetName: target.Name,
		TargetType: target.Type,
		Success:    true,
		Message:    msg,
		DeployedAt: nowStr,
	}, nil
}

// TestDeployTarget runs a non-destructive connectivity/auth dry-run against a configured deploy target.
func (m *Manager) TestDeployTarget(ctx context.Context, targetID string) (DeployResult, error) {
	snap := m.store.Snapshot()
	var target config.CertDeployTarget
	found := false
	for _, t := range snap.TLS.DeployTargets {
		if t.ID == targetID {
			target = t
			found = true
			break
		}
	}
	if !found {
		return DeployResult{}, fmt.Errorf("Deploy-Ziel %q nicht gefunden", targetID)
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	msg, err := testDeployTarget(dctx, target)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		m.appendDeployHistory(target.ID, config.CertDeployHistoryEntry{
			Timestamp: nowStr,
			Trigger:   "dry-run",
			Success:   false,
			Message:   err.Error(),
		})
		return DeployResult{
			TargetID:   target.ID,
			TargetName: target.Name,
			TargetType: target.Type,
			Success:    false,
			Message:    err.Error(),
		}, err
	}
	m.appendDeployHistory(target.ID, config.CertDeployHistoryEntry{
		Timestamp: nowStr,
		Trigger:   "dry-run",
		Success:   true,
		Message:   msg,
	})
	return DeployResult{
		TargetID:   target.ID,
		TargetName: target.Name,
		TargetType: target.Type,
		Success:    true,
		Message:    msg,
	}, nil
}

// StartRetryLoop runs a lightweight background loop that retries failed auto-deploys with exponential backoff.
func (m *Manager) StartRetryLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.processPendingRetries(ctx)
			}
		}
	}()
}

func (m *Manager) processPendingRetries(ctx context.Context) {
	now := time.Now().UTC()
	targets := m.store.Snapshot().TLS.DeployTargets
	for _, t := range targets {
		if !t.AutoDeploy || t.NextRetryAt == "" || t.RetryCount <= 0 {
			continue
		}
		due, err := time.Parse(time.RFC3339, t.NextRetryAt)
		if err != nil || now.Before(due) {
			continue
		}
		log.Printf("[tls-deploy] Automatischer Retry #%d für %s (%s)", t.RetryCount, t.Name, t.Type)
		res, derr := m.DeployToTargetWithTrigger(ctx, t.ID, "retry")
		m.mu.RLock()
		n := m.notifier
		m.mu.RUnlock()
		if n != nil {
			if derr == nil {
				n.NotifyAsync(notify.Message{
					Event: notify.EventTLSRenewed,
					Level: notify.LevelSuccess,
					Title: fmt.Sprintf("Zertifikat-Retry erfolgreich (%s)", t.Name),
					Body:  res.Message,
				})
			} else if t.RetryCount >= len(deployRetryBackoffs) {
				n.NotifyAsync(notify.Message{
					Event: notify.EventTLSError,
					Level: notify.LevelError,
					Title: fmt.Sprintf("Zertifikat-Deploy endgültig fehlgeschlagen (%s)", t.Name),
					Body:  fmt.Sprintf("Nach %d Versuchen abgebrochen: %v", t.RetryCount+1, derr),
				})
			}
		}
	}
}

// DeployAllAuto deploys the primary certificate to all auto-deploy targets assigned to the primary certificate.
func (m *Manager) DeployAllAuto(ctx context.Context) {
	m.DeployAutoForCert(ctx, "")
}

// DeployAutoForCert deploys a specific certificate ("" / "default" = primary cert, or a ManagedCertificate ID)
// to all targets that have AutoDeploy enabled and match that certificate.
func (m *Manager) DeployAutoForCert(ctx context.Context, certID string) {
	want := strings.TrimSpace(certID)
	if want == "default" {
		want = ""
	}
	tlsCfg := m.store.Snapshot().TLS
	targets := tlsCfg.DeployTargets
	defaultCertID := ""
	if def := tlsCfg.EffectiveDefaultCert(); def != nil && tlsCfg.CertFile == "" && tlsCfg.KeyFile == "" {
		defaultCertID = def.ID
	}
	for _, t := range targets {
		if !t.AutoDeploy {
			continue
		}
		tCert := strings.TrimSpace(t.CertID)
		if tCert == "default" {
			tCert = ""
		}
		match := tCert == want
		// If the renewed cert is the unified default cert, also deploy to targets using the default ("") selection.
		if !match && defaultCertID != "" && ((want == defaultCertID && tCert == "") || (want == "" && tCert == defaultCertID)) {
			match = true
		}
		if !match {
			continue
		}
		// Respect optional maintenance window (e.g. 03:00–05:00) for auto-deploys.
		if !inDeployWindow(time.Now(), tlsCfg.DeployWindowStart, tlsCfg.DeployWindowEnd) {
			nextAt := nextDeployWindowStart(time.Now(), tlsCfg.DeployWindowStart)
			log.Printf("[tls-deploy] %s außerhalb Wartungsfenster (%s–%s) — vorgemerkt für %s",
				t.Name, tlsCfg.DeployWindowStart, tlsCfg.DeployWindowEnd, nextAt.Format(time.RFC3339))
			_ = m.store.Update(func(c *config.Config) error {
				for i := range c.TLS.DeployTargets {
					if c.TLS.DeployTargets[i].ID == t.ID {
						if c.TLS.DeployTargets[i].RetryCount == 0 {
							c.TLS.DeployTargets[i].RetryCount = 1
						}
						c.TLS.DeployTargets[i].NextRetryAt = nextAt.UTC().Format(time.RFC3339)
						break
					}
				}
				return nil
			})
			continue
		}
		res, err := m.DeployToTargetWithTrigger(ctx, t.ID, "auto")
		m.mu.RLock()
		n := m.notifier
		m.mu.RUnlock()
		if n != nil {
			if err != nil {
				n.NotifyAsync(notify.Message{
					Event: notify.EventTLSError,
					Level: notify.LevelError,
					Title: fmt.Sprintf("Zertifikat-Deploy fehlgeschlagen (%s)", t.Name),
					Body:  err.Error(),
				})
			} else {
				n.NotifyAsync(notify.Message{
					Event: notify.EventTLSRenewed,
					Level: notify.LevelSuccess,
					Title: fmt.Sprintf("Zertifikat eingespielt (%s)", t.Name),
					Body:  res.Message,
				})
			}
		}
	}
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func inDeployWindow(now time.Time, startStr, endStr string) bool {
	startMin, ok1 := parseHHMM(startStr)
	endMin, ok2 := parseHHMM(endStr)
	if !ok1 || !ok2 || startMin == endMin {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	// Overnight window (e.g. 23:00–05:00)
	return cur >= startMin || cur < endMin
}

func nextDeployWindowStart(now time.Time, startStr string) time.Time {
	startMin, ok := parseHHMM(startStr)
	if !ok {
		return now.Add(5 * time.Minute)
	}
	candidate := time.Date(now.Year(), now.Month(), now.Day(), startMin/60, startMin%60, 0, 0, now.Location())
	if !candidate.After(now) {
		candidate = candidate.Add(24 * time.Hour)
	}
	return candidate
}

func (m *Manager) appendDeployHistory(targetID string, entry config.CertDeployHistoryEntry) {
	_ = m.store.Update(func(c *config.Config) error {
		for i := range c.TLS.DeployTargets {
			if c.TLS.DeployTargets[i].ID == targetID {
				hist := append([]config.CertDeployHistoryEntry{entry}, c.TLS.DeployTargets[i].History...)
				if len(hist) > maxDeployHistory {
					hist = hist[:maxDeployHistory]
				}
				c.TLS.DeployTargets[i].History = hist
				break
			}
		}
		return nil
	})
}

func (m *Manager) recordDeployOutcome(targetID, deployedAt, msg, trigger string, scheduleRetry bool) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	success := deployedAt != ""
	_ = m.store.Update(func(c *config.Config) error {
		for i := range c.TLS.DeployTargets {
			t := &c.TLS.DeployTargets[i]
			if t.ID != targetID {
				continue
			}
			if success {
				t.LastDeployed = deployedAt
				t.LastError = ""
				t.RetryCount = 0
				t.NextRetryAt = ""
			} else {
				t.LastError = msg
				if scheduleRetry && t.RetryCount < len(deployRetryBackoffs) {
					delay := deployRetryBackoffs[t.RetryCount]
					t.RetryCount++
					t.NextRetryAt = now.Add(delay).Format(time.RFC3339)
				} else if scheduleRetry {
					t.NextRetryAt = ""
				}
			}
			hist := append([]config.CertDeployHistoryEntry{{
				Timestamp: nowStr,
				Trigger:   trigger,
				Success:   success,
				Message:   msg,
			}}, t.History...)
			if len(hist) > maxDeployHistory {
				hist = hist[:maxDeployHistory]
			}
			t.History = hist
			break
		}
		return nil
	})
}

// --- AVM FRITZ!Box (FRITZ!OS PBKDF2 v2 + Legacy MD5 + /cgi-bin/firmwarecfg) ---

type fritzSessionInfo struct {
	SID       string `xml:"SID"`
	Challenge string `xml:"Challenge"`
	BlockTime int    `xml:"BlockTime"`
}

func deployFritzBox(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := &http.Client{
		Timeout: deployTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN devices with self-signed certs
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	baseURL := strings.TrimRight(target.URL, "/")

	// 1. Request login challenge (version=2 supports PBKDF2 on FRITZ!OS 7.24+ and falls back cleanly on older versions).
	chalReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/login_sid.lua?version=2", nil)
	if err != nil {
		return "", fmt.Errorf("FRITZ!Box URL ungültig: %w", err)
	}
	chalResp, err := client.Do(chalReq)
	if err != nil {
		return "", fmt.Errorf("FRITZ!Box nicht erreichbar (%s): %w", baseURL, err)
	}
	chalBody, _ := io.ReadAll(io.LimitReader(chalResp.Body, 64*1024))
	chalResp.Body.Close()
	if chalResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("FRITZ!Box Login-Endpunkt antwortete mit HTTP %d", chalResp.StatusCode)
	}

	var info fritzSessionInfo
	if err := xml.Unmarshal(chalBody, &info); err != nil {
		return "", fmt.Errorf("FRITZ!Box Session-XML ungültig: %w", err)
	}
	if info.BlockTime > 0 {
		return "", fmt.Errorf("FRITZ!Box blockiert Anmeldungen noch für %d Sekunden", info.BlockTime)
	}

	sid := strings.TrimSpace(info.SID)
	if sid == "" || sid == "0000000000000000" {
		responseStr, err := solveFritzChallenge(info.Challenge, target.Password)
		if err != nil {
			return "", err
		}

		form := url.Values{}
		if target.Username != "" {
			form.Set("username", target.Username)
		}
		form.Set("response", responseStr)

		authReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/login_sid.lua?version=2", strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		authResp, err := client.Do(authReq)
		if err != nil {
			return "", fmt.Errorf("FRITZ!Box Anmeldung fehlgeschlagen: %w", err)
		}
		authBody, _ := io.ReadAll(io.LimitReader(authResp.Body, 64*1024))
		authResp.Body.Close()

		var authInfo fritzSessionInfo
		if err := xml.Unmarshal(authBody, &authInfo); err != nil {
			return "", fmt.Errorf("FRITZ!Box Login-Antwort ungültig: %w", err)
		}
		if authInfo.BlockTime > 0 {
			return "", fmt.Errorf("FRITZ!Box Anmeldung abgelehnt (falscher Benutzer/Passwort, Sperrzeit: %ds)", authInfo.BlockTime)
		}
		sid = strings.TrimSpace(authInfo.SID)
		if sid == "" || sid == "0000000000000000" {
			return "", errors.New("FRITZ!Box Anmeldung fehlgeschlagen — bitte Benutzername und Passwort prüfen (FRITZ!Box-Benutzer braucht Einstellungs-Rechte)")
		}
	}

	// Always invalidate the FRITZ!Box session after upload.
	defer func() {
		lctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if lreq, lerr := http.NewRequestWithContext(lctx, http.MethodGet, baseURL+"/login_sid.lua?version=2&logout=1&sid="+url.QueryEscape(sid), nil); lerr == nil {
			if lresp, derr := client.Do(lreq); derr == nil {
				_, _ = io.Copy(io.Discard, lresp.Body)
				lresp.Body.Close()
			}
		}
	}()

	// 2. Build multipart/form-data upload to /cgi-bin/firmwarecfg.
	var payload bytes.Buffer
	mw := multipart.NewWriter(&payload)
	_ = mw.WriteField("sid", sid)
	_ = mw.WriteField("BoxCertPassword", "")

	partHeader := make(textproto.MIMEHeader)
	partHeader.Set("Content-Disposition", `form-data; name="BoxCertImportFile"; filename="BoxCert.pem"`)
	partHeader.Set("Content-Type", "application/x-pem-file")
	fw, err := mw.CreatePart(partHeader)
	if err != nil {
		return "", fmt.Errorf("FRITZ!Box Upload-Paket erstellen: %w", err)
	}
	if _, err := fw.Write(bundle.CombinedPEM); err != nil {
		return "", err
	}
	if err := mw.Close(); err != nil {
		return "", err
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/cgi-bin/firmwarecfg", &payload)
	if err != nil {
		return "", err
	}
	upReq.Header.Set("Content-Type", mw.FormDataContentType())

	upResp, err := client.Do(upReq)
	if err != nil {
		return "", fmt.Errorf("Zertifikat-Upload an FRITZ!Box fehlgeschlagen: %w", err)
	}
	upBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 128*1024))
	upResp.Body.Close()

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		return "", fmt.Errorf("FRITZ!Box Upload antwortete mit HTTP %d", upResp.StatusCode)
	}

	lower := strings.ToLower(string(upBody))
	if strings.Contains(lower, "erfolgreich") || strings.Contains(lower, "succeeded") || strings.Contains(lower, "successfully") || strings.Contains(lower, "importiert") && !strings.Contains(lower, "nicht") && !strings.Contains(lower, "fehler") {
		return fmt.Sprintf("Zertifikat (%s) erfolgreich in FRITZ!Box importiert", bundle.Subject), nil
	}
	if strings.Contains(lower, "fehler") || strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "ungültig") || strings.Contains(lower, "invalid") || strings.Contains(lower, "nicht") {
		return "", fmt.Errorf("FRITZ!Box lehnte das Zertifikat ab (prüfe FRITZ!OS-Version & Benutzerrechte; Antwort-Auszug: %s)", summarizeHTMLSnippet(string(upBody)))
	}

	return fmt.Sprintf("Zertifikat (%s) an FRITZ!Box übertragen", bundle.Subject), nil
}

// solveFritzChallenge computes the FRITZ!OS PBKDF2-HMAC-SHA256 (version 2) or legacy MD5 challenge response.
func solveFritzChallenge(challenge, password string) (string, error) {
	ch := strings.TrimSpace(challenge)
	if ch == "" {
		return "", errors.New("FRITZ!Box lieferte keine Login-Challenge")
	}

	// Modern FRITZ!OS 7.24+ / 8.x: "2$<iter1>$<salt1_hex>$<iter2>$<salt2_hex>"
	if strings.HasPrefix(ch, "2$") {
		parts := strings.Split(ch, "$")
		if len(parts) != 5 {
			return "", fmt.Errorf("ungültiges FRITZ!Box PBKDF2 Challenge-Format %q", ch)
		}
		iter1, err1 := strconv.Atoi(parts[1])
		salt1, err2 := hex.DecodeString(parts[2])
		iter2, err3 := strconv.Atoi(parts[3])
		salt2Hex := parts[4]
		salt2, err4 := hex.DecodeString(salt2Hex)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || iter1 <= 0 || iter2 <= 0 {
			return "", errors.New("FRITZ!Box PBKDF2 Parameter konnten nicht geparst werden")
		}
		if iter1 > 1000000 || iter2 > 1000000 {
			return "", errors.New("FRITZ!Box PBKDF2 Iterationszahl ungewöhnlich hoch")
		}
		hash1 := pbkdf2.Key([]byte(password), salt1, iter1, 32, sha256.New)
		hash2 := pbkdf2.Key(hash1, salt2, iter2, 32, sha256.New)
		return salt2Hex + "$" + hex.EncodeToString(hash2), nil
	}

	// Legacy FRITZ!OS MD5 fallback: UTF-16LE("<challenge>-<password>"), non-ISO-8859-1 runes replaced with '.'
	var utf16Buf bytes.Buffer
	combined := ch + "-" + password
	for _, r := range combined {
		code := uint16(r)
		if r > 255 {
			code = uint16('.')
		}
		_ = binary.Write(&utf16Buf, binary.LittleEndian, code)
	}
	sum := md5.Sum(utf16Buf.Bytes())
	return ch + "-" + hex.EncodeToString(sum[:]), nil
}

// --- Synology NAS (DSM 6 & DSM 7 Web API) ---

type synoAPIResponse struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *struct {
		Code int `json:"code"`
	} `json:"error"`
}

func deploySynology(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Timeout: deployTimeout,
		Jar:     jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN NAS with self-signed cert
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	baseURL := strings.TrimRight(target.URL, "/")
	entryURL := baseURL + "/webapi/entry.cgi"

	// 1. Login via SYNO.API.Auth (try DSM 7 v7 -> DSM 6.2 v6 -> legacy v3).
	var sid, synoToken string
	var authErr error
	for _, apiVer := range []string{"7", "6", "3"} {
		form := url.Values{}
		form.Set("api", "SYNO.API.Auth")
		form.Set("version", apiVer)
		form.Set("method", "login")
		form.Set("account", target.Username)
		form.Set("passwd", target.Password)
		form.Set("session", "LocalDNS")
		form.Set("format", "sid")
		if apiVer == "7" || apiVer == "6" {
			form.Set("enable_syno_token", "yes")
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, entryURL, strings.NewReader(form.Encode()))
		if err != nil {
			return "", fmt.Errorf("Synology URL ungültig: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("Synology NAS nicht erreichbar (%s): %w", baseURL, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()

		var parsed synoAPIResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", fmt.Errorf("Synology API-Antwort ungültig (HTTP %d): %w", resp.StatusCode, err)
		}
		if parsed.Success {
			var authData struct {
				SID       string `json:"sid"`
				SynoToken string `json:"synotoken"`
			}
			_ = json.Unmarshal(parsed.Data, &authData)
			sid = authData.SID
			synoToken = authData.SynoToken
			authErr = nil
			break
		}
		code := 0
		if parsed.Error != nil {
			code = parsed.Error.Code
		}
		// Error 104 = API version not supported -> try older version
		if code == 104 {
			authErr = fmt.Errorf("Synology API-Version %s nicht unterstützt", apiVer)
			continue
		}
		return "", fmt.Errorf("Synology Anmeldung fehlgeschlagen: %s", describeSynoAuthError(code))
	}
	if authErr != nil {
		return "", authErr
	}
	if sid == "" {
		return "", errors.New("Synology Anmeldung lieferte keine Session-ID (SID)")
	}

	// Always log out cleanly when finished.
	defer func() {
		lctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		form := url.Values{}
		form.Set("api", "SYNO.API.Auth")
		form.Set("version", "6")
		form.Set("method", "logout")
		form.Set("session", "LocalDNS")
		form.Set("_sid", sid)
		if lreq, lerr := http.NewRequestWithContext(lctx, http.MethodPost, entryURL, strings.NewReader(form.Encode())); lerr == nil {
			lreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if synoToken != "" {
				lreq.Header.Set("X-SYNO-TOKEN", synoToken)
			}
			if lresp, derr := client.Do(lreq); derr == nil {
				_, _ = io.Copy(io.Discard, lresp.Body)
				lresp.Body.Close()
			}
		}
	}()

	certDesc := strings.TrimSpace(target.CertDesc)
	if certDesc == "" {
		certDesc = bundle.Subject
	}
	if certDesc == "" {
		certDesc = "LocalDNS"
	}

	// 2. Query existing certificates via SYNO.Core.Certificate.CRT (method=list) to update in-place if description matches.
	existingID := ""
	listForm := url.Values{}
	listForm.Set("api", "SYNO.Core.Certificate.CRT")
	listForm.Set("version", "1")
	listForm.Set("method", "list")
	listForm.Set("_sid", sid)

	if listReq, err := http.NewRequestWithContext(ctx, http.MethodPost, entryURL, strings.NewReader(listForm.Encode())); err == nil {
		listReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if synoToken != "" {
			listReq.Header.Set("X-SYNO-TOKEN", synoToken)
		}
		if listResp, derr := client.Do(listReq); derr == nil {
			listBody, _ := io.ReadAll(io.LimitReader(listResp.Body, 256*1024))
			listResp.Body.Close()
			var listParsed synoAPIResponse
			if json.Unmarshal(listBody, &listParsed) == nil && listParsed.Success {
				var crtList struct {
					Certificates []struct {
						ID        string `json:"id"`
						Desc      string `json:"desc"`
						IsDefault bool   `json:"is_default"`
					} `json:"certificates"`
				}
				if json.Unmarshal(listParsed.Data, &crtList) == nil {
					for _, c := range crtList.Certificates {
						if strings.EqualFold(strings.TrimSpace(c.Desc), certDesc) {
							existingID = c.ID
							break
						}
					}
				}
			}
		}
	}

	// 3. Upload certificate via SYNO.Core.Certificate (method=import) as multipart/form-data.
	var payload bytes.Buffer
	mw := multipart.NewWriter(&payload)
	_ = mw.WriteField("api", "SYNO.Core.Certificate")
	_ = mw.WriteField("version", "1")
	_ = mw.WriteField("method", "import")
	_ = mw.WriteField("_sid", sid)
	_ = mw.WriteField("id", existingID)
	_ = mw.WriteField("desc", certDesc)
	if target.SetAsDefault {
		_ = mw.WriteField("as_default", "true")
	}

	if err := writePEMPart(mw, "key", "privkey.pem", bundle.KeyPEM); err != nil {
		return "", err
	}
	if err := writePEMPart(mw, "cert", "cert.pem", bundle.LeafCertPEM); err != nil {
		return "", err
	}
	if len(bundle.InterCertPEM) > 0 {
		if err := writePEMPart(mw, "inter_cert", "chain.pem", bundle.InterCertPEM); err != nil {
			return "", err
		}
	}
	if err := mw.Close(); err != nil {
		return "", err
	}

	importURL := entryURL + "?api=SYNO.Core.Certificate&version=1&method=import&_sid=" + url.QueryEscape(sid)
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, importURL, &payload)
	if err != nil {
		return "", err
	}
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	if synoToken != "" {
		upReq.Header.Set("X-SYNO-TOKEN", synoToken)
	}

	upResp, err := client.Do(upReq)
	if err != nil {
		return "", fmt.Errorf("Synology Zertifikat-Import fehlgeschlagen: %w", err)
	}
	upBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 128*1024))
	upResp.Body.Close()

	var upParsed synoAPIResponse
	if err := json.Unmarshal(upBody, &upParsed); err != nil {
		return "", fmt.Errorf("Synology Import-Antwort ungültig (HTTP %d): %w", upResp.StatusCode, err)
	}
	if !upParsed.Success {
		code := 0
		if upParsed.Error != nil {
			code = upParsed.Error.Code
		}
		return "", fmt.Errorf("Synology lehnte den Zertifikat-Import ab (Fehlercode %d — prüfe Admin-Rechte & Zertifikatskette)", code)
	}

	actionWord := "neu importiert"
	if existingID != "" {
		actionWord = "aktualisiert (In-Place)"
	}
	defHint := ""
	if target.SetAsDefault {
		defHint = " & als Standard gesetzt"
	}
	return fmt.Sprintf("Zertifikat \"%s\" erfolgreich auf Synology NAS %s%s", certDesc, actionWord, defHint), nil
}

func writePEMPart(mw *multipart.Writer, fieldName, fileName string, content []byte) error {
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, fieldName, fileName))
	h.Set("Content-Type", "application/octet-stream")
	pw, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = pw.Write(content)
	return err
}

func describeSynoAuthError(code int) string {
	switch code {
	case 400:
		return "Benutzername oder Passwort falsch (Code 400)"
	case 401:
		return "Benutzerkonto ist deaktiviert (Code 401)"
	case 402:
		return "Keine Administrator-Berechtigung (Code 402)"
	case 403, 404, 406:
		return fmt.Sprintf("2FA / OTP aktiv (Code %d) — bitte ein lokales Admin-Konto ohne 2FA für den Zertifikat-Import verwenden", code)
	case 407:
		return "IP-Adresse wurde von Synology Auto-Block gesperrt (Code 407)"
	default:
		return fmt.Sprintf("API-Fehlercode %d", code)
	}
}

func summarizeHTMLSnippet(raw string) string {
	// Strip tags quickly for concise error display.
	var b strings.Builder
	inTag := false
	for _, r := range raw {
		if r == '<' {
			inTag = true
			continue
		}
		if r == '>' {
			inTag = false
			b.WriteByte(' ')
			continue
		}
		if !inTag {
			b.WriteRune(r)
		}
	}
	clean := strings.Join(strings.Fields(b.String()), " ")
	if len(clean) > 160 {
		clean = clean[:160] + "…"
	}
	if clean == "" {
		return "leere Antwort"
	}
	return clean
}

// --- Proxmox VE (/api2/json/nodes/{node}/certificates/custom) ---

func deployProxmox(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := &http.Client{
		Timeout: deployTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN PVE nodes
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	baseURL := strings.TrimRight(target.URL, "/")
	var authHeader, cookieVal, csrfToken string

	if strings.Contains(target.Username, "!") {
		// Proxmox API Token format: Username="root@pam!localdns", Password="<uuid-secret>"
		authHeader = fmt.Sprintf("PVEAPIToken=%s=%s", target.Username, target.Password)
	} else {
		// Classic Proxmox ticket login: POST /api2/json/access/ticket
		form := url.Values{}
		form.Set("username", target.Username)
		form.Set("password", target.Password)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api2/json/access/ticket", strings.NewReader(form.Encode()))
		if err != nil {
			return "", fmt.Errorf("Proxmox URL ungültig: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("Proxmox VE nicht erreichbar (%s): %w", baseURL, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("Proxmox Anmeldung fehlgeschlagen (HTTP %d — prüfe Benutzer@Realm & Passwort)", resp.StatusCode)
		}
		var parsed struct {
			Data struct {
				Ticket string `json:"ticket"`
				CSRF   string `json:"CSRFPreventionToken"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || parsed.Data.Ticket == "" {
			return "", errors.New("Proxmox Login lieferte kein gültiges Ticket")
		}
		cookieVal = "PVEAuthCookie=" + parsed.Data.Ticket
		csrfToken = parsed.Data.CSRF
	}

	applyAuth := func(req *http.Request) {
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		} else {
			req.Header.Set("Cookie", cookieVal)
			if csrfToken != "" {
				req.Header.Set("CSRFPreventionToken", csrfToken)
			}
		}
	}

	node := strings.TrimSpace(target.NodeName)
	if node == "" {
		// Auto-detect first online Proxmox node via /api2/json/nodes.
		nreq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api2/json/nodes", nil)
		if err != nil {
			return "", err
		}
		applyAuth(nreq)
		nresp, err := client.Do(nreq)
		if err != nil {
			return "", fmt.Errorf("Proxmox Nodes konnten nicht abgefragt werden: %w", err)
		}
		nbody, _ := io.ReadAll(io.LimitReader(nresp.Body, 64*1024))
		nresp.Body.Close()
		if nresp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("Proxmox Node-Abfrage fehlgeschlagen (HTTP %d — bitte Node-Namen manuell angeben)", nresp.StatusCode)
		}
		var nodesResp struct {
			Data []struct {
				Node string `json:"node"`
			} `json:"data"`
		}
		if err := json.Unmarshal(nbody, &nodesResp); err != nil || len(nodesResp.Data) == 0 || nodesResp.Data[0].Node == "" {
			return "", errors.New("kein Proxmox Node gefunden — bitte Node-Namen (z. B. pve) eintragen")
		}
		node = nodesResp.Data[0].Node
	}

	form := url.Values{}
	form.Set("certificates", string(bundle.FullChainPEM))
	form.Set("key", string(bundle.KeyPEM))
	form.Set("force", "1")
	form.Set("restart", "1")

	upURL := fmt.Sprintf("%s/api2/json/nodes/%s/certificates/custom", baseURL, url.PathEscape(node))
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	upReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	applyAuth(upReq)

	upResp, err := client.Do(upReq)
	if err != nil {
		return "", fmt.Errorf("Proxmox Zertifikat-Upload fehlgeschlagen: %w", err)
	}
	upBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 64*1024))
	upResp.Body.Close()

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		return "", fmt.Errorf("Proxmox lehnte Zertifikat ab (HTTP %d): %s", upResp.StatusCode, summarizeHTMLSnippet(string(upBody)))
	}
	return fmt.Sprintf("Zertifikat (%s) erfolgreich auf Proxmox Node \"%s\" eingespielt & pveproxy neu gestartet", bundle.Subject, node), nil
}

// --- TrueNAS SCALE / CORE (/api/v2.0/certificate + /api/v2.0/system/general) ---

func deployTrueNAS(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := &http.Client{
		Timeout: deployTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN TrueNAS
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	baseURL := strings.TrimRight(target.URL, "/")
	applyAuth := func(req *http.Request) {
		if strings.TrimSpace(target.Username) == "" {
			req.Header.Set("Authorization", "Bearer "+target.Password)
		} else {
			req.SetBasicAuth(target.Username, target.Password)
		}
	}

	baseName := sanitizeTrueNASCertName(target.CertDesc)
	if baseName == "" {
		baseName = sanitizeTrueNASCertName(bundle.Subject)
	}
	if baseName == "" {
		baseName = "localdns"
	}
	certName := fmt.Sprintf("%s_%s", baseName, time.Now().UTC().Format("20060102_150405"))

	payload, _ := json.Marshal(map[string]any{
		"create_type": "CERTIFICATE_CREATE_IMPORTED",
		"name":        certName,
		"certificate": string(bundle.FullChainPEM),
		"privatekey":  string(bundle.KeyPEM),
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v2.0/certificate", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("TrueNAS URL ungültig: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	applyAuth(req)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("TrueNAS nicht erreichbar (%s): %w", baseURL, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("TrueNAS Zertifikat-Import fehlgeschlagen (HTTP %d): %s", resp.StatusCode, summarizeHTMLSnippet(string(body)))
	}

	// TrueNAS returns either the created certificate JSON object ({"id": 5, ...}) or an async job ID integer.
	var certID int
	var obj struct {
		ID int `json:"id"`
	}
	if json.Unmarshal(body, &obj) == nil && obj.ID > 0 {
		certID = obj.ID
	} else {
		// Poll briefly and look up the newly created certificate by name.
		for attempt := 0; attempt < 5 && certID == 0; attempt++ {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(600 * time.Millisecond):
				}
			}
			lreq, lerr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v2.0/certificate", nil)
			if lerr != nil {
				break
			}
			applyAuth(lreq)
			lresp, derr := client.Do(lreq)
			if derr != nil {
				continue
			}
			lbody, _ := io.ReadAll(io.LimitReader(lresp.Body, 256*1024))
			lresp.Body.Close()
			var list []struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			}
			if json.Unmarshal(lbody, &list) == nil {
				for _, c := range list {
					if c.Name == certName {
						certID = c.ID
						break
					}
				}
			}
		}
	}

	uiHint := ""
	if target.SetAsDefault && certID > 0 {
		genPayload, _ := json.Marshal(map[string]any{"ui_certificate": certID})
		greq, gerr := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/api/v2.0/system/general", bytes.NewReader(genPayload))
		if gerr == nil {
			greq.Header.Set("Content-Type", "application/json")
			applyAuth(greq)
			gresp, derr := client.Do(greq)
			if derr != nil {
				return "", fmt.Errorf("Zertifikat importiert (ID %d), aber UI-Zuweisung fehlgeschlagen: %w", certID, derr)
			}
			gbody, _ := io.ReadAll(io.LimitReader(gresp.Body, 64*1024))
			gresp.Body.Close()
			if gresp.StatusCode < 200 || gresp.StatusCode >= 300 {
				return "", fmt.Errorf("Zertifikat importiert (ID %d), aber UI-Zuweisung abgelehnt (HTTP %d): %s", certID, gresp.StatusCode, summarizeHTMLSnippet(string(gbody)))
			}
			// Trigger UI restart best-effort so TrueNAS serves the new cert immediately.
			if rreq, rerr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v2.0/system/general/ui_restart", nil); rerr == nil {
				applyAuth(rreq)
				if rresp, rderr := client.Do(rreq); rderr == nil {
					_, _ = io.Copy(io.Discard, rresp.Body)
					rresp.Body.Close()
				}
			}
			uiHint = " & als Web-UI-Zertifikat aktiviert"
		}
	}

	return fmt.Sprintf("Zertifikat \"%s\" erfolgreich auf TrueNAS importiert%s", certName, uiHint), nil
}

func sanitizeTrueNASCertName(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if r == '.' || r == ' ' {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_-")
}

// --- Custom HTTP Webhook Deployer (Unraid, OPNsense, Custom Scripts) ---

func deployWebhook(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := &http.Client{
		Timeout: deployTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN webhook targets
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	var p12B64 string
	if strings.Contains(target.WebhookTemplate, "{{p12_base64}}") || target.P12Password != "" {
		if p12, err := EncodePKCS12(bundle, target.P12Password); err == nil {
			p12B64 = base64.StdEncoding.EncodeToString(p12)
		}
	}

	var payload []byte
	if tpl := strings.TrimSpace(target.WebhookTemplate); tpl != "" {
		jsonEsc := func(s string) string {
			b, _ := json.Marshal(s)
			if len(b) >= 2 {
				return string(b[1 : len(b)-1])
			}
			return s
		}
		rendered := strings.NewReplacer(
			"{{subject}}", jsonEsc(bundle.Subject),
			"{{not_after}}", jsonEsc(bundle.NotAfter.UTC().Format(time.RFC3339)),
			"{{cert_pem}}", jsonEsc(string(bundle.LeafCertPEM)),
			"{{inter_cert_pem}}", jsonEsc(string(bundle.InterCertPEM)),
			"{{fullchain_pem}}", jsonEsc(string(bundle.FullChainPEM)),
			"{{key_pem}}", jsonEsc(string(bundle.KeyPEM)),
			"{{combined_pem}}", jsonEsc(string(bundle.CombinedPEM)),
			"{{p12_base64}}", p12B64,
		).Replace(tpl)
		payload = []byte(rendered)
	} else {
		bodyMap := map[string]any{
			"subject":        bundle.Subject,
			"not_after":      bundle.NotAfter.UTC().Format(time.RFC3339),
			"cert_pem":       string(bundle.LeafCertPEM),
			"inter_cert_pem": string(bundle.InterCertPEM),
			"fullchain_pem":  string(bundle.FullChainPEM),
			"key_pem":        string(bundle.KeyPEM),
			"combined_pem":   string(bundle.CombinedPEM),
		}
		if p12B64 != "" {
			bodyMap["p12_base64"] = p12B64
		}
		payload, _ = json.Marshal(bodyMap)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("Webhook-URL ungültig: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range target.WebhookHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(strings.TrimSpace(k), v)
		}
	}
	if secret := strings.TrimSpace(target.WebhookSecret); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		req.Header.Set("X-LocalDNS-Signature", "sha256="+fmt.Sprintf("%x", mac.Sum(nil)))
	}
	if target.Username != "" {
		req.SetBasicAuth(target.Username, target.Password)
	} else if target.Password != "" {
		req.Header.Set("Authorization", "Bearer "+target.Password)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Webhook-Ziel nicht erreichbar: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Webhook antwortete mit HTTP %d: %s", resp.StatusCode, summarizeHTMLSnippet(string(body)))
	}
	return fmt.Sprintf("Zertifikat (%s) erfolgreich per Webhook übertragen (HTTP %d)", bundle.Subject, resp.StatusCode), nil
}

// --- OPNsense REST API Deployer (System -> Trust -> Certificates) ---

func deployOPNsense(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	baseURL := strings.TrimRight(target.URL, "/")
	certDescr := strings.TrimSpace(target.CertDesc)
	if certDescr == "" {
		certDescr = "LocalDNS-" + bundle.Subject
	}

	client := &http.Client{
		Timeout: deployTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN OPNsense firewall
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	// 1. Search existing certificates by description so renewals update in-place without breaking WebGUI/Caddy/HAProxy refs.
	var existingUUID string
	searchBody, _ := json.Marshal(map[string]any{
		"current":      1,
		"rowCount":     500,
		"searchPhrase": certDescr,
	})
	searchReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/trust/cert/search", bytes.NewReader(searchBody))
	if err != nil {
		return "", fmt.Errorf("OPNsense-URL ungültig: %w", err)
	}
	searchReq.Header.Set("Content-Type", "application/json")
	searchReq.SetBasicAuth(target.Username, target.Password)

	searchResp, err := client.Do(searchReq)
	if err != nil {
		return "", fmt.Errorf("OPNsense nicht erreichbar (%s): %w", baseURL, err)
	}
	sRaw, _ := io.ReadAll(io.LimitReader(searchResp.Body, 512*1024))
	searchResp.Body.Close()

	if searchResp.StatusCode == http.StatusUnauthorized || searchResp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("OPNsense API-Auth fehlgeschlagen (HTTP %d — API-Key/Secret oder Trust-Rechte prüfen)", searchResp.StatusCode)
	}
	if searchResp.StatusCode >= 200 && searchResp.StatusCode < 300 {
		var sRes struct {
			Rows []struct {
				UUID  string `json:"uuid"`
				Descr string `json:"descr"`
			} `json:"rows"`
		}
		if json.Unmarshal(sRaw, &sRes) == nil {
			for _, row := range sRes.Rows {
				if strings.EqualFold(strings.TrimSpace(row.Descr), certDescr) && strings.TrimSpace(row.UUID) != "" {
					existingUUID = strings.TrimSpace(row.UUID)
					break
				}
			}
		}
	}

	// 2. Import (new) or update (existing UUID) certificate + private key via OPNsense Trust API.
	endpoint := baseURL + "/api/trust/cert/add"
	actionVerb := "importiert"
	if existingUUID != "" {
		endpoint = baseURL + "/api/trust/cert/set/" + url.PathEscape(existingUUID)
		actionVerb = "aktualisiert (In-Place)"
	}

	payload, _ := json.Marshal(map[string]any{
		"cert": map[string]any{
			"action":               "import",
			"descr":                certDescr,
			"cert_type":            "usr_cert",
			"private_key_location": "firewall",
			"crt_payload":          string(bundle.FullChainPEM),
			"prv_payload":          string(bundle.KeyPEM),
			"csr_payload":          "",
		},
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("OPNsense Request-Fehler: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(target.Username, target.Password)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("OPNsense Upload fehlgeschlagen: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("OPNsense antwortete mit HTTP %d: %s", resp.StatusCode, summarizeHTMLSnippet(string(body)))
	}

	var apiRes struct {
		Result      string         `json:"result"`
		UUID        string         `json:"uuid"`
		Message     string         `json:"message"`
		Validations map[string]any `json:"validations"`
	}
	if err := json.Unmarshal(body, &apiRes); err == nil {
		if strings.EqualFold(apiRes.Result, "failed") || len(apiRes.Validations) > 0 {
			detail := apiRes.Message
			if detail == "" && len(apiRes.Validations) > 0 {
				vBytes, _ := json.Marshal(apiRes.Validations)
				detail = string(vBytes)
			}
			return "", fmt.Errorf("OPNsense lehnte Zertifikat ab: %s", detail)
		}
	}

	// 3. Best-effort reconfigure of OPNsense Trust store so dependent services pick up the renewed cert.
	reconfReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/trust/settings/reconfigure", bytes.NewReader([]byte(`{}`)))
	if err == nil {
		reconfReq.Header.Set("Content-Type", "application/json")
		reconfReq.SetBasicAuth(target.Username, target.Password)
		if rResp, err := client.Do(reconfReq); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(rResp.Body, 16*1024))
			rResp.Body.Close()
		}
	}

	// 4. Optional automatic Caddy reload on OPNsense (os-caddy exports Trust certs via caddy_certs.php on reconfigure).
	caddySuffix := ""
	if target.SetAsDefault {
		caddyReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/caddy/service/reconfigure", bytes.NewReader([]byte(`{}`)))
		if err != nil {
			return "", fmt.Errorf("OPNsense Caddy-Reload Request-Fehler: %w", err)
		}
		caddyReq.Header.Set("Content-Type", "application/json")
		caddyReq.SetBasicAuth(target.Username, target.Password)
		cResp, err := client.Do(caddyReq)
		if err != nil {
			return "", fmt.Errorf("Zertifikat %q %s, aber OPNsense Caddy-Reload fehlgeschlagen: %w", certDescr, actionVerb, err)
		}
		cBody, _ := io.ReadAll(io.LimitReader(cResp.Body, 64*1024))
		cResp.Body.Close()

		switch {
		case cResp.StatusCode >= 200 && cResp.StatusCode < 300:
			caddySuffix = " & Caddy neu geladen"
		case cResp.StatusCode == http.StatusUnauthorized || cResp.StatusCode == http.StatusForbidden:
			return "", fmt.Errorf("Zertifikat %q %s, aber Caddy-Reload abgelehnt (HTTP %d — dem OPNsense-API-Benutzer bitte zusätzlich das Recht „Services: Caddy“ geben)", certDescr, actionVerb, cResp.StatusCode)
		case cResp.StatusCode == http.StatusNotFound:
			caddySuffix = " (Hinweis: Caddy-Plugin-API auf OPNsense nicht gefunden)"
		default:
			return "", fmt.Errorf("Zertifikat %q %s, aber OPNsense Caddy-Reload antwortete mit HTTP %d: %s", certDescr, actionVerb, cResp.StatusCode, summarizeHTMLSnippet(string(cBody)))
		}
	}

	return fmt.Sprintf("Zertifikat %q (%s) erfolgreich auf OPNsense %s%s", certDescr, bundle.Subject, actionVerb, caddySuffix), nil
}
