package tlsmanager

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"local-dns/internal/config"
)

func newDeployHTTPClient(target config.CertDeployTarget) *http.Client {
	return &http.Client{
		Timeout: deployTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // explicit opt-in for LAN appliances
				MinVersion:         tls.VersionTLS12,
			},
		},
	}
}

func dialSSHClient(ctx context.Context, target config.CertDeployTarget) (*ssh.Client, error) {
	addr, err := parseUniFiSSHAddr(target.URL)
	if err != nil {
		return nil, err
	}
	authMethods, err := buildUniFiSSHAuth(target.Password)
	if err != nil {
		return nil, err
	}
	hostKeyCB, err := buildUniFiHostKeyCallback(target)
	if err != nil {
		return nil, err
	}
	user := strings.TrimSpace(target.Username)
	if user == "" {
		user = "root"
	}
	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         15 * time.Second,
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH-Verbindung zu %s fehlgeschlagen: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("SSH-Anmeldung auf %s als %q fehlgeschlagen: %w", addr, user, err)
	}
	return ssh.NewClient(clientConn, chans, reqs), nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// deploySSH installs FullChain + Private Key on any Linux/SSH host (Nginx, Apache, Caddy, Traefik, Home Assistant, VMs).
func deploySSH(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	certPath := strings.TrimSpace(target.CertPath)
	keyPath := strings.TrimSpace(target.KeyPath)
	if certPath == "" || keyPath == "" {
		return "", errors.New("cert_path und key_path sind für SSH-/Linux-Server erforderlich")
	}

	client, err := dialSSHClient(ctx, target)
	if err != nil {
		return "", err
	}
	defer client.Close()

	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-doneWatch:
		}
	}()

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("SSH-Sitzung fehlgeschlagen: %w", err)
	}
	defer session.Close()

	certB64 := base64.StdEncoding.EncodeToString(bundle.FullChainPEM)
	keyB64 := base64.StdEncoding.EncodeToString(bundle.KeyPEM)
	session.Stdin = strings.NewReader(certB64 + "\n" + keyB64 + "\n")

	lockFlag := "0"
	if target.SetAsDefault {
		lockFlag = "1"
	}
	reloadBlock := ""
	if rc := strings.TrimSpace(target.ReloadCmd); rc != "" {
		reloadBlock = fmt.Sprintf("\n%s\n", rc)
	}

	script := fmt.Sprintf(`set -eu
umask 077
CERT_DST=%s
KEY_DST=%s
LOCK_IMMUTABLE=%s

TMP_CRT=$(mktemp /tmp/localdns-ssh-crt.XXXXXX)
TMP_KEY=$(mktemp /tmp/localdns-ssh-key.XXXXXX)
trap 'rm -f "$TMP_CRT" "$TMP_KEY"' EXIT

IFS= read -r CRT_B64 || true
IFS= read -r KEY_B64 || true
if [ -z "$CRT_B64" ] || [ -z "$KEY_B64" ]; then
  echo "Fehler: Leere Zertifikatsdaten über stdin empfangen" >&2
  exit 1
fi
printf '%%s' "$CRT_B64" | base64 -d > "$TMP_CRT"
printf '%%s' "$KEY_B64" | base64 -d > "$TMP_KEY"

mkdir -p "$(dirname "$CERT_DST")" "$(dirname "$KEY_DST")"
if command -v chattr >/dev/null 2>&1; then
  chattr -i "$CERT_DST" "$KEY_DST" 2>/dev/null || true
fi
cp "$TMP_CRT" "${CERT_DST}.tmp"
chmod 644 "${CERT_DST}.tmp"
mv -f "${CERT_DST}.tmp" "$CERT_DST"

cp "$TMP_KEY" "${KEY_DST}.tmp"
chmod 600 "${KEY_DST}.tmp"
mv -f "${KEY_DST}.tmp" "$KEY_DST"

if [ "$LOCK_IMMUTABLE" = "1" ] && command -v chattr >/dev/null 2>&1; then
  chattr +i "$CERT_DST" "$KEY_DST" 2>/dev/null || true
fi
%s
echo "DEPLOY_OK:${CERT_DST}"
`, shellSingleQuote(certPath), shellSingleQuote(keyPath), lockFlag, reloadBlock)

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if err := session.Run(script); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if detail != "" {
			return "", fmt.Errorf("SSH-Deploy fehlgeschlagen: %s (%v)", detail, err)
		}
		return "", fmt.Errorf("SSH-Deploy fehlgeschlagen: %w", err)
	}
	msg := fmt.Sprintf("Zertifikat (%s) nach %s eingespielt", bundle.Subject, certPath)
	if strings.TrimSpace(target.ReloadCmd) != "" {
		msg += " und Reload-Befehl ausgeführt"
	}
	return msg, nil
}

// deployUnraid installs the combined PEM bundle on Unraid (/boot/config/ssl/certs/*_unraid_bundle.pem) and reloads nginx.
func deployUnraid(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client, err := dialSSHClient(ctx, target)
	if err != nil {
		return "", err
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("SSH-Sitzung zu Unraid fehlgeschlagen: %w", err)
	}
	defer session.Close()

	combinedB64 := base64.StdEncoding.EncodeToString(bundle.CombinedPEM)
	session.Stdin = strings.NewReader(combinedB64 + "\n")

	script := `set -eu
umask 077
TMP_PEM=$(mktemp /tmp/localdns-unraid.XXXXXX)
trap 'rm -f "$TMP_PEM"' EXIT
IFS= read -r PEM_B64 || true
if [ -z "$PEM_B64" ]; then
  echo "Fehler: Leere Bundle-Daten empfangen" >&2
  exit 1
fi
printf '%s' "$PEM_B64" | base64 -d > "$TMP_PEM"
CERT_DIR="/boot/config/ssl/certs"
if [ ! -d "$CERT_DIR" ]; then
  echo "Fehler: Unraid Zertifikatsverzeichnis $CERT_DIR nicht gefunden" >&2
  exit 2
fi
TARGET=$(ls "$CERT_DIR"/*_unraid_bundle.pem 2>/dev/null | head -n 1 || true)
if [ -z "$TARGET" ]; then
  HOST=$(hostname -s 2>/dev/null || echo "tower")
  TARGET="${CERT_DIR}/${HOST}_unraid_bundle.pem"
fi
cp "$TMP_PEM" "${TARGET}.tmp"
mv -f "${TARGET}.tmp" "$TARGET"
if [ -x /etc/rc.d/rc.nginx ]; then
  /etc/rc.d/rc.nginx reload 2>/dev/null || /etc/rc.d/rc.nginx restart
fi
echo "DEPLOY_OK:${TARGET}"
`
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if err := session.Run(script); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("Unraid-Deploy fehlgeschlagen: %s (%v)", detail, err)
	}
	targetFile := "unraid_bundle.pem"
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "DEPLOY_OK:") {
			targetFile = strings.TrimPrefix(line, "DEPLOY_OK:")
			break
		}
	}
	return fmt.Sprintf("Zertifikat (%s) auf Unraid (%s) eingespielt und nginx neu geladen", bundle.Subject, targetFile), nil
}

// deployQNAP uploads the certificate to QNAP QTS / QuTS hero via authLogin.cgi + sysRequest.cgi.
func deployQNAP(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := newDeployHTTPClient(target)
	baseURL := strings.TrimRight(target.URL, "/")

	// 1. Login and obtain SID
	pwB64 := base64.StdEncoding.EncodeToString([]byte(target.Password))
	loginURL := fmt.Sprintf("%s/cgi-bin/authLogin.cgi?user=%s&pwd=%s", baseURL, url.QueryEscape(target.Username), url.QueryEscape(pwB64))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("QNAP nicht erreichbar (%s): %w", baseURL, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()

	var authRes struct {
		AuthPassed int    `xml:"authPassed"`
		AuthSid    string `xml:"authSid"`
	}
	if err := xml.Unmarshal(body, &authRes); err != nil || authRes.AuthPassed != 1 || authRes.AuthSid == "" {
		return "", errors.New("QNAP-Anmeldung fehlgeschlagen (Benutzername/Passwort prüfen)")
	}

	// 2. Upload certificate & private key
	var formBuf bytes.Buffer
	mw := multipart.NewWriter(&formBuf)
	_ = mw.WriteField("sid", authRes.AuthSid)
	_ = mw.WriteField("subfunc", "ssl_cert")
	_ = mw.WriteField("apply", "1")
	_ = mw.WriteField("cert_upload", string(bundle.LeafCertPEM))
	_ = mw.WriteField("priv_key_upload", string(bundle.KeyPEM))
	if len(bundle.InterCertPEM) > 0 {
		_ = mw.WriteField("ca_cert_upload", string(bundle.InterCertPEM))
	}
	_ = mw.Close()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/cgi-bin/sys/sysRequest.cgi", &formBuf)
	if err != nil {
		return "", err
	}
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := client.Do(upReq)
	if err != nil {
		return "", fmt.Errorf("QNAP Zertifikats-Upload fehlgeschlagen: %w", err)
	}
	upBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 128*1024))
	upResp.Body.Close()
	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		return "", fmt.Errorf("QNAP antwortete mit HTTP %d: %s", upResp.StatusCode, strings.TrimSpace(string(upBody)))
	}
	return fmt.Sprintf("Zertifikat (%s) auf QNAP NAS eingespielt", bundle.Subject), nil
}

// deployPfSense uploads or updates a certificate via the pfSense REST API v2 (/api/v2/system/certificate).
func deployPfSense(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := newDeployHTTPClient(target)
	baseURL := strings.TrimRight(target.URL, "/")

	descr := strings.TrimSpace(target.CertDesc)
	if descr == "" {
		descr = "LocalDNS"
	}

	setAuth := func(r *http.Request) {
		if strings.TrimSpace(target.Username) != "" {
			r.SetBasicAuth(target.Username, target.Password)
		} else {
			r.Header.Set("X-API-Key", target.Password)
		}
	}

	// List existing certificates to update in-place if matching description exists.
	listReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v2/system/certificates", nil)
	if err != nil {
		return "", err
	}
	setAuth(listReq)
	listResp, err := client.Do(listReq)
	if err != nil {
		return "", fmt.Errorf("pfSense REST API nicht erreichbar (%s): %w", baseURL, err)
	}
	listBody, _ := io.ReadAll(io.LimitReader(listResp.Body, 512*1024))
	listResp.Body.Close()

	var existingID *int
	if listResp.StatusCode == http.StatusOK {
		var parsed struct {
			Data []struct {
				ID    int    `json:"id"`
				Descr string `json:"descr"`
			} `json:"data"`
		}
		if json.Unmarshal(listBody, &parsed) == nil {
			for _, item := range parsed.Data {
				if strings.EqualFold(strings.TrimSpace(item.Descr), descr) {
					id := item.ID
					existingID = &id
					break
				}
			}
		}
	}

	payload := map[string]any{
		"descr": descr,
		"crt":   base64.StdEncoding.EncodeToString(bundle.FullChainPEM),
		"prv":   base64.StdEncoding.EncodeToString(bundle.KeyPEM),
	}
	method := http.MethodPost
	endpoint := baseURL + "/api/v2/system/certificate"
	if existingID != nil {
		method = http.MethodPatch
		payload["id"] = *existingID
	}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	setAuth(req)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("pfSense Zertifikats-Upload fehlgeschlagen: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("pfSense API antwortete mit HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	action := "angelegt"
	if existingID != nil {
		action = "aktualisiert"
	}
	return fmt.Sprintf("Zertifikat (%s) als %q auf pfSense %s", bundle.Subject, descr, action), nil
}

// deployNPM logs into Nginx Proxy Manager and uploads the custom certificate.
func deployNPM(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := newDeployHTTPClient(target)
	baseURL := strings.TrimRight(target.URL, "/")

	// 1. Get bearer token
	authRaw, _ := json.Marshal(map[string]string{
		"identity": target.Username,
		"secret":   target.Password,
	})
	authReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/tokens", bytes.NewReader(authRaw))
	if err != nil {
		return "", err
	}
	authReq.Header.Set("Content-Type", "application/json")
	authResp, err := client.Do(authReq)
	if err != nil {
		return "", fmt.Errorf("Nginx Proxy Manager nicht erreichbar (%s): %w", baseURL, err)
	}
	authBody, _ := io.ReadAll(io.LimitReader(authResp.Body, 64*1024))
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("NPM Login fehlgeschlagen (HTTP %d)", authResp.StatusCode)
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(authBody, &tok); err != nil || tok.Token == "" {
		return "", errors.New("NPM Token-Antwort ungültig")
	}

	niceName := strings.TrimSpace(target.CertDesc)
	if niceName == "" {
		niceName = "LocalDNS - " + bundle.Subject
	}

	// 2. Find existing custom certificate with matching nice_name
	listReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/nginx/certificates", nil)
	listReq.Header.Set("Authorization", "Bearer "+tok.Token)
	var certID int
	if listResp, lerr := client.Do(listReq); lerr == nil {
		listBody, _ := io.ReadAll(io.LimitReader(listResp.Body, 512*1024))
		listResp.Body.Close()
		var items []struct {
			ID       int    `json:"id"`
			NiceName string `json:"nice_name"`
			Provider string `json:"provider"`
		}
		if json.Unmarshal(listBody, &items) == nil {
			for _, it := range items {
				if it.Provider == "other" && strings.EqualFold(strings.TrimSpace(it.NiceName), niceName) {
					certID = it.ID
					break
				}
			}
		}
	}

	// 3. Create entry if not present
	if certID == 0 {
		createRaw, _ := json.Marshal(map[string]any{
			"provider":  "other",
			"nice_name": niceName,
		})
		cReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/nginx/certificates", bytes.NewReader(createRaw))
		if err != nil {
			return "", err
		}
		cReq.Header.Set("Content-Type", "application/json")
		cReq.Header.Set("Authorization", "Bearer "+tok.Token)
		cResp, err := client.Do(cReq)
		if err != nil {
			return "", fmt.Errorf("NPM Zertifikatseintrag konnte nicht angelegt werden: %w", err)
		}
		cBody, _ := io.ReadAll(io.LimitReader(cResp.Body, 64*1024))
		cResp.Body.Close()
		if cResp.StatusCode < 200 || cResp.StatusCode >= 300 {
			return "", fmt.Errorf("NPM Anlage fehlgeschlagen (HTTP %d): %s", cResp.StatusCode, strings.TrimSpace(string(cBody)))
		}
		var created struct {
			ID int `json:"id"`
		}
		if json.Unmarshal(cBody, &created) != nil || created.ID == 0 {
			return "", errors.New("NPM lieferte keine Zertifikats-ID zurück")
		}
		certID = created.ID
	}

	// 4. Upload PEM files
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	cf, _ := mw.CreateFormFile("certificate", "fullchain.pem")
	_, _ = cf.Write(bundle.FullChainPEM)
	kf, _ := mw.CreateFormFile("certificate_key", "privkey.pem")
	_, _ = kf.Write(bundle.KeyPEM)
	_ = mw.Close()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/nginx/certificates/%d/upload", baseURL, certID), &buf)
	if err != nil {
		return "", err
	}
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("Authorization", "Bearer "+tok.Token)
	upResp, err := client.Do(upReq)
	if err != nil {
		return "", fmt.Errorf("NPM Zertifikats-Upload fehlgeschlagen: %w", err)
	}
	upBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 128*1024))
	upResp.Body.Close()
	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		return "", fmt.Errorf("NPM Upload fehlgeschlagen (HTTP %d): %s", upResp.StatusCode, strings.TrimSpace(string(upBody)))
	}
	return fmt.Sprintf("Zertifikat (%s) auf Nginx Proxy Manager (#%d %q) eingespielt", bundle.Subject, certID, niceName), nil
}

// deployPortainer pushes the certificate to Portainer using either API Key (X-API-Key) or username/password (/api/auth).
func deployPortainer(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	client := newDeployHTTPClient(target)
	baseURL := strings.TrimRight(target.URL, "/")

	var jwtToken string
	useAPIKey := strings.TrimSpace(target.Username) == ""
	if !useAPIKey {
		authRaw, _ := json.Marshal(map[string]string{
			"username": target.Username,
			"password": target.Password,
		})
		aReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/auth", bytes.NewReader(authRaw))
		if err != nil {
			return "", err
		}
		aReq.Header.Set("Content-Type", "application/json")
		aResp, err := client.Do(aReq)
		if err != nil {
			return "", fmt.Errorf("Portainer nicht erreichbar (%s): %w", baseURL, err)
		}
		aBody, _ := io.ReadAll(io.LimitReader(aResp.Body, 64*1024))
		aResp.Body.Close()
		if aResp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("Portainer Anmeldung fehlgeschlagen (HTTP %d)", aResp.StatusCode)
		}
		var out struct {
			JWT string `json:"jwt"`
		}
		if json.Unmarshal(aBody, &out) != nil || out.JWT == "" {
			return "", errors.New("Portainer JWT-Antwort ungültig")
		}
		jwtToken = out.JWT
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	cf, _ := mw.CreateFormFile("certificate", "cert.pem")
	_, _ = cf.Write(bundle.FullChainPEM)
	kf, _ := mw.CreateFormFile("key", "key.pem")
	_, _ = kf.Write(bundle.KeyPEM)
	_ = mw.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/upload/TLS/portainer", &buf)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if useAPIKey {
		req.Header.Set("X-API-Key", target.Password)
	} else {
		req.Header.Set("Authorization", "Bearer "+jwtToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Portainer Zertifikats-Upload fehlgeschlagen: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Portainer antwortete mit HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return fmt.Sprintf("Zertifikat (%s) an Portainer übermittelt", bundle.Subject), nil
}

// testDeployTarget performs a safe dry-run / connectivity & auth check without modifying any certificate.
func testDeployTarget(ctx context.Context, target config.CertDeployTarget) (string, error) {
	switch target.Type {
	case config.DeployTypeUniFi, config.DeployTypeSSH, config.DeployTypeUnraid:
		client, err := dialSSHClient(ctx, target)
		if err != nil {
			return "", err
		}
		defer client.Close()
		sess, err := client.NewSession()
		if err != nil {
			return "", fmt.Errorf("SSH-Test-Sitzung fehlgeschlagen: %w", err)
		}
		defer sess.Close()
		var out bytes.Buffer
		sess.Stdout = &out
		if err := sess.Run("uname -srm 2>/dev/null || echo OK"); err != nil {
			return "", fmt.Errorf("SSH-Testbefehl fehlgeschlagen: %w", err)
		}
		info := strings.TrimSpace(out.String())
		if info == "" {
			info = "OK"
		}
		return fmt.Sprintf("SSH-Verbindung & Anmeldung erfolgreich (%s)", info), nil

	case config.DeployTypeFritzBox:
		client := newDeployHTTPClient(target)
		baseURL := strings.TrimRight(target.URL, "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/login_sid.lua?version=2", nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("FRITZ!Box nicht erreichbar: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("FRITZ!Box antwortete mit HTTP %d", resp.StatusCode)
		}
		var info fritzSessionInfo
		if err := xml.Unmarshal(body, &info); err != nil {
			return "", fmt.Errorf("FRITZ!Box XML ungültig: %w", err)
		}
		if info.BlockTime > 0 {
			return "", fmt.Errorf("FRITZ!Box Login noch %ds blockiert", info.BlockTime)
		}
		return "FRITZ!Box erreichbar und Login-Endpunkt bereit", nil

	default:
		// HTTP(S) reachability check (does not alter certs)
		client := newDeployHTTPClient(target)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(target.URL, "/"), nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("Ziel %s nicht erreichbar: %w", target.URL, err)
		}
		resp.Body.Close()
		return fmt.Sprintf("Ziel erreichbar (HTTP %d, Dry-Run ohne Upload)", resp.StatusCode), nil
	}
}
