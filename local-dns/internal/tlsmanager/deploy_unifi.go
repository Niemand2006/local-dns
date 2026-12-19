package tlsmanager

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"local-dns/internal/config"
)

// parseUniFiSSHAddr extracts host:port for SSH from ssh://, https://, http://, or bare host[:port].
func parseUniFiSSHAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("UniFi-Adresse darf nicht leer sein")
	}
	if !strings.Contains(s, "://") {
		s = "ssh://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("ungültige UniFi-Adresse %q: %w", raw, err)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("kein Hostname in UniFi-Adresse %q", raw)
	}
	port := strings.TrimSpace(u.Port())
	// If the user pasted https://192.168.1.5 or https://192.168.1.5:443, default SSH to port 22.
	if port == "" || ((u.Scheme == "http" || u.Scheme == "https") && (port == "80" || port == "443")) {
		port = "22"
	}
	return net.JoinHostPort(host, port), nil
}

// buildUniFiSSHAuth builds SSH authentication methods from either an SSH private key (PEM) or a password.
func buildUniFiSSHAuth(secret string) ([]ssh.AuthMethod, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, errors.New("UniFi SSH-Passwort oder SSH Private Key darf nicht leer sein")
	}
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		signer, err := ssh.ParsePrivateKey([]byte(trimmed))
		if err != nil {
			return nil, fmt.Errorf("SSH Private Key ungültig (bitte unverschlüsselten OpenSSH/PEM-Key verwenden): %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return []ssh.AuthMethod{
		ssh.Password(secret),
		ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = secret
			}
			return answers, nil
		}),
	}, nil
}

func buildUniFiHostKeyCallback(target config.CertDeployTarget) (ssh.HostKeyCallback, error) {
	pinned := strings.TrimSpace(target.CertDesc)
	if strings.HasPrefix(pinned, "SHA256:") {
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != pinned {
				return fmt.Errorf("SSH-Host-Key stimmt nicht überein (erwartet %s, erhalten %s)", pinned, got)
			}
			return nil
		}, nil
	}
	if target.InsecureSkipVerify {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	return nil, errors.New("SSH-Host-Key-Prüfung aktiv: Bitte entweder „Selbstsigniertes Zertifikat / SSH-Host-Key akzeptieren“ anhaken oder den SHA256:-Fingerprint eintragen")
}

// buildUniFiDeployScript constructs a POSIX shell script that reads two base64 lines from stdin
// (line 1 = fullchain PEM, line 2 = private key PEM) and installs them safely on UniFi OS 2.x/3.x/4.x
// (Cloud Key Gen2/Gen2+, UDM, UCG) or Legacy Cloud Key Gen1.
func buildUniFiDeployScript(lockImmutable bool) string {
	lockFlag := "0"
	if lockImmutable {
		lockFlag = "1"
	}
	// Runs directly under the remote login shell (/bin/sh or bash) with strict -eu.
	// Cert & key are passed via stdin as two base64 lines so no secrets appear in ps/argv.
	return fmt.Sprintf(`set -eu
umask 077
LOCK_IMMUTABLE=%s
TMP_CRT=$(mktemp /tmp/localdns-unifi-crt.XXXXXX)
TMP_KEY=$(mktemp /tmp/localdns-unifi-key.XXXXXX)
trap 'rm -f "$TMP_CRT" "$TMP_KEY"' EXIT

IFS= read -r CRT_B64 || true
IFS= read -r KEY_B64 || true
if [ -z "$CRT_B64" ] || [ -z "$KEY_B64" ]; then
  echo "Fehler: Leere Zertifikatsdaten über stdin empfangen" >&2
  exit 1
fi
printf '%%s' "$CRT_B64" | base64 -d > "$TMP_CRT"
printf '%%s' "$KEY_B64" | base64 -d > "$TMP_KEY"
if [ ! -s "$TMP_CRT" ] || [ ! -s "$TMP_KEY" ]; then
  echo "Fehler: Base64-Dekodierung von Zertifikat oder Key fehlgeschlagen" >&2
  exit 1
fi

install_pair() {
  dst_crt="$1"
  dst_key="$2"
  if command -v chattr >/dev/null 2>&1; then
    chattr -i "$dst_crt" "$dst_key" 2>/dev/null || true
  fi
  if [ -f "$dst_crt" ] && [ ! -f "${dst_crt}.bak" ]; then
    cp "$dst_crt" "${dst_crt}.bak" 2>/dev/null || true
  fi
  if [ -f "$dst_key" ] && [ ! -f "${dst_key}.bak" ]; then
    cp "$dst_key" "${dst_key}.bak" 2>/dev/null || true
  fi
  cp "$TMP_CRT" "${dst_crt}.tmp"
  chmod 644 "${dst_crt}.tmp"
  mv -f "${dst_crt}.tmp" "$dst_crt"

  cp "$TMP_KEY" "${dst_key}.tmp"
  chmod 600 "${dst_key}.tmp"
  mv -f "${dst_key}.tmp" "$dst_key"

  if [ "$LOCK_IMMUTABLE" = "1" ] && command -v chattr >/dev/null 2>&1; then
    chattr +i "$dst_crt" "$dst_key" 2>/dev/null || true
  fi
}

if [ -d /data/unifi-core/config ]; then
  CID=""
  if [ -f /data/unifi-core/config/settings.yaml ]; then
    RAW_CID=$(grep -E '^[[:space:]]*activeCertId:' /data/unifi-core/config/settings.yaml | head -n 1 | cut -d: -f2- | tr -d " \t\r\n\"'" || true)
    case "$RAW_CID" in
      ""|*[!A-Za-z0-9_-]*) CID="" ;;
      *) CID="$RAW_CID" ;;
    esac
  fi

  MODE="unifi-core.crt"
  if [ -n "$CID" ] && [ -f "/data/unifi-core/config/${CID}.crt" ]; then
    install_pair "/data/unifi-core/config/${CID}.crt" "/data/unifi-core/config/${CID}.key"
    MODE="activeCertId=${CID}"
    if [ -f /data/unifi-core/config/unifi-core.crt ]; then
      install_pair /data/unifi-core/config/unifi-core.crt /data/unifi-core/config/unifi-core.key
    fi
  else
    install_pair /data/unifi-core/config/unifi-core.crt /data/unifi-core/config/unifi-core.key
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl reload unifi-core 2>/dev/null || systemctl restart unifi-core
  elif command -v service >/dev/null 2>&1; then
    service unifi-core restart
  fi
  echo "DEPLOY_OK:UniFi OS (${MODE})"
  exit 0
fi

if [ -d /etc/ssl/private ] && [ -f /etc/ssl/private/cloudkey.crt ]; then
  install_pair /etc/ssl/private/cloudkey.crt /etc/ssl/private/cloudkey.key
  if command -v systemctl >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || systemctl restart nginx || true
  elif command -v service >/dev/null 2>&1; then
    service nginx reload 2>/dev/null || service nginx restart || true
  fi
  echo "DEPLOY_OK:Cloud Key Gen1 (cloudkey.crt)"
  exit 0
fi

echo "Kein unterstütztes UniFi-Zertifikatsverzeichnis gefunden (/data/unifi-core/config oder /etc/ssl/private/cloudkey.crt)" >&2
exit 2
`, lockFlag)
}

func deployUniFi(ctx context.Context, target config.CertDeployTarget, bundle *CertBundle) (string, error) {
	addr, err := parseUniFiSSHAddr(target.URL)
	if err != nil {
		return "", err
	}
	authMethods, err := buildUniFiSSHAuth(target.Password)
	if err != nil {
		return "", err
	}
	hostKeyCB, err := buildUniFiHostKeyCallback(target)
	if err != nil {
		return "", err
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
		return "", fmt.Errorf("SSH-Verbindung zu UniFi (%s) fehlgeschlagen: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return "", fmt.Errorf("SSH-Anmeldung auf UniFi (%s) als %q fehlgeschlagen: %w", addr, user, err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer client.Close()

	// Ensure context cancellation tears down the SSH connection promptly.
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
		return "", fmt.Errorf("SSH-Sitzung auf UniFi fehlgeschlagen: %w", err)
	}
	defer session.Close()

	certB64 := base64.StdEncoding.EncodeToString([]byte(bundle.FullChainPEM))
	keyB64 := base64.StdEncoding.EncodeToString([]byte(bundle.KeyPEM))
	session.Stdin = strings.NewReader(certB64 + "\n" + keyB64 + "\n")

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	cmd := buildUniFiDeployScript(target.SetAsDefault)
	if err := session.Run(cmd); err != nil {
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail == "" {
			errDetail = strings.TrimSpace(stdout.String())
		}
		if errDetail != "" {
			return "", fmt.Errorf("UniFi-Zertifikats-Deploy fehlgeschlagen: %s (%v)", errDetail, err)
		}
		return "", fmt.Errorf("UniFi-Zertifikats-Deploy fehlgeschlagen: %w", err)
	}

	mode := "UniFi OS"
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "DEPLOY_OK:") {
			mode = strings.TrimPrefix(line, "DEPLOY_OK:")
			break
		}
	}
	extra := ""
	if target.SetAsDefault {
		extra = " (inkl. chattr +i Schreibschutz)"
	}
	return fmt.Sprintf("Zertifikat (%s) auf %s eingespielt und Dienst neu geladen%s", bundle.Subject, mode, extra), nil
}
