package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	pkgName    = "local-dns"
	maintainer = "LocalDNS <local-dns@localhost>"
)

type tarEntry struct {
	Name    string
	Mode    int64
	Content []byte
	IsDir   bool
}

func main() {
	version := flag.String("version", "1.0.0", "Paketversion")
	outDir := flag.String("out", "dist", "Ausgabeverzeichnis")
	archesFlag := flag.String("arch", "amd64,arm64", "Kommagetrennte Zielarchitekturen (amd64, arm64, armhf)")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("Ausgabeverzeichnis erstellen: %v", err)
	}

	serviceBytes, err := readLF(filepath.Join("packaging", "local-dns.service"))
	if err != nil {
		fatalf("local-dns.service lesen: %v", err)
	}
	installShBytes, err := readLF(filepath.Join("packaging", "install.sh"))
	if err != nil {
		fatalf("install.sh lesen: %v", err)
	}
	readmeBytes, err := readLF("README.md")
	if err != nil {
		fatalf("README.md lesen: %v", err)
	}

	buildTime := time.Now().UTC()
	var artifacts []string

	for _, rawArch := range strings.Split(*archesFlag, ",") {
		debArch := strings.TrimSpace(rawArch)
		if debArch == "" {
			continue
		}
		goArch, goArm, err := mapArch(debArch)
		if err != nil {
			fatalf("%v", err)
		}

		fmt.Printf("==> Kompiliere Linux/%s...\n", debArch)
		binBytes, err := buildLinuxBinary(goArch, goArm, *version)
		if err != nil {
			fatalf("Build für %s fehlgeschlagen: %v", debArch, err)
		}

		debFile := filepath.Join(*outDir, fmt.Sprintf("%s_%s_%s.deb", pkgName, *version, debArch))
		if err := writeDeb(debFile, *version, debArch, binBytes, serviceBytes, readmeBytes, buildTime); err != nil {
			fatalf(".deb erstellen (%s): %v", debArch, err)
		}
		fmt.Printf("    Erstellt: %s (%d KB)\n", debFile, fileSizeKB(debFile))
		artifacts = append(artifacts, debFile)

		tgzFile := filepath.Join(*outDir, fmt.Sprintf("%s_%s_linux_%s.tar.gz", pkgName, *version, debArch))
		if err := writeTarGzRelease(tgzFile, *version, debArch, binBytes, serviceBytes, installShBytes, readmeBytes, buildTime); err != nil {
			fatalf(".tar.gz erstellen (%s): %v", debArch, err)
		}
		fmt.Printf("    Erstellt: %s (%d KB)\n", tgzFile, fileSizeKB(tgzFile))
		artifacts = append(artifacts, tgzFile)
	}

	if err := writeChecksums(filepath.Join(*outDir, "SHA256SUMS.txt"), artifacts); err != nil {
		fatalf("SHA256SUMS schreiben: %v", err)
	}
	fmt.Printf("==> Fertig! Pakete liegen in %s/\n", *outDir)
}

func mapArch(debArch string) (goArch string, goArm string, err error) {
	switch debArch {
	case "amd64":
		return "amd64", "", nil
	case "arm64":
		return "arm64", "", nil
	case "armhf":
		return "arm", "7", nil
	default:
		return "", "", fmt.Errorf("nicht unterstützte Architektur %q (erlaubt: amd64, arm64, armhf)", debArch)
	}
}

func buildLinuxBinary(goArch, goArm, version string) ([]byte, error) {
	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("local-dns-linux-%s-%d", goArch, time.Now().UnixNano()))
	defer os.Remove(tmpFile)

	ldflags := fmt.Sprintf("-s -w -X local-dns/internal/cluster.AppVersion=%s", strings.TrimPrefix(version, "v"))
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags="+ldflags, "-o", tmpFile, ".")
	env := append(os.Environ(),
		"GOOS=linux",
		"GOARCH="+goArch,
		"CGO_ENABLED=0",
	)
	if goArm != "" {
		env = append(env, "GOARM="+goArm)
	}
	cmd.Env = env
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return os.ReadFile(tmpFile)
}

const (
	updaterServiceUnit = `[Unit]
Description=LocalDNS GitHub Auto-Updater (SHA256-verifiziert)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
WorkingDirectory=/var/lib/local-dns
ExecStart=/usr/bin/local-dns -config /etc/local-dns/config.json -run-update
TimeoutStartSec=180
PrivateTmp=true
ProtectHome=true
`
	updaterPathUnit = `[Unit]
Description=Ueberwacht LocalDNS Update-Anforderungen fuer automatische GitHub-Updates

[Path]
PathExists=/var/lib/local-dns/.update-requested

[Install]
WantedBy=multi-user.target
`
)

func writeDeb(outPath, version, debArch string, binBytes, serviceBytes, readmeBytes []byte, modTime time.Time) error {
	dataEntries := []tarEntry{
		{Name: "./", Mode: 0o755, IsDir: true},
		{Name: "./etc/", Mode: 0o755, IsDir: true},
		{Name: "./etc/local-dns/", Mode: 0o750, IsDir: true},
		{Name: "./lib/", Mode: 0o755, IsDir: true},
		{Name: "./lib/systemd/", Mode: 0o755, IsDir: true},
		{Name: "./lib/systemd/system/", Mode: 0o755, IsDir: true},
		{Name: "./lib/systemd/system/local-dns.service", Mode: 0o644, Content: serviceBytes},
		{Name: "./lib/systemd/system/local-dns-updater.service", Mode: 0o644, Content: []byte(updaterServiceUnit)},
		{Name: "./lib/systemd/system/local-dns-updater.path", Mode: 0o644, Content: []byte(updaterPathUnit)},
		{Name: "./usr/", Mode: 0o755, IsDir: true},
		{Name: "./usr/bin/", Mode: 0o755, IsDir: true},
		{Name: "./usr/bin/local-dns", Mode: 0o755, Content: binBytes},
		{Name: "./usr/share/", Mode: 0o755, IsDir: true},
		{Name: "./usr/share/doc/", Mode: 0o755, IsDir: true},
		{Name: "./usr/share/doc/local-dns/", Mode: 0o755, IsDir: true},
		{Name: "./usr/share/doc/local-dns/README.md", Mode: 0o644, Content: readmeBytes},
		{Name: "./var/", Mode: 0o755, IsDir: true},
		{Name: "./var/lib/", Mode: 0o755, IsDir: true},
		{Name: "./var/lib/local-dns/", Mode: 0o755, IsDir: true},
		{Name: "./var/lib/local-dns/cache/", Mode: 0o755, IsDir: true},
		{Name: "./var/lib/local-dns/certs/", Mode: 0o700, IsDir: true},
	}

	dataTarGz, err := buildTarGz(dataEntries, modTime)
	if err != nil {
		return fmt.Errorf("data.tar.gz: %w", err)
	}

	installedBytes := len(binBytes) + len(serviceBytes) + len(readmeBytes)
	installedKB := (installedBytes + 1023) / 1024

	controlFile := fmt.Sprintf(
		"Package: %s\n"+
			"Version: %s\n"+
			"Section: net\n"+
			"Priority: optional\n"+
			"Architecture: %s\n"+
			"Installed-Size: %d\n"+
			"Maintainer: %s\n"+
			"Description: Lokaler DNS-Server mit Webinterface, Klick-Blocklisten & MAC-Gruppen\n"+
			" Kompakter, thread-sicherer lokaler DNS-Server im Stil von Pi-hole mit\n"+
			" eingebettetem Dark-Mode-Webinterface, Klick-Blocklisten, zeitgesteuerter\n"+
			" Pause, lokalen DNS-Eintraegen sowie MAC-Geraetegruppen und Dienst-Sperren.\n",
		pkgName, version, debArch, installedKB, maintainer,
	)

	var md5Buf strings.Builder
	for _, e := range dataEntries {
		if e.IsDir {
			continue
		}
		sum := md5.Sum(e.Content)
		relPath := strings.TrimPrefix(e.Name, "./")
		fmt.Fprintf(&md5Buf, "%s  %s\n", hex.EncodeToString(sum[:]), relPath)
	}

	postinst := `#!/bin/sh
set -e

configure_resolved() {
  if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
    return 0
  fi
  # Falls bereits eine config.json mit anderem DNS-Port (nicht :53) existiert, systemd-resolved in Ruhe lassen.
  if [ -f /etc/local-dns/config.json ] && grep -q '"dns_addr"' /etc/local-dns/config.json; then
    if ! grep -Eq '"dns_addr"[[:space:]]*:[[:space:]]*"[^"]*:53"' /etc/local-dns/config.json; then
      echo "LocalDNS: Benutzerdefinierter DNS-Port in /etc/local-dns/config.json erkannt — lasse systemd-resolved unveraendert."
      return 0
    fi
  fi
  if ! systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    return 0
  fi

  echo "LocalDNS: systemd-resolved erkannt — gebe Port 53 ueber Drop-in frei..."
  mkdir -p /etc/systemd/resolved.conf.d
  cat >/etc/systemd/resolved.conf.d/99-local-dns.conf <<'EOF'
# Automatisch von local-dns angelegt, um Port 53 freizugeben.
# Wird bei "apt remove/purge local-dns" automatisch entfernt.
[Resolve]
DNSStubListener=no
EOF

  # Falls /etc/resolv.conf auf den Stub-Listener (127.0.0.53) zeigt,
  # auf die echte Upstream-resolv.conf umstellen, damit der Host weiter DNS hat.
  if [ -L /etc/resolv.conf ]; then
    target="$(readlink -f /etc/resolv.conf 2>/dev/null || true)"
    if [ "$target" = "/run/systemd/resolve/stub-resolv.conf" ] && [ -e /run/systemd/resolve/resolv.conf ]; then
      ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
      touch /var/lib/local-dns/.resolv-switched
    fi
  fi

  systemctl restart systemd-resolved || true
}

case "$1" in
  configure)
    if ! id -u local-dns >/dev/null 2>&1; then
      if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin local-dns
      elif command -v adduser >/dev/null 2>&1; then
        adduser --system --no-create-home --disabled-login local-dns
      fi
    fi

    mkdir -p /etc/local-dns /var/lib/local-dns/cache /var/lib/local-dns/certs
    chown -R local-dns:local-dns /etc/local-dns /var/lib/local-dns
    chmod 0750 /etc/local-dns
    chmod 0700 /var/lib/local-dns/certs
    if [ -f /etc/local-dns/config.json ]; then
      chmod 0600 /etc/local-dns/config.json
    fi

    configure_resolved

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl daemon-reload || true
      systemctl enable local-dns.service || true
      systemctl enable --now local-dns-updater.path || true
      if ! systemctl restart local-dns.service; then
        echo ""
        echo "HINWEIS: local-dns.service konnte nicht sofort starten."
        echo "Pruefe mit: journalctl -u local-dns -n 25 --no-pager"
      fi
    fi
    ;;
esac

exit 0
`

	prerm := `#!/bin/sh
set -e

case "$1" in
  remove|deconfigure)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop local-dns-updater.path local-dns-updater.service || true
      systemctl disable local-dns-updater.path || true
      systemctl stop local-dns.service || true
      systemctl disable local-dns.service || true
    fi
    ;;
esac

exit 0
`

	postrm := `#!/bin/sh
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

case "$1" in
  remove|purge)
    if [ -f /etc/systemd/resolved.conf.d/99-local-dns.conf ]; then
      rm -f /etc/systemd/resolved.conf.d/99-local-dns.conf
      rmdir /etc/systemd/resolved.conf.d 2>/dev/null || true
      if [ -f /var/lib/local-dns/.resolv-switched ]; then
        rm -f /var/lib/local-dns/.resolv-switched
        if [ -L /etc/resolv.conf ] && [ -e /run/systemd/resolve/stub-resolv.conf ]; then
          ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
        fi
      fi
      if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl restart systemd-resolved 2>/dev/null || true
      fi
    fi
    ;;
esac

if [ "$1" = "purge" ]; then
  rm -rf /etc/local-dns /var/lib/local-dns
fi

exit 0
`

	controlEntries := []tarEntry{
		{Name: "./", Mode: 0o755, IsDir: true},
		{Name: "./control", Mode: 0o644, Content: []byte(controlFile)},
		{Name: "./md5sums", Mode: 0o644, Content: []byte(md5Buf.String())},
		{Name: "./postinst", Mode: 0o755, Content: []byte(postinst)},
		{Name: "./prerm", Mode: 0o755, Content: []byte(prerm)},
		{Name: "./postrm", Mode: 0o755, Content: []byte(postrm)},
	}

	controlTarGz, err := buildTarGz(controlEntries, modTime)
	if err != nil {
		return fmt.Errorf("control.tar.gz: %w", err)
	}

	var debBuf bytes.Buffer
	debBuf.WriteString("!<arch>\n")
	writeArMember(&debBuf, "debian-binary", []byte("2.0\n"), modTime)
	writeArMember(&debBuf, "control.tar.gz", controlTarGz, modTime)
	writeArMember(&debBuf, "data.tar.gz", dataTarGz, modTime)

	return os.WriteFile(outPath, debBuf.Bytes(), 0o644)
}

func writeTarGzRelease(outPath, version, debArch string, binBytes, serviceBytes, installShBytes, readmeBytes []byte, modTime time.Time) error {
	prefix := fmt.Sprintf("%s_%s_linux_%s/", pkgName, version, debArch)
	entries := []tarEntry{
		{Name: prefix, Mode: 0o755, IsDir: true},
		{Name: prefix + "local-dns", Mode: 0o755, Content: binBytes},
		{Name: prefix + "local-dns.service", Mode: 0o644, Content: serviceBytes},
		{Name: prefix + "install.sh", Mode: 0o755, Content: installShBytes},
		{Name: prefix + "README.md", Mode: 0o644, Content: readmeBytes},
	}
	buf, err := buildTarGz(entries, modTime)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, buf, 0o644)
}

func buildTarGz(entries []tarEntry, modTime time.Time) ([]byte, error) {
	var raw bytes.Buffer
	gzw := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gzw)

	for _, e := range entries {
		hdr := &tar.Header{
			Name:    e.Name,
			Mode:    e.Mode,
			Uid:     0,
			Gid:     0,
			Uname:   "root",
			Gname:   "root",
			ModTime: modTime,
			Format:  tar.FormatGNU,
		}
		if e.IsDir {
			hdr.Typeflag = tar.TypeDir
		} else {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(e.Content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if !e.IsDir && len(e.Content) > 0 {
			if _, err := tw.Write(e.Content); err != nil {
				return nil, err
			}
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return raw.Bytes(), nil
}

func writeArMember(dst *bytes.Buffer, name string, payload []byte, modTime time.Time) {
	// Standard Debian ar member header (60 bytes total).
	header := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n",
		name,
		modTime.Unix(),
		0,
		0,
		0o100644,
		len(payload),
	)
	dst.WriteString(header)
	dst.Write(payload)
	if len(payload)%2 == 1 {
		dst.WriteByte('\n')
	}
}

func readLF(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), nil
}

func writeChecksums(outPath string, files []string) error {
	var b strings.Builder
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), filepath.Base(f))
	}
	return os.WriteFile(outPath, []byte(b.String()), 0o644)
}

func fileSizeKB(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return (info.Size() + 1023) / 1024
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FEHLER: "+format+"\n", args...)
	os.Exit(1)
}
