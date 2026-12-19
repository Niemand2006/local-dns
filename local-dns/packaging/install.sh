#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Bitte als root ausführen: sudo ./install.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

echo "Installiere LocalDNS..."

if ! id -u local-dns >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin local-dns
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --no-create-home --disabled-login local-dns
  fi
fi

install -d -m 0755 /usr/bin /var/lib/local-dns /var/lib/local-dns/cache /usr/share/doc/local-dns /lib/systemd/system
install -d -m 0750 /etc/local-dns
install -d -m 0700 /var/lib/local-dns/certs
install -m 0755 "$SCRIPT_DIR/local-dns" /usr/bin/local-dns
install -m 0644 "$SCRIPT_DIR/local-dns.service" /lib/systemd/system/local-dns.service
if [ -f "$SCRIPT_DIR/README.md" ]; then
  install -m 0644 "$SCRIPT_DIR/README.md" /usr/share/doc/local-dns/README.md
fi

chown -R local-dns:local-dns /etc/local-dns /var/lib/local-dns
chmod 0750 /etc/local-dns
chmod 0700 /var/lib/local-dns/certs
if [ -f /etc/local-dns/config.json ]; then
  chmod 0600 /etc/local-dns/config.json
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  USE_PORT_53=1
  if [ -f /etc/local-dns/config.json ] && grep -q '"dns_addr"' /etc/local-dns/config.json; then
    if ! grep -Eq '"dns_addr"[[:space:]]*:[[:space:]]*"[^"]*:53"' /etc/local-dns/config.json; then
      USE_PORT_53=0
    fi
  fi
  if [ "$USE_PORT_53" -eq 1 ] && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    echo "systemd-resolved erkannt — gebe Port 53 über Drop-in frei..."
    mkdir -p /etc/systemd/resolved.conf.d
    cat >/etc/systemd/resolved.conf.d/99-local-dns.conf <<'EOF'
# Automatisch von local-dns angelegt, um Port 53 freizugeben.
[Resolve]
DNSStubListener=no
EOF
    if [ -L /etc/resolv.conf ]; then
      target="$(readlink -f /etc/resolv.conf 2>/dev/null || true)"
      if [ "$target" = "/run/systemd/resolve/stub-resolv.conf" ] && [ -e /run/systemd/resolve/resolv.conf ]; then
        ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
        touch /var/lib/local-dns/.resolv-switched
      fi
    fi
    systemctl restart systemd-resolved || true
  fi

  systemctl daemon-reload
  systemctl enable local-dns.service
  if ! systemctl restart local-dns.service; then
    echo ""
    echo "HINWEIS: local-dns.service konnte nicht sofort starten."
    echo "Prüfe mit: journalctl -u local-dns -n 20"
  fi
fi

echo ""
echo "LocalDNS wurde installiert!"
echo "  Konfiguration: /etc/local-dns/config.json"
echo "  Cache:         /var/lib/local-dns/cache"
echo "  Webinterface:  http://<SERVER-IP>:8080"
echo "  Status:        systemctl status local-dns"
