#!/usr/bin/env bash
# LocalDNS 1-Klick-Installer fuer Linux (Debian, Ubuntu, Raspberry Pi OS, Proxmox LXC/VM)
# Nutzung:
#   curl -fsSL https://raw.githubusercontent.com/Niemand2006/local-dns/main/install.sh | sudo bash
# Optionale Umgebungsvariablen:
#   LOCALDNS_REPO="Niemand2006/local-dns"
#   LOCALDNS_VERSION="1.32.0"   (leer = automatisch neuestes GitHub-Release)
#   LOCALDNS_TOKEN=""           (nur fuer private GitHub-Repos)

set -euo pipefail

REPO="${LOCALDNS_REPO:-Niemand2006/local-dns}"
VERSION="${LOCALDNS_VERSION:-}"
TOKEN="${LOCALDNS_TOKEN:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Fehler: Bitte mit sudo oder als root ausfuehren:" >&2
  echo "  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo bash" >&2
  exit 1
fi

for cmd in curl sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Fehler: Benoetigtes Werkzeug '$cmd' fehlt. Bitte zuerst installieren (z. B. apt-get install -y curl coreutils)." >&2
    exit 1
  fi
done

# Architektur erkennen
RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)   ARCH="amd64" ;;
  aarch64|arm64)  ARCH="arm64" ;;
  *)
    echo "Fehler: Architektur '${RAW_ARCH}' wird nicht unterstuetzt (unterstuetzt: amd64, arm64)." >&2
    exit 1
    ;;
esac

AUTH_ARGS=()
if [ -n "$TOKEN" ]; then
  AUTH_ARGS=(-H "Authorization: Bearer ${TOKEN}")
fi

echo "==> Suche neuestes LocalDNS-Release auf GitHub (${REPO})..."
if [ -z "$VERSION" ]; then
  API_JSON="$(curl -fsSL -H "Accept: application/vnd.github+json" -H "User-Agent: LocalDNS-Installer" "${AUTH_ARGS[@]}" "https://api.github.com/repos/${REPO}/releases/latest")"
  TAG="$(printf '%s' "$API_JSON" | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | head -n 1 | cut -d'"' -f4)"
  if [ -z "$TAG" ]; then
    echo "Fehler: Konnte kein Release unter https://github.com/${REPO}/releases finden." >&2
    exit 1
  fi
  VERSION="${TAG#v}"
else
  VERSION="${VERSION#v}"
  TAG="v${VERSION}"
fi

echo "==> Installiere LocalDNS v${VERSION} (${ARCH})..."

TMP_DIR="$(mktemp -d /tmp/local-dns-install.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"

echo "==> Lade SHA256SUMS.txt..."
curl -fsSL -H "User-Agent: LocalDNS-Installer" "${AUTH_ARGS[@]}" -o "$SUMS_FILE" "${BASE_URL}/SHA256SUMS.txt"

verify_sha256() {
  local file_path="$1"
  local file_name
  file_name="$(basename "$file_path")"
  local expected
  expected="$(awk -v f="$file_name" '{ gsub(/^\*/, "", $2); if ($2 == f) { print tolower($1); exit } }' "$SUMS_FILE")"
  if [ -z "$expected" ]; then
    echo "Fehler: Keine SHA256-Pruefsumme fuer '${file_name}' in SHA256SUMS.txt gefunden!" >&2
    exit 1
  fi
  local actual
  actual="$(sha256sum "$file_path" | awk '{ print tolower($1) }')"
  if [ "$expected" != "$actual" ]; then
    echo "FEHLER: SHA256-Pruefsumme stimmt NICHT ueberein!" >&2
    echo "  Erwartet: ${expected}" >&2
    echo "  Erhalten: ${actual}" >&2
    exit 1
  fi
  echo "    SHA256 verifiziert (${actual:0:16}...)"
}

if command -v dpkg >/dev/null 2>&1; then
  PKG_NAME="local-dns_${VERSION}_${ARCH}.deb"
  PKG_PATH="${TMP_DIR}/${PKG_NAME}"
  echo "==> Lade ${PKG_NAME}..."
  curl -fsSL -H "User-Agent: LocalDNS-Installer" "${AUTH_ARGS[@]}" -o "$PKG_PATH" "${BASE_URL}/${PKG_NAME}"
  verify_sha256 "$PKG_PATH"

  echo "==> Installiere Debian-Paket..."
  dpkg -i "$PKG_PATH"
else
  TGZ_NAME="local-dns_${VERSION}_linux_${ARCH}.tar.gz"
  TGZ_PATH="${TMP_DIR}/${TGZ_NAME}"
  echo "==> Lade ${TGZ_NAME}..."
  curl -fsSL -H "User-Agent: LocalDNS-Installer" "${AUTH_ARGS[@]}" -o "$TGZ_PATH" "${BASE_URL}/${TGZ_NAME}"
  verify_sha256 "$TGZ_PATH"

  echo "==> Entpacke und fuehre install.sh aus..."
  tar -xzf "$TGZ_PATH" -C "$TMP_DIR"
  (cd "${TMP_DIR}/local-dns_${VERSION}_linux_${ARCH}" && bash ./install.sh)
fi

LOCAL_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")"
echo ""
echo "============================================================"
echo " LocalDNS v${VERSION} wurde erfolgreich installiert!"
echo "------------------------------------------------------------"
echo " Webinterface:  http://${LOCAL_IP}:8080"
echo " DNS-Server:    ${LOCAL_IP}:53 (UDP + TCP)"
echo " Dienst-Status: systemctl status local-dns"
echo " Auto-Updater:  local-dns-updater.path ist aktiv"
echo "============================================================"
