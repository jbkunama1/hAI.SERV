#!/usr/bin/env bash
# hAI.SERV Installer – installiert hserv und hserv-agent auf Debian/Ubuntu.
#
#   curl -fsSL https://raw.githubusercontent.com/jbkunama1/hAI.SERV/main/install.sh | sudo bash
#   sudo bash install.sh --version v0.2.0     # bestimmte Version
#   sudo bash install.sh --local ./dist       # lokale Build-Dateien (Entwicklung/CI)
set -euo pipefail

REPO="jbkunama1/hAI.SERV"
HSERV_VERSION="latest"
LOCAL=""
ALLOW_UNSUPPORTED=0
PREFIX="/usr/local/bin"

c_ok=$'\e[32m'; c_err=$'\e[31m'; c_info=$'\e[36m'; c_off=$'\e[0m'
[ -t 1 ] || { c_ok=""; c_err=""; c_info=""; c_off=""; }
info() { printf '%s▸%s %s\n' "$c_info" "$c_off" "$*"; }
ok()   { printf '%s✓%s %s\n' "$c_ok" "$c_off" "$*"; }
die()  { printf '%s✗ %s%s\n' "$c_err" "$*" "$c_off" >&2; exit 1; }

usage() {
  sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
  echo "Optionen: --version vX.Y.Z | --local DIR | --allow-unsupported"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) HSERV_VERSION="${2:?}"; shift 2 ;;
    --local) LOCAL="${2:?}"; shift 2 ;;
    --allow-unsupported) ALLOW_UNSUPPORTED=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unbekannte Option: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "Bitte als root ausführen (sudo)."

# --- System prüfen -----------------------------------------------------------
[ -r /etc/os-release ] || die "/etc/os-release fehlt – kein unterstütztes System."
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  debian:12|debian:13|ubuntu:24.04) ok "System: ${PRETTY_NAME}" ;;
  *) [ "$ALLOW_UNSUPPORTED" -eq 1 ] || die "Nicht unterstützt: ${PRETTY_NAME:-unbekannt} (Debian 12/13, Ubuntu 24.04). --allow-unsupported erzwingt."
     info "Nicht offiziell unterstützt: ${PRETTY_NAME:-unbekannt}" ;;
esac
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "Architektur $(uname -m) wird nicht unterstützt (amd64, arm64)." ;;
esac
command -v plesk >/dev/null 2>&1 && die "Plesk ist installiert – hAI.SERV gehört auf einen eigenen Server."

# --- Grundpakete -------------------------------------------------------------
need=()
for b in curl tar sha256sum; do command -v "$b" >/dev/null 2>&1 || need+=("$b"); done
if [ ${#need[@]} -gt 0 ] || [ ! -e /etc/ssl/certs/ca-certificates.crt ]; then
  info "Installiere Grundpakete …"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q >/dev/null
  apt-get install -y -q --no-install-recommends ca-certificates curl tar coreutils >/dev/null
fi

# --- Dateien holen -----------------------------------------------------------
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if [ -n "$LOCAL" ]; then
  [ -f "$LOCAL/hserv" ] && [ -f "$LOCAL/hserv-agent" ] || die "$LOCAL enthält kein hserv/hserv-agent."
  cp -r "$LOCAL"/. "$WORK/"
  ok "Lokale Dateien aus $LOCAL"
else
  if [ "$HSERV_VERSION" = "latest" ]; then
    HSERV_VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)"
    [ -n "$HSERV_VERSION" ] || die "Keine Release-Version gefunden."
  fi
  case "$HSERV_VERSION" in v[0-9]*.[0-9]*.[0-9]*) ;; *) die "Ungültige Version: $HSERV_VERSION" ;; esac
  base="https://github.com/$REPO/releases/download/$HSERV_VERSION"
  file="hserv_${HSERV_VERSION#v}_linux_${ARCH}.tar.gz"
  info "Lade $file …"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/$file" "$base/$file"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/SHA256SUMS" "$base/SHA256SUMS"
  (cd "$WORK" && grep " $file\$" SHA256SUMS | sha256sum -c --status) || die "Prüfsumme stimmt nicht – Abbruch."
  ok "Prüfsumme korrekt"
  tar -xzf "$WORK/$file" -C "$WORK"
fi

# --- Benutzer und Verzeichnisse ---------------------------------------------
if ! id hserv >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/hserv --no-create-home --shell /usr/sbin/nologin hserv
  ok "Systembenutzer hserv angelegt"
fi
install -d -m 0750 -o root -g hserv /etc/hserv /var/lib/hserv
install -d -m 0750 -o root -g hserv /run/hserv
install -d -m 0755 -o root -g root /var/lib/hserv-acme

# --- Programme und Dienste ---------------------------------------------------
install -m 0755 -o root -g root "$WORK/hserv" "$PREFIX/hserv"
install -m 0755 -o root -g root "$WORK/hserv-agent" "$PREFIX/hserv-agent"
ok "Programme in $PREFIX ($("$PREFIX/hserv" version))"

if [ -d "$WORK/systemd" ]; then
  install -m 0644 "$WORK"/systemd/*.service /etc/systemd/system/
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable --now hserv-agent.service >/dev/null
  systemctl enable --now hserv.service >/dev/null
  for _ in $(seq 1 25); do "$PREFIX/hserv-agent" ping >/dev/null 2>&1 && break; sleep 0.2; done
  "$PREFIX/hserv-agent" ping >/dev/null 2>&1 || die "Agent startet nicht – journalctl -u hserv-agent"
  ok "Dienste hserv-agent und hserv laufen und starten nach einem Neustart automatisch"
else
  info "Kein systemd gefunden – Dienste bitte manuell starten (hserv-agent serve -allow-user hserv)."
fi

cat <<MSG

${c_ok}🦈 hAI.SERV ist installiert.${c_off}
   Nächster Schritt:  sudo hserv setup
MSG
