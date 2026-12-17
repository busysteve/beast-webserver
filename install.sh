#!/bin/sh
# Install beast-webserver, beast-webserver-ctl, example config, and optional systemd unit.
#
# Usage:
#   ./install.sh [options]
#
# Options:
#   --prefix DIR      Install prefix (default: /usr/local)
#   --sysconfdir DIR  Config directory (default: /etc/beast-webserver for /usr or /usr/local,
#                     otherwise <prefix>/etc/beast-webserver)
#   --destdir DIR     Staging root prepended to install paths (default: empty)
#   --no-build        Skip building if build/beast-webserver already exists
#   --systemd         Install a systemd unit to <destdir>/etc/systemd/system/beast-webserver.service
#   --uninstall       Remove installed binaries (preserves existing config files)
#   -h, --help        Show this help message
set -eu

cd "$(dirname "$0")"

PREFIX="${PREFIX:-/usr/local}"
SYSCONFDIR="${SYSCONFDIR:-}"
DESTDIR="${DESTDIR:-}"
BUILD_DIR="${BUILD_DIR:-build}"
NO_BUILD=0
INSTALL_SYSTEMD=0
UNINSTALL=0

usage() {
  cat <<'EOF' >&2
Usage: ./install.sh [options]

Options:
  --prefix DIR      Install prefix (default: /usr/local)
  --sysconfdir DIR  Config directory (default: /etc/beast-webserver for /usr or /usr/local)
  --destdir DIR     Staging root directory for packaging
  --no-build        Do not rebuild if build/beast-webserver already exists
  --systemd         Also install systemd service unit
  --uninstall       Remove installed beast-webserver and beast-webserver-ctl
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      [ "$#" -ge 2 ] || { echo "install.sh: --prefix requires a directory" >&2; exit 2; }
      PREFIX="$2"
      shift 2
      ;;
    --sysconfdir)
      [ "$#" -ge 2 ] || { echo "install.sh: --sysconfdir requires a directory" >&2; exit 2; }
      SYSCONFDIR="$2"
      shift 2
      ;;
    --destdir)
      [ "$#" -ge 2 ] || { echo "install.sh: --destdir requires a directory" >&2; exit 2; }
      DESTDIR="$2"
      shift 2
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --systemd)
      INSTALL_SYSTEMD=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "install.sh: unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [ -z "$SYSCONFDIR" ]; then
  case "$PREFIX" in
    /usr|/usr/local) SYSCONFDIR="/etc/beast-webserver" ;;
    *) SYSCONFDIR="${PREFIX}/etc/beast-webserver" ;;
  esac
fi

BINDIR="${PREFIX}/bin"

if [ "$UNINSTALL" -eq 1 ]; then
  rm -f "${DESTDIR}${BINDIR}/beast-webserver" "${DESTDIR}${BINDIR}/beast-webserver-ctl"
  if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    rm -f "${DESTDIR}/etc/systemd/system/beast-webserver.service"
  fi
  echo "Removed ${DESTDIR}${BINDIR}/beast-webserver and ${DESTDIR}${BINDIR}/beast-webserver-ctl"
  echo "Config directory preserved: ${DESTDIR}${SYSCONFDIR}"
  exit 0
fi

if [ "$NO_BUILD" -eq 0 ] || [ ! -x "${BUILD_DIR}/beast-webserver" ]; then
  ./build.sh
fi

if [ ! -x "${BUILD_DIR}/beast-webserver" ]; then
  echo "install.sh: binary not found at ${BUILD_DIR}/beast-webserver" >&2
  exit 1
fi

install -d "${DESTDIR}${BINDIR}" "${DESTDIR}${SYSCONFDIR}"
install -m 0755 "${BUILD_DIR}/beast-webserver" "${DESTDIR}${BINDIR}/beast-webserver"
install -m 0755 ./beast-webserver-ctl.sh "${DESTDIR}${BINDIR}/beast-webserver-ctl"
install -m 0644 ./example/server.conf "${DESTDIR}${SYSCONFDIR}/server.conf.example"

if [ ! -e "${DESTDIR}${SYSCONFDIR}/server.conf" ]; then
  install -m 0644 ./example/server.conf "${DESTDIR}${SYSCONFDIR}/server.conf"
  CONFIG_NOTE="Installed default config: ${DESTDIR}${SYSCONFDIR}/server.conf"
else
  CONFIG_NOTE="Preserved existing config: ${DESTDIR}${SYSCONFDIR}/server.conf"
fi

echo "Installed binary:  ${DESTDIR}${BINDIR}/beast-webserver"
echo "Installed control: ${DESTDIR}${BINDIR}/beast-webserver-ctl"
echo "$CONFIG_NOTE"

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  UNIT_DIR="${DESTDIR}/etc/systemd/system"
  install -d "$UNIT_DIR"
  cat >"${UNIT_DIR}/beast-webserver.service" <<EOF
[Unit]
Description=Beast Webserver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BINDIR}/beast-webserver ${SYSCONFDIR}/server.conf
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${UNIT_DIR}/beast-webserver.service"
  echo "Installed systemd unit: ${UNIT_DIR}/beast-webserver.service"
  echo "Run: systemctl daemon-reload && systemctl enable --now beast-webserver"
fi

echo ""
echo "Manage the server with:"
echo "  ${BINDIR}/beast-webserver-ctl start ${SYSCONFDIR}/server.conf"
echo "  ${BINDIR}/beast-webserver-ctl status"
echo "  ${BINDIR}/beast-webserver-ctl restart"
echo "  ${BINDIR}/beast-webserver-ctl stop"
