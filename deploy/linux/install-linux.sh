#!/usr/bin/env bash
# Idempotent Linux (systemd) installer for the irohnet daemon and CLI.
# Usage:
#   sudo IROHNET_BIN=/path/to/irohnet ./install-linux.sh
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
SRC_BIN="${IROHNET_BIN:-}"
INSTALL_BIN="/usr/local/bin/irohnet"
MESHCTL_LINK="/usr/local/bin/meshctl"
CONFIG_DIR="/etc/irohnet"
STATE_DIR="/var/lib/irohnet"
UNIT_DST="/etc/systemd/system/irohnet.service"
TEMPLATE_UNIT_DST="/etc/systemd/system/irohnet@.service"

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root (sudo)" >&2
  exit 1
fi

if [[ -z "$SRC_BIN" || ! -f "$SRC_BIN" || ! -x "$SRC_BIN" ]]; then
  echo "error: set IROHNET_BIN to an executable irohnet binary" >&2
  exit 1
fi

if ! getent group irohnet >/dev/null 2>&1; then
  groupadd --system irohnet
fi
if ! id -u irohnet >/dev/null 2>&1; then
  useradd --system --gid irohnet --home-dir /nonexistent --shell /usr/sbin/nologin irohnet
fi

install -d -m 0755 /usr/local/bin
install -m 0755 -o root -g root "$SRC_BIN" "$INSTALL_BIN"
ln -sfn "$INSTALL_BIN" "$MESHCTL_LINK"

install -d -m 0750 -o root -g irohnet "$CONFIG_DIR"
install -d -m 0750 -o irohnet -g irohnet "$STATE_DIR"
if [[ -f "$CONFIG_DIR/device.key" ]]; then
  chown root:irohnet "$CONFIG_DIR/device.key"
  chmod 0640 "$CONFIG_DIR/device.key"
fi
if [[ -f "$STATE_DIR/bundle.signed" ]]; then
  chown irohnet:irohnet "$STATE_DIR/bundle.signed"
fi
if [[ -f "$STATE_DIR/bundle.signed.serial" ]]; then
  chown irohnet:irohnet "$STATE_DIR/bundle.signed.serial"
fi

install -m 0644 -o root -g root "$SCRIPT_DIR/irohnet.service" "$UNIT_DST"
install -m 0644 -o root -g root "$SCRIPT_DIR/irohnet@.service" "$TEMPLATE_UNIT_DST"
systemctl daemon-reload

echo "Install complete. Next steps:"
if [[ ! -f "$CONFIG_DIR/node.toml" ]]; then
  echo "  1. Join a mesh:      sudo irohnet join 'irohnet://invite/...'"
  echo "  2. Keep /etc read-only: move bundle.signed to $STATE_DIR/ and point bundle_path there"
  echo "     (and set root:irohnet 0640 on $CONFIG_DIR/device.key)"
fi
echo "  3. Enable & start:   sudo systemctl enable --now irohnet"
echo "  4. Check status:     meshctl status   (or: irohnet status)"
echo "  5. Follow logs:      journalctl -u irohnet -f"
echo "  Multi-network mode:  put configs in /etc/irohnet/<name>/node.toml and enable irohnet@<name>"
