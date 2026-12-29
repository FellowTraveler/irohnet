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
  useradd --system --gid irohnet --home-dir "$STATE_DIR" --shell /usr/sbin/nologin irohnet
fi

install -d -m 0755 /usr/local/bin
install -m 0755 -o root -g root "$SRC_BIN" "$INSTALL_BIN"
ln -sfn "$INSTALL_BIN" "$MESHCTL_LINK"

for dir_path in "$CONFIG_DIR" "$STATE_DIR"; do
  if [[ -L "$dir_path" ]]; then
    echo "error: refusing symlink at $dir_path" >&2
    exit 1
  fi
done
install -d -m 0750 -o root -g irohnet "$CONFIG_DIR"
install -d -m 0750 -o irohnet -g irohnet "$STATE_DIR"
if [[ -L "$CONFIG_DIR/device.key" ]]; then
  echo "error: refusing symlink at $CONFIG_DIR/device.key" >&2
  exit 1
elif [[ -f "$CONFIG_DIR/device.key" ]]; then
  chown --no-dereference root:irohnet "$CONFIG_DIR/device.key"
  chmod 0640 "$CONFIG_DIR/device.key"
fi
for state_file in "$STATE_DIR/bundle.signed" "$STATE_DIR/bundle.signed.serial"; do
  if [[ -L "$state_file" ]]; then
    echo "error: refusing symlink at $state_file" >&2
    exit 1
  elif [[ -f "$state_file" ]]; then
    chown --no-dereference irohnet:irohnet "$state_file"
    chmod 0640 "$state_file"
  fi
done

install -m 0644 -o root -g root "$SCRIPT_DIR/irohnet.service" "$UNIT_DST"
install -m 0644 -o root -g root "$SCRIPT_DIR/irohnet@.service" "$TEMPLATE_UNIT_DST"
systemctl daemon-reload

echo "Install complete. Next steps:"
if [[ ! -f "$CONFIG_DIR/node.toml" ]]; then
  echo "  1. Join a mesh:      sudo irohnet join --system irohnet 'irohnet://invite/...'"
  echo "     (with PSK):       sudo IROHNET_INVITE_PSK='<psk>' irohnet join --system irohnet 'irohnet://invite/...'"
fi
echo "  2. Enable & start:   sudo systemctl enable --now irohnet"
echo "  3. Check status:     sudo meshctl status   (or add user to 'irohnet' group)"
echo "  4. Follow logs:      journalctl -u irohnet -f"
echo "  Multi-network mode:  sudo irohnet join --system irohnet --multi <name> 'irohnet://invite/...'"
