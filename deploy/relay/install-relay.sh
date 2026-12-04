#!/usr/bin/env bash
# Idempotent Linux (systemd) installer for irohnet's self-hosted iroh-relay 1.6.0.
# Usage: sudo IROH_RELAY_BIN=/path/to/iroh-relay ./install-relay.sh
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
RELAY_BIN="${IROH_RELAY_BIN:-}"
CONFIG_SRC="${IROH_RELAY_CONFIG:-$SCRIPT_DIR/relay.toml.example}"
INSTALL_BIN="/usr/local/bin/iroh-relay"
CONFIG_DIR="/etc/iroh-relay"
CONFIG_DST="$CONFIG_DIR/relay.toml"
STATE_DIR="/var/lib/iroh-relay"
UNIT_DST="/etc/systemd/system/iroh-relay.service"

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root (sudo)" >&2
  exit 1
fi

if [[ -z "$RELAY_BIN" || ! -f "$RELAY_BIN" || ! -x "$RELAY_BIN" ]]; then
  echo "error: set IROH_RELAY_BIN to an executable iroh-relay 1.6.0 binary" >&2
  exit 1
fi

if [[ ! -f "$CONFIG_SRC" ]]; then
  echo "error: relay config template not found at $CONFIG_SRC" >&2
  exit 1
fi

if ! getent group iroh-relay >/dev/null 2>&1; then
  groupadd --system iroh-relay
fi
if ! id -u iroh-relay >/dev/null 2>&1; then
  useradd --system --no-create-home --gid iroh-relay --shell /usr/sbin/nologin iroh-relay
fi

install -d -m 0755 -o root -g root /usr/local/bin
install -d -m 0750 -o root -g iroh-relay "$CONFIG_DIR"
install -d -m 0750 -o iroh-relay -g iroh-relay "$STATE_DIR"
install -d -m 0700 -o iroh-relay -g iroh-relay "$STATE_DIR/certs"
install -m 0755 -o root -g root "$RELAY_BIN" "$INSTALL_BIN"

if [[ ! -f "$CONFIG_DST" ]]; then
  install -m 0640 -o root -g iroh-relay "$CONFIG_SRC" "$CONFIG_DST"
  echo "Installed template config at $CONFIG_DST — edit hostname, contact, and access.allowlist before starting."
else
  echo "Keeping existing $CONFIG_DST (not overwritten)."
fi

install -m 0644 -o root -g root "$SCRIPT_DIR/iroh-relay.service" "$UNIT_DST"
systemctl daemon-reload
echo "Installed systemd unit at $UNIT_DST."
echo "Next steps:"
echo "  1. Edit $CONFIG_DST (set relay_urls, tls.hostname, tls.contact, and access.allowlist)."
echo "  2. Open firewall ports TCP 80, TCP 443, UDP 7842."
echo "  3. Start and enable: systemctl enable --now iroh-relay"
echo "  4. Verify logs:      journalctl -u iroh-relay -f"
