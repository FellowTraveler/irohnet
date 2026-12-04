#!/usr/bin/env bash
# Idempotent macOS installer for the irohnet LaunchDaemon, CLI, and log rotation.
# Usage:
#   sudo IROHNET_BIN=/path/to/irohnet ./install-macos.sh [--install-resolver]
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
SRC_BIN="${IROHNET_BIN:-}"
INSTALL_BIN="/usr/local/bin/irohnet"
MESHCTL_LINK="/usr/local/bin/meshctl"
CONFIG_DIR="/etc/irohnet"
CONFIG_DST="$CONFIG_DIR/node.toml"
LOG_DIR="/var/log/irohnet"
PLIST_DST="/Library/LaunchDaemons/com.irohnet.daemon.plist"
NEWSYSLOG_DST="/etc/newsyslog.d/irohnet.conf"
INSTALL_RESOLVER=0

for arg in "$@"; do
  case "$arg" in
    --install-resolver) INSTALL_RESOLVER=1 ;;
    *)
      echo "usage: sudo IROHNET_BIN=/path/to/irohnet $0 [--install-resolver]" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root (sudo)" >&2
  exit 1
fi

if [[ -z "$SRC_BIN" || ! -f "$SRC_BIN" || ! -x "$SRC_BIN" ]]; then
  echo "error: set IROHNET_BIN to an executable irohnet binary" >&2
  exit 1
fi

install -d -m 0755 /usr/local/bin
install -d -m 0755 -o root -g wheel "$CONFIG_DIR" /etc/newsyslog.d
install -d -m 0750 -o root -g wheel "$LOG_DIR"
install -m 0755 -o root -g wheel "$SRC_BIN" "$INSTALL_BIN"
ln -sfn "$INSTALL_BIN" "$MESHCTL_LINK"

if [[ ! -f "$CONFIG_DIR/device.key" ]]; then
  "$INSTALL_BIN" init --key "$CONFIG_DIR/device.key"
else
  echo "Keeping existing $CONFIG_DIR/device.key:"
  "$INSTALL_BIN" info --key "$CONFIG_DIR/device.key"
fi

if [[ ! -f "$CONFIG_DST" ]]; then
  install -m 0644 -o root -g wheel "$SCRIPT_DIR/node.toml.example" "$CONFIG_DST"
  echo "Installed template $CONFIG_DST — set admin_pubkey and copy bundle.signed before loading daemon."
else
  echo "Keeping existing $CONFIG_DST (not overwritten)."
fi

install -m 0644 -o root -g wheel "$SCRIPT_DIR/com.irohnet.daemon.plist" "$PLIST_DST"
install -m 0644 -o root -g wheel "$SCRIPT_DIR/irohnet.newsyslog.conf" "$NEWSYSLOG_DST"

if [[ "$INSTALL_RESOLVER" -eq 1 ]]; then
  install -d -m 0755 -o root -g wheel /etc/resolver
  RESOLVER_TMP=$(mktemp /tmp/irohnet-resolver.XXXXXX)
  trap 'rm -f "$RESOLVER_TMP"' EXIT
  printf 'nameserver 127.0.0.1\nport 10053\n' > "$RESOLVER_TMP"
  install -m 0644 -o root -g wheel "$RESOLVER_TMP" /etc/resolver/mesh
  rm -f "$RESOLVER_TMP"
  trap - EXIT
  echo "Installed /etc/resolver/mesh (127.0.0.1:10053)."
fi

echo "Install complete. Next steps:"
echo "  1. Edit $CONFIG_DST and place the admin-signed bundle at $CONFIG_DIR/bundle.signed."
echo "  2. Start daemon: sudo launchctl bootstrap system $PLIST_DST"
echo "  3. Check status: meshctl status   (or: irohnet status)"
echo "  4. Tail logs:    tail -f $LOG_DIR/irohnet.log"
