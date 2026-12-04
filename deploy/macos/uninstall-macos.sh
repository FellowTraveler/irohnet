#!/usr/bin/env bash
# Clean macOS uninstaller for irohnet LaunchDaemon, CLI, log rotation, and resolver.
# Preserves /etc/irohnet (device.key, node.toml, bundle.signed) unless --purge is passed.
# Usage: sudo ./uninstall-macos.sh [--purge]
set -euo pipefail

PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    *)
      echo "usage: sudo $0 [--purge]" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root (sudo)" >&2
  exit 1
fi

PLIST="/Library/LaunchDaemons/com.irohnet.daemon.plist"
if launchctl print system/com.irohnet.daemon >/dev/null 2>&1; then
  launchctl bootout system/com.irohnet.daemon || launchctl bootout system "$PLIST" || true
fi

rm -f "$PLIST" \
  /etc/newsyslog.d/irohnet.conf \
  /etc/resolver/mesh \
  /var/run/irohnet.sock \
  /usr/local/bin/meshctl \
  /usr/local/bin/irohnet

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf /etc/irohnet /var/log/irohnet
  echo "Uninstalled irohnet and purged /etc/irohnet and /var/log/irohnet."
else
  echo "Uninstalled irohnet daemon, CLI, and /etc/resolver/mesh."
  echo "Preserved /etc/irohnet and /var/log/irohnet (re-run with --purge to delete)."
fi
