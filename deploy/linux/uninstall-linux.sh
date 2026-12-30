#!/usr/bin/env bash
# Removes the irohnet systemd service and binary on Linux.
# Preserves /etc/irohnet unless --purge is passed.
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

systemctl disable --now irohnet >/dev/null 2>&1 || true
for unit in $(systemctl list-units --all --no-legend 'irohnet@*.service' 2>/dev/null | awk '{print $1}'); do
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
done
rm -f /etc/systemd/system/irohnet.service /etc/systemd/system/irohnet@.service /usr/local/bin/irohnet /usr/local/bin/meshctl /run/irohnet/irohnet.sock /run/irohnet/status.sock
systemctl daemon-reload

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf /etc/irohnet
  echo "Removed irohnet service, binary, and /etc/irohnet."
else
  echo "Removed irohnet service and binary (kept /etc/irohnet; pass --purge to remove)."
fi
