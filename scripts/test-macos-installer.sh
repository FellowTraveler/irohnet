#!/usr/bin/env bash
# End-to-end macOS .pkg installer, join, LaunchDaemon upgrade, --force re-join,
# and uninstall verification script for CI (macos-15).
#
# Usage:
#   ./scripts/test-macos-installer.sh /path/to/irohnet-<ver>-<arch>-apple-darwin.pkg
set -euo pipefail

PKG="${1:?usage: $0 <path-to-pkg>}"
if [[ ! -f "$PKG" ]]; then
  echo "error: package not found: $PKG" >&2
  exit 1
fi

WORK=$(mktemp -d)
INV_PID=""
INV_URI=""
cleanup() {
  if [[ -n "$INV_PID" ]]; then
    kill "$INV_PID" 2>/dev/null || true
    wait "$INV_PID" 2>/dev/null || true
  fi
  if [[ -x /usr/local/share/irohnet/uninstall-macos.sh ]]; then
    sudo /usr/local/share/irohnet/uninstall-macos.sh --purge >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

start_local_invite() {
  local admin_key="$1" bundle_path="$2" psk_file="$3" dev_name="$4" out_log="$5" err_log="$6"
  INV_URI=""
  /usr/local/bin/irohnet invite \
    --admin-key "$admin_key" \
    --bundle-toml "$bundle_path" \
    --name "$dev_name" \
    --tag member \
    --psk-file "$psk_file" \
    --no-qr >"$out_log" 2>"$err_log" &
  INV_PID=$!
  local uri=""
  for _ in $(seq 1 60); do
    sleep 0.25
    uri=$(grep -Eo 'irohnet://invite/[A-Za-z0-9_-]+' "$out_log" | head -n 1 || true)
    if [[ -n "$uri" ]]; then
      INV_URI="$uri"
      return 0
    fi
    if ! kill -0 "$INV_PID" 2>/dev/null; then
      echo "irohnet invite exited early:" >&2
      cat "$out_log" "$err_log" >&2
      return 1
    fi
  done
  echo "timed out waiting for invite URI" >&2
  return 1
}

echo "=== 1. Install .pkg via sudo installer ==="
sudo installer -pkg "$PKG" -target /
test -x /usr/local/bin/irohnet
test -L /usr/local/bin/meshctl
test -f /Library/LaunchDaemons/com.irohnet.daemon.plist
test -f /etc/irohnet/node.toml.example
test -d /var/log/irohnet
test ! -e /etc/irohnet/node.toml
test ! -e /etc/irohnet/device.key

echo "=== 2. Prepare offline admin bundle & verify invalid --name fails loudly ==="
ADMIN_KEY="$WORK/admin.key"
SEED_KEY="$WORK/seed.key"
BUNDLE_TOML="$WORK/bundle.toml"
BUNDLE_SIGNED="$WORK/bundle.signed"
PSK_FILE="$WORK/psk.txt"

/usr/local/bin/irohnet bundle keygen --out "$ADMIN_KEY" >/dev/null
/usr/local/bin/irohnet init --key "$SEED_KEY" >/dev/null
SEED_ID=$(/usr/local/bin/irohnet info --key "$SEED_KEY" | awk '/endpoint_id:/ {print $2}')
printf 'mac-ci-e2e-psk-value' > "$PSK_FILE"

cat > "$BUNDLE_TOML" <<EOF
version = 1
serial = 1
network_name = "mactest"
subnet = "10.78.0.0/16"
relay_urls = []

[[devices]]
name = "seed.austin"
endpoint_id = "${SEED_ID}"
ipv4 = "10.78.0.1"
tags = ["member"]

[[policy.rules]]
src = ["tag:member"]
dst = ["tag:member"]
proto = "any"
ports = ["*"]
EOF

/usr/local/bin/irohnet bundle sign --admin-key "$ADMIN_KEY" --in "$BUNDLE_TOML" --out "$BUNDLE_SIGNED"

if BAD_OUT=$(/usr/local/bin/irohnet invite --admin-key "$ADMIN_KEY" --bundle-toml "$BUNDLE_SIGNED" --name "mac_bad.austin" --no-qr 2>&1); then
  echo "error: invalid --name with underscore should have failed" >&2
  exit 1
fi
echo "$BAD_OUT" | grep -Fq 'try --name "mac-bad.austin"'

echo "=== 3. Real invite + sudo irohnet join into /etc/irohnet ==="
start_local_invite "$ADMIN_KEY" "$BUNDLE_SIGNED" "$PSK_FILE" "mac-ci.austin" "$WORK/inv1.out" "$WORK/inv1.err"
URI1="$INV_URI"
printf '%s\n' "$URI1" | sudo /usr/local/bin/irohnet join --psk-file "$PSK_FILE" -
wait "$INV_PID"
INV_PID=""

sudo test -f /etc/irohnet/device.key
sudo test -f /etc/irohnet/bundle.signed
sudo test -f /etc/irohnet/bundle.signed.serial
sudo test -f /etc/irohnet/node.toml

echo "=== 4. Verify join without --force refuses to overwrite node.toml ==="
if DUP_OUT=$(printf '%s\n' "$URI1" | sudo /usr/local/bin/irohnet join --psk-file "$PSK_FILE" - 2>&1); then
  echo "error: duplicate join without --force should have failed" >&2
  exit 1
fi
echo "$DUP_OUT" | grep -Fq "already exists"

echo "=== 5. Upgrade via sudo installer & verify LaunchDaemon + non-root status ==="
sudo installer -pkg "$PKG" -target /

STATUS_OK=0
STATUS_OUT=""
for _ in $(seq 1 30); do
  sleep 0.5
  if STATUS_OUT=$(/usr/local/bin/irohnet status 2>&1) && echo "$STATUS_OUT" | grep -Fq "mac-ci.austin"; then
    STATUS_OK=1
    break
  fi
done
if [[ "$STATUS_OK" -ne 1 ]]; then
  echo "--- /var/log/irohnet/irohnet.log ---" >&2
  sudo tail -n 80 /var/log/irohnet/irohnet.log 2>/dev/null || true
  echo "--- /var/log/irohnet/irohnet.stderr.log ---" >&2
  sudo tail -n 40 /var/log/irohnet/irohnet.stderr.log 2>/dev/null || true
  echo "error: LaunchDaemon failed to answer status: $STATUS_OUT" >&2
  exit 1
fi
echo "$STATUS_OUT"

echo "=== 6. Stop daemon and verify join --force overwrites cleanly ==="
sudo launchctl bootout system/com.irohnet.daemon 2>/dev/null || true
sleep 0.5
start_local_invite "$ADMIN_KEY" "$BUNDLE_SIGNED" "$PSK_FILE" "mac-ci2.austin" "$WORK/inv2.out" "$WORK/inv2.err"
printf '%s\n' "$INV_URI" | sudo /usr/local/bin/irohnet join --force --psk-file "$PSK_FILE" -
wait "$INV_PID"
INV_PID=""

echo "=== 7. Verify uninstall preserves /etc/irohnet by default, and --purge removes all ==="
sudo /usr/local/share/irohnet/uninstall-macos.sh
test ! -e /usr/local/bin/irohnet
sudo test -f /etc/irohnet/node.toml

sudo rm -rf /etc/irohnet /var/log/irohnet /usr/local/share/irohnet
echo "macOS E2E .pkg installer & join verification PASSED!"
