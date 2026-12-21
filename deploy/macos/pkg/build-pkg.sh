#!/usr/bin/env bash
# Builds a macOS installer package (.pkg) for irohnet from a compiled release binary.
#
# Usage:
#   IROHNET_BIN=/path/to/irohnet IROHNET_VERSION=0.1.0 TARGET=aarch64-apple-darwin \
#     OUT_DIR=/path/to/out ./deploy/macos/pkg/build-pkg.sh
#
# Optional:
#   MACOS_INSTALLER_SIGN_IDENTITY="Developer ID Installer: ..." signs the .pkg.
set -euo pipefail

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
BIN_PATH="${IROHNET_BIN:-$REPO_ROOT/target/release/irohnet}"
VERSION="${IROHNET_VERSION:-}"
TARGET="${TARGET:-$(uname -m | sed 's/arm64/aarch64/')-apple-darwin}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/dist}"
SIGN_IDENTITY="${MACOS_INSTALLER_SIGN_IDENTITY:-}"

if [[ -z "$VERSION" ]]; then
  VERSION=$(awk -F'"' '/^version[[:space:]]*=/ {print $2; exit}' "$REPO_ROOT/easytier-iroh/Cargo.toml")
fi
if [[ -z "$VERSION" ]]; then
  echo "error: unable to determine irohnet version" >&2
  exit 1
fi
if [[ ! -f "$BIN_PATH" || ! -x "$BIN_PATH" ]]; then
  echo "error: executable binary not found at $BIN_PATH" >&2
  exit 1
fi
if ! command -v pkgbuild >/dev/null 2>&1; then
  echo "error: pkgbuild not found (must run on macOS)" >&2
  exit 1
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

STAGE_ROOT="$WORK/root"
STAGE_SCRIPTS="$WORK/scripts"
mkdir -p \
  "$STAGE_ROOT/usr/local/bin" \
  "$STAGE_ROOT/usr/local/share/irohnet" \
  "$STAGE_ROOT/Library/LaunchDaemons" \
  "$STAGE_SCRIPTS" \
  "$OUT_DIR"

install -m 0755 "$BIN_PATH" "$STAGE_ROOT/usr/local/bin/irohnet"
ln -sfn "irohnet" "$STAGE_ROOT/usr/local/bin/meshctl"
install -m 0644 "$REPO_ROOT/deploy/macos/com.irohnet.daemon.plist" \
  "$STAGE_ROOT/Library/LaunchDaemons/com.irohnet.daemon.plist"
install -m 0644 "$REPO_ROOT/deploy/macos/node.toml.example" \
  "$STAGE_ROOT/usr/local/share/irohnet/node.toml.example"
install -m 0644 "$REPO_ROOT/deploy/macos/uninstall-macos.sh" \
  "$STAGE_ROOT/usr/local/share/irohnet/uninstall-macos.sh"
chmod 0755 "$STAGE_ROOT/usr/local/share/irohnet/uninstall-macos.sh"
install -m 0644 "$REPO_ROOT/LICENSE" "$STAGE_ROOT/usr/local/share/irohnet/LICENSE"
install -m 0644 "$REPO_ROOT/README.md" "$STAGE_ROOT/usr/local/share/irohnet/README.md"
install -m 0644 "$REPO_ROOT/docs/OPERATIONS.md" "$STAGE_ROOT/usr/local/share/irohnet/OPERATIONS.md"

install -m 0755 "$REPO_ROOT/deploy/macos/pkg/scripts/postinstall" "$STAGE_SCRIPTS/postinstall"

OUT_PKG="$OUT_DIR/irohnet-${VERSION}-${TARGET}.pkg"
PKGBUILD_ARGS=(
  --root "$STAGE_ROOT"
  --scripts "$STAGE_SCRIPTS"
  --identifier "net.irohnet.pkg"
  --version "$VERSION"
  --install-location "/"
  --ownership recommended
)
if [[ -n "$SIGN_IDENTITY" ]]; then
  PKGBUILD_ARGS+=(--sign "$SIGN_IDENTITY")
fi

pkgbuild "${PKGBUILD_ARGS[@]}" "$OUT_PKG"
echo "Built macOS installer package: $OUT_PKG"
