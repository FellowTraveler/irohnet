#!/usr/bin/env bash
# Builds a distro-neutral RPM package for irohnet from a compiled release binary.
# Intended to run inside a Fedora container (e.g. fedora:44) with rpm-build and
# systemd-rpm-macros installed.
#
# Usage:
#   IROHNET_BIN=/path/to/irohnet IROHNET_VERSION=0.1.0 OUT_DIR=/path/to/out \
#     ./deploy/linux/rpm/build-rpm.sh
set -euo pipefail

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
BIN_PATH="${IROHNET_BIN:-$REPO_ROOT/target/release/irohnet}"
VERSION="${IROHNET_VERSION:-}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/dist}"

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

TOPDIR=$(mktemp -d)
trap 'rm -rf "$TOPDIR"' EXIT
mkdir -p "$TOPDIR"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "$OUT_DIR"

cp "$BIN_PATH" "$TOPDIR/SOURCES/irohnet"
cp "$REPO_ROOT/deploy/linux/irohnet.service" "$TOPDIR/SOURCES/irohnet.service"
cp "$REPO_ROOT/deploy/linux/irohnet@.service" "$TOPDIR/SOURCES/irohnet@.service"
cp "$REPO_ROOT/deploy/linux/rpm/irohnet.sysusers" "$TOPDIR/SOURCES/irohnet.sysusers"
cp "$REPO_ROOT/LICENSE" "$TOPDIR/SOURCES/LICENSE"
cp "$REPO_ROOT/README.md" "$TOPDIR/SOURCES/README.md"
cp "$REPO_ROOT/docs/OPERATIONS.md" "$TOPDIR/SOURCES/OPERATIONS.md"
cp "$REPO_ROOT/deploy/linux/rpm/irohnet.spec" "$TOPDIR/SPECS/irohnet.spec"

rpmbuild -bb \
  --define "_topdir $TOPDIR" \
  --define "irohnet_version $VERSION" \
  "$TOPDIR/SPECS/irohnet.spec"

shopt -s nullglob
rpms=("$TOPDIR"/RPMS/*/*.rpm)
if [[ ${#rpms[@]} -eq 0 ]]; then
  echo "error: rpmbuild produced no RPM packages" >&2
  exit 1
fi
for rpm in "${rpms[@]}"; do
  cp "$rpm" "$OUT_DIR/"
  echo "Built RPM: $OUT_DIR/$(basename "$rpm")"
done
