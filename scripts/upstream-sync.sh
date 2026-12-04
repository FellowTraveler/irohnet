#!/usr/bin/env bash
# Safe upstream EasyTier sync helper for irohnet.
# Dry-run by default: fetches EasyTier tag/branch and reports overlap with our
# minimal M1 transport-seam files without modifying main.
#
# Usage:
#   ./scripts/upstream-sync.sh <upstream-tag> [--create-branch]
# Example:
#   ./scripts/upstream-sync.sh v2.7.2
#   ./scripts/upstream-sync.sh v2.7.2 --create-branch
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <upstream-tag-or-ref> [--create-branch]" >&2
  exit 1
fi

TARGET_REF="$1"
CREATE_BRANCH=0
if [[ "${2:-}" == "--create-branch" ]]; then
  CREATE_BRANCH=1
fi

UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/EasyTier/EasyTier.git}"
BASE_TAG="${BASE_TAG:-v2.7.1}"

if ! git remote get-url upstream >/dev/null 2>&1; then
  echo "Adding git remote 'upstream' -> $UPSTREAM_URL"
  git remote add upstream "$UPSTREAM_URL"
fi

echo "Fetching upstream tags and refs..."
git fetch upstream --tags

if ! git rev-parse --verify "refs/tags/$TARGET_REF" >/dev/null 2>&1 \
   && ! git rev-parse --verify "upstream/$TARGET_REF" >/dev/null 2>&1; then
  echo "error: upstream ref '$TARGET_REF' not found after fetch" >&2
  exit 1
fi

RESOLVED=$(git rev-parse --verify "refs/tags/$TARGET_REF" 2>/dev/null || git rev-parse "upstream/$TARGET_REF")
echo "Resolved upstream target $TARGET_REF -> $RESOLVED"

echo "=== Files modified by irohnet in upstream EasyTier crates since $BASE_TAG ==="
git diff --name-only "$BASE_TAG"..HEAD -- easytier-core easytier easytier-proto || true

echo "=== Files changed upstream between $BASE_TAG and $TARGET_REF touching our seam ==="
OUR_FILES=$(git diff --name-only "$BASE_TAG"..HEAD -- easytier-core easytier easytier-proto || true)
if [[ -n "$OUR_FILES" ]]; then
  # shellcheck disable=SC2086
  git diff --stat "$BASE_TAG".."$RESOLVED" -- $OUR_FILES || true
fi

if [[ "$CREATE_BRANCH" -eq 0 ]]; then
  echo ""
  echo "Dry-run complete. To start an integration branch without touching main:"
  echo "  $0 $TARGET_REF --create-branch"
  exit 0
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "error: working tree is not clean; commit or stash before --create-branch" >&2
  exit 1
fi

BRANCH="sync-easytier-${TARGET_REF//\//-}"
git checkout -b "$BRANCH"
echo "Created branch $BRANCH. Run 'git merge --no-ff $RESOLVED' to merge upstream, then verify:"
echo "  1. cargo fmt --all -- --check"
echo "  2. cargo clippy -p easytier-iroh -p easytier -p easytier-core --all-targets --no-deps -- -D warnings"
echo "  3. cargo test -p easytier-iroh"
echo "  4. Upstream EasyTier test suite in Linux VM"
