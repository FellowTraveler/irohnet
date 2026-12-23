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
if [[ $# -eq 2 ]]; then
  if [[ "$2" == "--create-branch" ]]; then
    CREATE_BRANCH=1
  else
    echo "error: unknown flag '$2'" >&2
    echo "usage: $0 <upstream-tag-or-ref> [--create-branch]" >&2
    exit 1
  fi
elif [[ $# -gt 2 ]]; then
  echo "usage: $0 <upstream-tag-or-ref> [--create-branch]" >&2
  exit 1
fi

UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/EasyTier/EasyTier.git}"
BASE_TAG="${BASE_TAG:-v2.7.2}"

if ! git remote get-url upstream >/dev/null 2>&1; then
  echo "Adding git remote 'upstream' -> $UPSTREAM_URL"
  git remote add upstream "$UPSTREAM_URL"
fi

echo "Fetching upstream refs and tag $TARGET_REF..."
git fetch upstream --no-tags
git fetch upstream "refs/tags/${TARGET_REF}:refs/tags/${TARGET_REF}" 2>/dev/null || true

BASE_COMMIT=$(git rev-parse --verify "${BASE_TAG}^{commit}" 2>/dev/null) || {
  echo "error: BASE_TAG '$BASE_TAG' does not resolve to a commit" >&2
  exit 1
}

if git rev-parse --verify "refs/tags/${TARGET_REF}^{commit}" >/dev/null 2>&1; then
  RESOLVED=$(git rev-parse --verify "refs/tags/${TARGET_REF}^{commit}")
elif git rev-parse --verify "upstream/${TARGET_REF}^{commit}" >/dev/null 2>&1; then
  RESOLVED=$(git rev-parse --verify "upstream/${TARGET_REF}^{commit}")
else
  echo "error: upstream ref '$TARGET_REF' not found as a commit after fetch" >&2
  exit 1
fi
echo "Resolved upstream target $TARGET_REF -> $RESOLVED"

echo "=== Files modified by irohnet in upstream EasyTier crates since $BASE_TAG ==="
OUR_FILES=()
while IFS= read -r -d '' path; do
  OUR_FILES+=("$path")
done < <(git diff -z --name-only "${BASE_COMMIT}..HEAD" -- easytier-core easytier easytier-proto)

if [[ ${#OUR_FILES[@]} -gt 0 ]]; then
  printf '%s\n' "${OUR_FILES[@]}"
fi

echo "=== Files changed upstream between $BASE_TAG and $TARGET_REF touching our seam ==="
if [[ ${#OUR_FILES[@]} -gt 0 ]]; then
  git diff --stat "${BASE_COMMIT}..${RESOLVED}" -- "${OUR_FILES[@]}"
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
