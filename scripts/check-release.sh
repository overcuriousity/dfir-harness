#!/bin/sh
# Checks before a release: sh scripts/check-release.sh VERSION
# The tag's version, the Cargo version and the CHANGELOG heading agree; every action in the workflows is pinned to
# a commit SHA with a version comment; permissions are minimal, and only the release's bundle job may write.
set -u

[ $# -eq 1 ] || { echo "Usage: check-release.sh VERSION" >&2; exit 2; }
version=$1
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 2

failed=0
perms=$(mktemp)
trap 'rm -f "$perms"' EXIT
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }

case "$version" in
  [0-9][0-9][0-9][0-9].[1-9].[0-9]*|[0-9][0-9][0-9][0-9].1[0-2].[0-9]*) ok "CalVer $version" ;;
  *) fail "CalVer" "$version is not YYYY.M.N" ;;
esac
crate=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
if [ "$crate" = "$version" ]; then ok "Cargo.toml"; else fail "Cargo.toml" "version is $crate, not $version"; fi
if grep -q "^## \[$version\]" CHANGELOG.md; then ok "CHANGELOG.md"; else fail "CHANGELOG.md" "no section for $version"; fi
section=$(awk -v v="$version" 'index($0, "## [" v "]") == 1 { f = 1; next } /^## \[/ { f = 0 } f' CHANGELOG.md)
if printf '%s\n' "$section" | grep -q '^- '; then ok "CHANGELOG.md entries"; else fail "CHANGELOG.md entries" "the section is empty"; fi

workflows=".github/workflows/ci.yml .github/workflows/release.yml"
for wf in $workflows; do
  unpinned=$(grep -nE '^[[:space:]]*(- )?uses:' "$wf" | grep -vE 'uses: [^@ ]+@[0-9a-f]{40} # v[0-9]' || true)
  if [ -z "$unpinned" ]; then ok "$wf: pinned"; else fail "$wf: pinned" "$unpinned"; fi
  # The workflow's own permissions: read only.
  top=$(awk '/^permissions:/ { f = 1; next } /^[^ ]/ { f = 0 } f' "$wf" | tr -d ' ')
  if [ "$top" = "contents:read" ]; then ok "$wf: permissions"; else fail "$wf: permissions" "top level is '$top'"; fi
  # Jobs that grant themselves more: name and permissions, one line per job.
  awk '
    /^jobs:/ { jobs = 1; next }
    jobs && /^  [A-Za-z0-9_-]+:/ { job = $1; sub(":", "", job); inperm = 0; next }
    jobs && /^    permissions:/ { inperm = 1; next }
    jobs && inperm && /^      [a-z-]+:/ { gsub(" ", ""); print job, $0; next }
    jobs && /^    [a-z]/ { inperm = 0 }
  ' "$wf" > "$perms"
  while read -r job perm; do
    case "$wf:$job:$perm" in
      .github/workflows/release.yml:bundle:contents:write) ;;
      .github/workflows/release.yml:bundle:id-token:write) ;;
      .github/workflows/release.yml:bundle:attestations:write) ;;
      *:*:*:read) ;;
      *) fail "$wf: job $job" "grants $perm" ;;
    esac
  done < "$perms"
done
for perm in contents:write id-token:write attestations:write; do
  if awk '/^  bundle:/ { f = 1; next } /^  [a-z]/ { f = 0 } f' .github/workflows/release.yml | tr -d ' ' \
    | grep -qx "$perm"; then
    ok "release bundle: $perm"
  else
    fail "release bundle: $perm" "missing"
  fi
done

if grep -q 'scripts/check-release.sh' .github/workflows/release.yml; then ok "release verify"; else
  fail "release verify" "release.yml does not run scripts/check-release.sh"
fi
if grep -q 'scripts/smoke.sh' .github/workflows/release.yml; then ok "release smoke"; else
  fail "release smoke" "release.yml does not run scripts/smoke.sh"
fi

exit "$failed"
