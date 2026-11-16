#!/bin/sh
# Test of scripts/bundle.sh: builds the bundles of version 0.0.0-test from the host's binary and checks them.
# HARNESS_BIN: the binary to put into both bundles (default target/debug/dfir-harness, or $CARGO_TARGET_DIR/debug/…).
# DIST: where to build (default dist-test; it is removed first). BUNDLE_TEST_BUILD=1 also builds the vendored
# source archive offline, which takes minutes.
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 2
app=dfir-harness
version=0.0.0-test
bin=${HARNESS_BIN:-${CARGO_TARGET_DIR:-target}/debug/$app}
dist=${DIST:-dist-test}
[ -f "$bin" ] || { echo "Binary not found: $bin (run cargo build first)" >&2; exit 2; }

failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
# same NAME SEEN WANTED
same() { if [ "$2" = "$3" ]; then ok "$1"; else fail "$1" "$2"; fi; }
# Names of the entries of a directory, sorted, on one line.
entries() { find "$1" -mindepth 1 -maxdepth 1 -exec basename {} \; | LC_ALL=C sort | tr '\n' ' '; }

rm -rf "$dist"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  mkdir -p "$dist/bin/bin-$target"
  cp "$bin" "$dist/bin/bin-$target/$app"
done

if ! sh scripts/bundle.sh "$app" "$version" "$dist" > "$dist/bundle.log" 2>&1; then
  fail bundle.sh "$(tail -n 20 "$dist/bundle.log")"
  exit 1
fi
ok bundle.sh

out="$dist/out"
for f in "$app-$version-x86_64-unknown-linux-musl-offline.tar.gz" \
  "$app-$version-aarch64-unknown-linux-musl-offline.tar.gz" \
  "$app-$version-src-vendored.tar.gz" install.sh SHA256SUMS; do
  if [ -f "$out/$f" ]; then ok "output $f"; else fail "output $f" "missing"; fi
done
listing=$(entries "$out")
same "five outputs" "$(echo "$listing" | wc -w)" 5

if (cd "$out" && sha256sum -c --quiet SHA256SUMS); then ok "SHA256SUMS of out"; else fail "SHA256SUMS of out" "mismatch"; fi

expected="AIRGAP.md LICENSE SHA256SUMS THIRD-PARTY-LICENSES config.example.toml $app install.sh name target"
check=$(mktemp -d)
trap 'rm -rf "$check"' EXIT
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  name="$app-$version-$target"
  tar -C "$check" -xzf "$out/$name-offline.tar.gz"
  top=$(tar -tzf "$out/$name-offline.tar.gz" | cut -d/ -f1 | sort -u | tr '\n' ' ')
  same "$target: one directory" "$top" "$name "
  want=$(echo "$expected" | tr ' ' '\n' | LC_ALL=C sort | tr '\n' ' ')
  same "$target: files" "$(entries "$check/$name")" "$want"
  if (cd "$check/$name" && sha256sum -c --quiet SHA256SUMS); then
    ok "$target: SHA256SUMS"
  else
    fail "$target: SHA256SUMS" "mismatch"
  fi
  same "$target: target" "$(cat "$check/$name/target")" "$target"
  same "$target: name" "$(cat "$check/$name/name")" "$app"
done

licences="$check/$app-$version-x86_64-unknown-linux-musl/THIRD-PARTY-LICENSES"
lines=$(wc -l < "$licences")
if [ "$lines" -gt 100 ] && grep -q '^- tokio ' "$licences" && grep -q '^- ratatui ' "$licences"; then
  ok THIRD-PARTY-LICENSES
else
  fail THIRD-PARTY-LICENSES "$lines lines; tokio or ratatui missing"
fi

src="$out/$app-$version-src-vendored.tar.gz"
tar -C "$check" -xzf "$src"
srcdir="$check/$app-$version"
if [ -d "$srcdir/vendor" ] && [ -n "$(ls "$srcdir/vendor")" ]; then ok "vendor/"; else fail "vendor/" "missing or empty"; fi
if grep -q '^directory = "vendor"$' "$srcdir/.cargo/config.toml" 2>/dev/null; then
  ok ".cargo/config.toml"
else
  fail ".cargo/config.toml" "$(cat "$srcdir/.cargo/config.toml" 2>&1)"
fi
if [ -f "$srcdir/Cargo.lock" ] && [ ! -d "$srcdir/.git" ]; then ok "source tree"; else fail "source tree" "no Cargo.lock, or a .git"; fi

if [ "${BUNDLE_TEST_BUILD:-0}" = 1 ]; then
  # A separate target directory: the build must not reuse anything of the checkout's.
  if (cd "$srcdir" && CARGO_TARGET_DIR="$check/target" cargo build --release --offline --frozen --bin "$app") \
    > "$dist/offline-build.log" 2>&1 \
    && "$check/target/release/$app" --version | grep -q ", source)$"; then
    ok "offline build"
  else
    fail "offline build" "$(tail -n 20 "$dist/offline-build.log")"
  fi
else
  echo "skip offline build: set BUNDLE_TEST_BUILD=1"
fi

exit "$failed"
