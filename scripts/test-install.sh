#!/bin/sh
# Test of install.sh against a bundle made by scripts/test-bundle.sh (run that first; DIST as there).
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 2
app=dfir-harness
dist=${DIST:-dist-test}
version=${VERSION:-0.0.0-test}
case "$(uname -m)" in
  x86_64) host=x86_64 other=aarch64 ;;
  aarch64|arm64) host=aarch64 other=x86_64 ;;
  *) echo "Unsupported host: $(uname -m)" >&2; exit 2 ;;
esac
bundle="$root/$dist/out/$app-$version-$host-unknown-linux-musl-offline.tar.gz"
[ -f "$bundle" ] || { echo "Bundle not found: $bundle (run scripts/test-bundle.sh first)" >&2; exit 2; }
installer="$root/install.sh"

failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Runs the installer with a fresh HOME and a PATH without ~/.local/bin; output in $work/out.
fresh() {
  rm -rf "${work:?}/home" && mkdir -p "$work/home"
}
inst() {
  env HOME="$work/home" PATH=/usr/bin:/bin sh "$installer" "$@" > "$work/out" 2>&1
}

fresh
docs="AIRGAP.md THIRD-PARTY-LICENSES LICENSE config.example.toml"
if inst --archive "$bundle" && "$work/home/.local/bin/$app" --version > /dev/null; then
  missing=""
  for f in $docs; do [ -f "$work/home/.local/share/$app/$f" ] || missing="$missing $f"; done
  if [ -z "$missing" ]; then ok "default prefix"; else fail "default prefix" "missing:$missing"; fi
else
  fail "default prefix" "$(cat "$work/out")"
fi

last=$(tail -n 1 "$work/out")
# shellcheck disable=SC2016 # the line is printed for the user to paste, with $HOME and $PATH unexpanded
want='export PATH="$HOME/.local/bin:$PATH"'
if [ "$last" = "$want" ] && [ -z "$(find "$work/home" -maxdepth 1 -name '.*' -type f)" ]; then
  ok "PATH line"
else
  fail "PATH line" "last line: $last; files: $(find "$work/home" -maxdepth 1 -name '.*' -type f)"
fi

fresh
if env HOME="$work/home" PATH="$work/home/.local/bin:/usr/bin:/bin" sh "$installer" --archive "$bundle" \
  > "$work/out" 2>&1 && ! grep -q 'PATH' "$work/out"; then
  ok "no PATH line when on PATH"
else
  fail "no PATH line when on PATH" "$(cat "$work/out")"
fi

fresh
if inst --archive "$bundle" --prefix "$work/p" && [ -x "$work/p/bin/$app" ] && [ ! -e "$work/home/.local" ]; then
  ok "--prefix"
else
  fail "--prefix" "$(cat "$work/out")"
fi

fresh
inst --archive "$bundle"
first=$?
printf 'old' > "$work/home/.local/bin/$app"
if [ "$first" -eq 0 ] && inst --archive "$bundle" && [ "$(head -c 3 "$work/home/.local/bin/$app")" != old ]; then
  ok "install twice"
else
  fail "install twice" "$(cat "$work/out")"
fi

fresh
cfg="$work/home/.config/$app"
mkdir -p "$cfg"
printf '[log]\nhash_inputs = true\n' > "$cfg/config.toml"
printf '# mine\n' > "$cfg/allow.toml"
before=$(cd "$cfg" && sha256sum config.toml allow.toml)
if inst --archive "$bundle" && [ "$(cd "$cfg" && sha256sum config.toml allow.toml)" = "$before" ] \
  && [ "$(find "$cfg" -type f | wc -l)" -eq 2 ]; then
  ok "user config kept"
else
  fail "user config kept" "$(cat "$work/out")"
fi

# Repacks the bundle after running $1 inside its directory; prints the new archive's path.
repack() {
  rm -rf "$work/re" && mkdir -p "$work/re"
  tar -C "$work/re" -xzf "$bundle"
  (cd "$work/re"/*/ && eval "$1")
  tar -C "$work/re" -czf "$work/re.tar.gz" "$(basename "$work/re"/*/)"
  echo "$work/re.tar.gz"
}

fresh
altered=$(repack "printf x | dd of=$app bs=1 seek=100 conv=notrunc 2>/dev/null")
inst --archive "$altered"
code=$?
if [ "$code" -eq 1 ] && grep -q "^Checksum mismatch: $app\\." "$work/out" && [ ! -e "$work/home/.local" ]; then
  ok "altered binary"
else
  fail "altered binary" "exit $code: $(cat "$work/out")"
fi

fresh
wrong=$(repack "printf '%s\\n' $other-unknown-linux-musl > target && sha256sum -- \$(ls | grep -v '^SHA256SUMS\$') > SHA256SUMS")
inst --archive "$wrong"
code=$?
if [ "$code" -eq 1 ] && grep -q "^This bundle is for $other; this machine is $host\\.$" "$work/out" \
  && [ ! -e "$work/home/.local" ]; then
  ok "wrong architecture"
else
  fail "wrong architecture" "exit $code: $(cat "$work/out")"
fi

fresh
inst
code=$?
if [ "$code" -eq 2 ] && grep -q '^Usage: install.sh --archive FILE' "$work/out"; then
  ok "no --archive"
else
  fail "no --archive" "exit $code: $(cat "$work/out")"
fi

fresh
inst --system --archive "$bundle"
code=$?
if [ "$code" -eq 2 ] && [ ! -e "$work/home/.local" ]; then ok "--system refused"; else fail "--system refused" "exit $code"; fi

if unshare -rn true 2>/dev/null; then
  fresh
  if env HOME="$work/home" PATH=/usr/bin:/bin unshare -rn sh "$installer" --archive "$bundle" > "$work/out" 2>&1; then
    ok "without network"
  else
    fail "without network" "$(cat "$work/out")"
  fi
else
  echo "skip without network: unshare -rn does not work here"
fi

if grep -vE '^[[:space:]]*#' "$installer" | grep -nE 'sudo|curl|wget'; then
  fail "no sudo, curl or wget" "see above"
else
  ok "no sudo, curl or wget"
fi

exit "$failed"
