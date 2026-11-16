#!/bin/sh
# Offline installer for a dfir-harness bundle. Never uses the network and never calls sudo.
# A system-wide install is `--prefix /usr/local`, run by root. The user's config.toml and allow.toml are never
# written.
set -eu

usage() {
  echo "Usage: install.sh --archive FILE [--prefix DIR]" >&2
  exit 2
}

archive=""
default_prefix="${HOME:-}/.local"
prefix=$default_prefix
while [ $# -gt 0 ]; do
  case "$1" in
    --archive) [ $# -ge 2 ] || usage; archive=$2; shift 2 ;;
    --prefix) [ $# -ge 2 ] || usage; prefix=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage ;;
  esac
done
[ -n "$archive" ] || usage
[ -f "$archive" ] || { echo "Archive not found: $archive" >&2; exit 1; }
[ -n "$prefix" ] || { echo "No prefix: HOME is not set; pass --prefix." >&2; exit 1; }
case "$prefix" in /*) ;; *) prefix="$PWD/$prefix" ;; esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The files become the installing user's, whoever made the archive.
tar --no-same-owner -C "$work" -xzf "$archive"
set -- "$work"/*/
if [ $# -ne 1 ] || [ ! -d "$1" ]; then
  echo "The archive should contain exactly one directory." >&2
  exit 1
fi
bundle=${1%/}
cd "$bundle"

[ -f SHA256SUMS ] || { echo "The bundle has no SHA256SUMS." >&2; exit 1; }
if ! sha256sum -c --quiet SHA256SUMS > "$work/check.log" 2>&1; then
  bad=$(grep -v ': OK$' "$work/check.log" | head -n 1 | cut -d: -f1)
  echo "Checksum mismatch: ${bad:-SHA256SUMS}. The bundle is damaged or was altered." >&2
  exit 1
fi

# Every file read below must be one that SHA256SUMS covers.
listed() {
  cut -d' ' -f3- SHA256SUMS | grep -qxF "$1"
}
for f in name target; do
  listed "$f" || { echo "Checksum mismatch: $f. The bundle is damaged or was altered." >&2; exit 1; }
done

app=$(head -n 1 name)
case "$app" in
  ''|*[!a-z0-9_-]*) echo "The bundle names an invalid app: $app" >&2; exit 1 ;;
esac
listed "$app" || { echo "Checksum mismatch: $app. The bundle is damaged or was altered." >&2; exit 1; }

wanted=$(head -n 1 target | cut -d- -f1)
case "$(uname -m)" in
  x86_64|amd64) machine=x86_64 ;;
  aarch64|arm64) machine=aarch64 ;;
  *) machine=$(uname -m) ;;
esac
if [ "$wanted" != "$machine" ]; then
  echo "This bundle is for $wanted; this machine is $machine." >&2
  exit 1
fi

mkdir -p "$prefix/bin"
# Copied beside the old binary first, then renamed over it, so that a running copy is not changed in place.
install -m 0755 "$app" "$prefix/bin/.$app.new"
mv -f "$prefix/bin/.$app.new" "$prefix/bin/$app"
echo "Installed $prefix/bin/$app"

doc="$prefix/share/$app"
mkdir -p "$doc"
for f in AIRGAP.md THIRD-PARTY-LICENSES LICENSE config.example.toml; do
  if [ -f "$f" ] && listed "$f"; then install -m 0644 "$f" "$doc/$f"; fi
done
echo "Documents in $doc"

case ":${PATH:-}:" in
  *":$prefix/bin:"*) ;;
  *)
    echo "$prefix/bin is not on PATH. Add this line to your shell profile:"
    if [ "$prefix" = "$default_prefix" ]; then
      # shellcheck disable=SC2016 # printed for the user to paste, unexpanded
      echo 'export PATH="$HOME/.local/bin:$PATH"'
    else
      # shellcheck disable=SC2016
      printf 'export PATH="%s:$PATH"\n' "$prefix/bin"
    fi
    ;;
esac
