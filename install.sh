#!/bin/sh
# Offline installer for an oc app bundle. Never uses the network and never calls sudo.
set -eu

usage() {
  echo "Usage: install.sh --archive FILE [--prefix DIR]" >&2
  exit 2
}

archive=""
prefix="${HOME:-}/.local"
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

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$archive"
set -- "$work"/*/
[ $# -eq 1 ] && [ -d "$1" ] || { echo "The archive should contain exactly one directory." >&2; exit 1; }
bundle=${1%/}

cd "$bundle"
if ! sha256sum -c --quiet SHA256SUMS > "$work/check.log" 2>&1; then
  bad=$(grep -v ': OK$' "$work/check.log" | head -n 1 | cut -d: -f1)
  echo "Checksum mismatch: ${bad:-SHA256SUMS}. The bundle is damaged or was altered." >&2
  exit 1
fi

app=$(head -n 1 name)
case "$app" in
  ''|*[!a-z0-9_-]*) echo "The bundle names an invalid app: $app" >&2; exit 1 ;;
esac

mkdir -p "$prefix/bin"
install -m 0755 "$app" "$prefix/bin/$app"
echo "Installed $prefix/bin/$app"

doc="$prefix/share/$app"
mkdir -p "$doc"
for f in AIRGAP.md THIRD-PARTY-LICENSES config.example.toml; do
  if [ -f "$f" ]; then install -m 0644 "$f" "$doc/$f"; fi
done
