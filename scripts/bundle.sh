#!/bin/sh
# Builds the offline release bundles from the musl binaries in DIST/bin:
# one archive per target (binary, install files, licences, SHA256SUMS) plus a vendored source archive.
# Paths can be overridden: INSTALL_SH, AIRGAP, CONFIG, LICENSE.
set -eu

app=$1
version=$2
dist=$3
install_sh=${INSTALL_SH:-install.sh}
airgap=${AIRGAP:-AIRGAP.md}
config=${CONFIG:-config.example.toml}
license=${LICENSE:-LICENSE}
out="$dist/out"
mkdir -p "$out"

rm -rf "$dist/src"
mkdir -p "$dist/src/.cargo"
git archive --format=tar HEAD | tar -C "$dist/src" -xf -
# The printed source replacement points at the build path; inside the archive it is ./vendor.
cargo vendor --locked --versioned-dirs "$dist/src/vendor" | sed 's|^directory = .*|directory = "vendor"|' > "$dist/src/.cargo/config.toml"
tar --owner=0 --group=0 --numeric-owner -C "$dist" -czf "$out/$app-$version-src-vendored.tar.gz" --transform "s|^src|$app-$version|" src

cargo about generate --locked about.hbs > "$dist/THIRD-PARTY-LICENSES"

for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  name="$app-$version-$target"
  dir="$dist/$name"
  mkdir -p "$dir"
  install -m 0755 "$dist/bin/bin-$target/$app" "$dir/$app"
  printf '%s\n' "$app" > "$dir/name"
  printf '%s\n' "$target" > "$dir/target"
  cp "$license" "$dir/LICENSE"
  cp "$airgap" "$dir/AIRGAP.md"
  cp "$config" "$dir/config.example.toml"
  cp "$dist/THIRD-PARTY-LICENSES" "$dir/THIRD-PARTY-LICENSES"
  cp "$install_sh" "$dir/install.sh"
  (cd "$dir" && sha256sum -- * | grep -v ' SHA256SUMS$' > SHA256SUMS)
  tar --owner=0 --group=0 --numeric-owner -C "$dist" -czf "$out/$name-offline.tar.gz" "$name"
done
cp "$install_sh" "$out/install.sh"
(cd "$out" && sha256sum -- *.tar.gz install.sh > SHA256SUMS)
