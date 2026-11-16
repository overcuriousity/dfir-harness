#!/bin/sh
# Test of the repository's documents against the binary: sh scripts/test-docs.sh [BINARY]
# BINARY defaults to $CARGO_TARGET_DIR/debug/dfir-harness (or target/…). Needs python3 for the TOML checks.
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 2
app=dfir-harness
bin=${1:-${CARGO_TARGET_DIR:-target}/debug/$app}
case "$bin" in /*) ;; *) bin="$root/$bin" ;; esac
[ -x "$bin" ] || { echo "Binary not found: $bin (run cargo build first)" >&2; exit 2; }
version=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)

failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Lines inside fenced blocks of FILE whose language is LANG (any language when LANG is empty).
fenced() {
  awk -v lang="$2" '
    /^```/ { if (inside) { inside = 0 } else { inside = 1; l = substr($0, 4); keep = (lang == "" || l == lang) } next }
    inside && keep { print }
  ' "$1"
}

subcommands="verify export seal sessions run-tool"
"$bin" --help > "$work/help-top"
for sub in $subcommands; do "$bin" "$sub" --help > "$work/help-$sub"; done

for doc in README.md AIRGAP.md; do
  if [ ! -f "$doc" ]; then
    fail "$doc" "missing"
    continue
  fi
  fenced "$doc" "" | sed -n 's/^[$#] //; /^dfir-harness\( \|$\)/p' > "$work/lines"
  count=0
  while IFS= read -r line; do
    count=$((count + 1))
    # shellcheck disable=SC2086 # split the command line into words
    set -- $line
    shift
    help="$work/help-top"
    for sub in $subcommands; do
      if [ "${1:-}" = "$sub" ]; then help="$work/help-$sub"; fi
    done
    bad=""
    for word in "$@"; do
      case "$word" in
        --*) flag=${word%%=*}; grep -qE -- "(^|[ ,])$flag([ =,]|$)" "$help" || bad="$bad $flag" ;;
        -[a-zA-Z]) grep -qE -- "^ +$word([ ,]|$)" "$help" || bad="$bad $word" ;;
      esac
    done
    if [ -n "$bad" ]; then fail "$doc: $line" "unknown:$bad"; fi
  done < "$work/lines"
  ok "$doc: $count command lines checked"
done

# Every key of a toml block must be a key of config.example.toml, and the block must load.
python3 -I - "$root/config.example.toml" > "$work/example-keys" <<'EOF'
import sys, tomllib
def keys(t, prefix=""):
    for k, v in t.items():
        name = prefix + k
        if prefix == "models.":
            name = "models.*"
        if isinstance(v, dict):
            yield name
            yield from keys(v, name + ".")
        else:
            yield name
with open(sys.argv[1], "rb") as f:
    print("\n".join(sorted(set(keys(tomllib.load(f))))))
EOF
for doc in README.md AIRGAP.md; do
  [ -f "$doc" ] || continue
  mkdir -p "$work/$doc"
  awk '
    /^```toml$/ { n++; inside = 1; file = sprintf("%s/block-%d.toml", dir, n); next }
    /^```/ { inside = 0; next }
    inside { print > file }
  ' dir="$work/$doc" n=0 "$doc"
  for block in "$work/$doc"/block-*.toml; do
    [ -f "$block" ] || continue
    name="$doc: $(basename "$block")"
    unknown=$(python3 -I - "$block" "$work/example-keys" <<'EOF'
import sys, tomllib
known = set(open(sys.argv[2]).read().split())
def keys(t, prefix=""):
    for k, v in t.items():
        name = "models.*" if prefix == "models." else prefix + k
        yield name
        if isinstance(v, dict):
            yield from keys(v, name + ".")
with open(sys.argv[1], "rb") as f:
    print(" ".join(k for k in keys(tomllib.load(f)) if k not in known
                   and not k.startswith(("models.*.sampling.", "sandbox.env."))))
EOF
    )
    if [ -n "$unknown" ]; then
      fail "$name" "keys not in config.example.toml: $unknown"
      continue
    fi
    rm -rf "$work/cfg" "$work/data" && mkdir -p "$work/cfg/$app" "$work/data"
    cp "$block" "$work/cfg/$app/config.toml"
    if env HOME="$work" XDG_CONFIG_HOME="$work/cfg" XDG_DATA_HOME="$work/data" "$bin" sessions > "$work/out" 2>&1; then
      ok "$name"
    else
      fail "$name" "$(cat "$work/out")"
    fi
  done
done

if grep -q 'v2026\.11\.1' AGENTS.md; then ok AGENTS.md; else fail AGENTS.md "does not name manifest v2026.11.1"; fi
if grep -q "^## \[$version\]" CHANGELOG.md; then ok CHANGELOG.md; else fail CHANGELOG.md "no ## [$version]"; fi
if grep -qi 'private' SECURITY.md && grep -q 'github.com/overcuriousity/dfir-harness/security/advisories' SECURITY.md \
  && ! grep -qiE 'open (a|an) (public )?issue' SECURITY.md; then
  ok SECURITY.md
else
  fail SECURITY.md "needs 'private' and the advisories link, and must not ask for issues"
fi

if grep -nE 'TODO|TBD|Written in stage 6' README.md AIRGAP.md SECURITY.md AGENTS.md CHANGELOG.md; then
  fail placeholders "see above"
else
  ok placeholders
fi

exit "$failed"
