#!/bin/sh
# Smoke test of a release binary: sh scripts/smoke.sh BINARY [RUNNER]
# RUNNER (for example qemu-aarch64-static) is put in front of every call of the binary. Under a runner the
# run-tool checks are skipped: user-mode emulation cannot start the worker's namespaces.
set -u

bin=$1
runner=${2:-}
case "$bin" in /*) ;; *) bin="$PWD/$bin" ;; esac
[ -f "$bin" ] || { echo "Binary not found: $bin" >&2; exit 2; }

version=$(grep -m1 '^version' "$(dirname "$0")/../Cargo.toml" | cut -d'"' -f2)
# Not under /tmp: the sandbox mounts a fresh /tmp, so a working directory or session root there is refused.
work=$(mktemp -d "${SMOKE_DIR:-/var/tmp}/dfh-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/home" "$work/config" "$work/data" "$work/case"
printf 'smoke note\n' > "$work/case/note.txt"

failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }

# Runs the binary with a clean HOME and XDG directories; stdout and stderr go to $work/out and $work/err.
dfh() {
  # shellcheck disable=SC2086 # the runner is one word or empty
  env HOME="$work/home" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" $runner "$bin" "$@" \
    > "$work/out" 2> "$work/err"
}

info=$(file -L "$bin")
case "$info" in
  *"statically linked"*|*"static-pie linked"*) ok file ;;
  *) fail file "$info" ;;
esac

if dfh --version && grep -q "^dfir-harness $version (" "$work/out"; then
  triple=$(sed -n 's/^dfir-harness [^ ]* (\([^,]*\),.*/\1/p' "$work/out")
  case "$triple" in
    *-linux-musl) ok --version ;;
    *) fail --version "$(cat "$work/out")" ;;
  esac
else
  fail --version "$(cat "$work/out" "$work/err")"
fi

dfh verify nosuch
code=$?
if [ "$code" -eq 1 ] && grep -q 'No session matches' "$work/err"; then
  ok "verify nosuch"
else
  fail "verify nosuch" "exit $code: $(cat "$work/err")"
fi

run_tool() {
  (cd "$work/case" && printf '%s' '{"tool":"exec","argv":["cat","note.txt"]}' | "$@")
}

check_run_tool() {
  name=$1
  shift
  if run_tool "$@" > "$work/out" 2> "$work/err" && grep -q '^\[t1 exit=0' "$work/out" \
    && grep -q '^smoke note$' "$work/out" && grep -q 'sandbox:' "$work/err"; then
    ok "$name"
    return 0
  fi
  fail "$name" "$(cat "$work/out" "$work/err")"
  return 1
}

if [ -n "$runner" ]; then
  echo "skip run-tool: not under $runner"
  echo "skip verify session: not under $runner"
  echo "skip run-tool without network: not under $runner"
else
  if check_run_tool run-tool env HOME="$work/home" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" \
    "$bin" run-tool; then
    session=$(find "$work/data/dfir-harness/sessions" -mindepth 2 -maxdepth 2 -type d | head -n 1)
    if dfh verify "$session"; then
      ok "verify session"
    else
      fail "verify session" "$(cat "$work/out" "$work/err")"
    fi
  fi
  if unshare -rn true 2>/dev/null; then
    check_run_tool "run-tool without network" unshare -rn env HOME="$work/home" XDG_CONFIG_HOME="$work/config" \
      XDG_DATA_HOME="$work/data" "$bin" run-tool
  else
    echo "skip run-tool without network: unshare -rn does not work here"
  fi
fi

exit "$failed"
