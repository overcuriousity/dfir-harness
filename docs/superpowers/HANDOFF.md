# Handoff: dfir-harness, after stage 6

Written 2026-11-16 at the end of the stage-6 session (branch `ccr-edf03a5a-5ec262`, pushed, not merged; no pull
request is open; **no tag pushed**).

## State

- Stage 6 tasks 1–6 are done and task 7's table is filled in (`plans/2026-11-12-stage-6-release.md`, end). The
  release rehearsal passed. `git tag v2026.11.0 && git push origin v2026.11.0` would publish the release; that is
  the user's decision.
- Also done from the stage-5 handoff: `/new` and `/resume` run beside the loop (Esc gives them up); Esc aborts a
  waiting model change; gpg in the interface without a display gets `--pinentry-mode error`; aarch64
  `--all-targets` clippy is clean and in CI.
- Locally: 1017 tests, clippy on both targets, fmt, `cargo deny check`, shellcheck, the five scripts. Check CI on
  the head commit first.

## Not done (needs a person or a real server)

- The hand checks listed at the end of the stage-6 plan; no wire format has met a real model server.
- The pinentry rule is tested with a scripted pinentry only.

## Rulings made in stage 6 (each is the user's to overturn)

| # | Ruling | Cost if wrong |
|---|---|---|
| S1 | CHANGELOG `2026.11.0` has one line per stage; the detailed pre-release list is only in git history | detail lost from the file |
| S2 | `install.sh --system` is gone (exit 2); system-wide is `--prefix /usr/local` as root | none |
| S3 | The interface without `DISPLAY`/`WAYLAND_DISPLAY` lets gpg start no pinentry: seals sign only with a cached passphrase or PIN, else unsigned with the "sign later" warning | a console-only user with a token must pre-cache or sign later |
| S4 | While another session opens, typed input other than `/quit` stays in the input; answers to questions still go through | none |
| S5 | A start given up still runs to its end and is then closed: `/new` given up leaves an empty closed session | one more session in the list |
| S6 | `THIRD-PARTY-LICENSES` leaves out dev-dependencies and the workspace's own crates; CI diffs it against `cargo about` | none |
| S7 | `smoke.sh` works under `/var/tmp` (`SMOKE_DIR`), since a working directory under `/tmp` is refused | none |

## Open questions for the user (not decided)

Unchanged from stages 1–5: `MANIFEST.sha256.asc` removal is only a WARN; exporting an open session; verify not
checking `v`, unique ids, first entry; (e) R28 built-ins with `network=true` run unasked; (f) listed hosts pass
before resolving, CONNECT to any port; (g) below the full level harness dirs inside the working directory are
reachable (warned); (h) degraded Landlock limits the port only; (l) `abort` while idle succeeds; (n) builder-1
colliding call ids verify as `request_mismatch`; (o) `list_sessions` hides an unreadable session; (p) exec
questions have no timeout; (q) `-r` without an id leaves an empty closed session.

## Left from the stage-5 lists

- A branch is still not abortable from the interface.
- Review minors: a late replay after `/tree` clears a prompt; a paste goes to the main input while a dialog note or
  picker filter has the keys; the global panic hook; state re-read after every `MessageEnd`/`ToolEnd`, `tree_rows`
  quadratic; `Ids::after` overflow on a tampered log; multi-line paste without bracketed paste; missing pty tests
  (SIGTERM and panic restore, output volume, the give-up path of closing).
- Backlog: the lock race between `source` and `Agent::start`; a sessions root under `/tmp` refused only by
  `ToolRunner::new`; `Sink::push` writes on the runtime thread; output beyond the 1 GiB cap still forwarded; run-tool
  cannot drop a half-typed line without `tcflush`; the 64 GiB sparse file in the hash-cancel test; the
  unreadable-entry test under CAP_DAC_OVERRIDE.

## Facts about the development container

- `CARGO_TARGET_DIR` outside `/root` and `/tmp` (`/home/user/t` worked); one build directory is about 12 GB.
- `cargo install --locked cargo-deny cargo-zigbuild` and `cargo install --locked cargo-about --features cli`
  (without `cli` there is no binary). `pip install ziglang` gives `zig` under `site-packages/ziglang/`.
- `apt-get install shellcheck qemu-user-static` works here; GitHub's Ubuntu 26.04 runners need `qemu-user`.
- `dockerd &` starts a working Docker daemon; `ss` is not installed (read `/proc/<pid>/fd` and `/proc/net/*`).
- The workflow sets `BIN`; scripts must not read a variable of that name.
- A test's output piped into `head` showed nothing until the end; write it to a file instead.

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically.
- No extra guides or documents unless asked.
