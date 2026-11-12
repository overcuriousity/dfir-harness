# Handoff: dfir-harness, stage 2 to stage 3

Written 2026-11-12 at the end of the stage-2 session (branch `claude/vigilant-fermat-9afslk`).

## State

- Stage 1 (session log) is on main. Stage 2 (sandbox and policy) is complete on the branch: all 14 tasks of
  `plans/2026-11-12-stage-2-sandbox-policy.md` built, each with a task review and fix rounds; CI green on all 9 jobs at
  `144ddc8` (run 43293974459), including the unprivileged and cgroup v2 steps.
- The final whole-branch review found one Critical and five Important issues. They are written up, with binding
  rulings F1-F14, in `plans/2026-11-12-stage-2-final-findings.md`. All fourteen were fixed in one wave (`a3f1318`,
  `215de25`, `5dd1e52`, `b3cdab9`), each with a regression test; CI green on all 9 jobs (run 43304501520). The
  scoped re-review of that wave did **not** run: it is the first work of the next session. Residuals the fix
  implementer named:
  - F3: run-tool leaves an empty, closed session behind when it refuses a working directory.
  - F4: programs run and are logged at their real path, so existing `allow.toml` path rules written for a link stop
    matching and ask again; `./script` in the working directory is refused before the worker (`sh ./script` works).
  - F1: `allow.toml` is checked by kind only (every append replaces it). Below the full level a call can still rename
    a file over it, or plant a `config.toml` that persists into the next session; the next call is refused instead.
  - F11: a model or key file that is missing at start is not hidden.
- Proof results (spec 15): all intended routes, no fallback. See the plan's *Proof results* table.
- Stage 3 plan: `plans/2026-11-12-stage-3-first-agent.md`. Its task 1 checks `interfaces.md` against the code; I3, I4,
  I6 and I8 were amended during stage 2 (see "Interface changes" below).

## Open questions for the user (not decided; bring up when relevant)

From stage 1, unchanged:
- (a) removing `MANIFEST.sha256.asc` from an export gives only WARN `manifest_unsigned`;
- (b) exporting a session that is open in another process is not refused;
- (c) recording the session id in the `session` entry — recommended for stage 3;
- (d) verify does not check `v == FORMAT`, unique entry ids, or that the first entry is `session`.

New in stage 2:
- (e) R28: a built-in program with `network=true` runs without a question (spec 6 table: built-ins allow). With
  `find -exec` a built-in can start anything, so this is an unasked network call. Recommendation: ask unless a rule
  lists the program, built-ins included. Cost of the current rule: question-free network calls.
- (f) A listed host passes before resolving (spec 5.5), so a later DNS change of that name to a private address passes
  without a question; CONNECT is allowed to any port. Both follow the spec.
- (g) Below the full level, Landlock cannot hide a subtree: when the config dir, `allow.toml` or the sessions root lie
  inside the working directory (e.g. working directory = `$HOME`), a degraded call can read and change them.
  run-tool warns (R40); refusing instead would contradict "auto never refuses".
- (h) At the degraded level Landlock limits TCP to the proxy port, not the address (R34, recorded in `missing`).

## Rulings I made in stage 2 (each is the user's to overturn; cost if wrong)

| # | Ruling | Cost if wrong |
|---|---|---|
| R1 | Proof root also provides `/lib`, `/lib64`, `/bin` so dynamic binaries run | none |
| R2 | init always clears every capability set and the bounding set (`caps` crate) before the program | one dependency |
| R3 | `Limits` created in task 4 in `protocol.rs` | none |
| R4 | A failing call group → no cgroup for that call, rlimits, recorded; never refuse | a call without cgroup limits |
| R5 | Home-absent test tolerates the path component towards a mount (CI checkout is under `$HOME`) | weaker home test on CI |
| R6 | Proof sub-modes are hidden worker modes; `probe-userns` kept | dead code |
| R7 | `plan_mounts` filters only system paths and credential masks by existence | none |
| R8 | A masked file is an empty read-only regular file, not `/dev/null` (nodev) | none |
| R9 | Flat-level timeout: launcher as subreaper kills its group and reparented children, never itself | rework of the flat timeout |
| R10 | Probe sends a `Read` of `/proc/self/status`, not an `Exec` of the worker | probe does not exercise exec |
| R11 | Runner test sets `DFH_TEST_DENY` through a wrapper script + flag file (`set_var` is unsafe) | none |
| R12 | Test worker `dfh-worker` stays in dfh-sandbox, not shipped | none |
| R13 | `run-tool` takes `RunFlags` flattened into `AgentArgs` | a rename |
| R14 | `probe-userns` tries unshare + id maps + private mount, so AppArmor-restricted hosts skip, not fail | none |
| R15 | Worker pivots into the tmpfs root first and binds from `/.old` | none |
| R16 | Config dir, sessions root and `allow.toml` inside the view are masked (`FsView.masked`) | one field |
| R17 | init `setsid`; `/dev` binds without nodev; 126/127 with `error: None` for a program that cannot start | small |
| R18 | Landlock TCP rules only without a network namespace | none at full level |
| R19 | "resource limits" is a `missing` phrase | a rename |
| R20 | `open_tree_attr` denied; musl `ST_RELATIME` fix | none |
| R21 | init checks the namespace stage is alive after `PR_SET_PDEATHSIG` (polls its stderr for POLLERR) | small |
| R22 | Probe reads an optional `FsView` on stdin; `TIOCSTI`/`TIOCLINUX` denied | small |
| R23 | Landlock scoping (abstract Unix, signals) everywhere; flat analysis calls record "network namespace" / "process isolation" when not enforced | two phrases |
| R24 | `TIOCSTI` deny wherever seccomp applies, not at `off` | none |
| R25 | `hash_tree` lists fifos, sockets, devices as `special  0  <path>` | one line kind |
| R26 | `write`/`edit` refuse a final-component symlink, naming the target | model retries with the target |
| R27 | Overlapping occurrences count as several for `edit` | none |
| R28 | Built-in with `network=true` allowed by `builtin` (see open question e) | question-free network calls |
| R29 | `write`/`edit` outside the working directory is `deny:default`, not ask | none |
| R30 | `allow.toml` behind a symlink: the target is edited, the link kept | none |
| R31 | `ProxyConfig.question_id` closure over the session's `a<N>` counter | one field |
| R32 | `testkit` feature on dfh-agent for the proxy tests | none |
| R33 | Flat level: no Landlock rule for host `/tmp`, `/dev/shm`; private `TMPDIR` | tools that hard-code `/tmp` fail when degraded |
| R34 | Flat `LandlockPort` records "destination address (Landlock limits the port only)" | a phrase |
| R35 | `listen`/`accept`/`accept4` denied in network calls without a netns | local listeners fail when degraded |
| R36 | Full-level network calls: only `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK` | an exotic tool fails |
| R37 | D11 difference as `ToolOutcome.sandbox_change`, no new I3 key | stage 3 adds a key |
| R38 | Timeout header `[t1 timeout 1.0s]`; I6 amended | none |
| R39 | DenyAll's connection denials log `no_approver` | none |
| R40 | run-tool warns when harness dirs lie inside the view below the full level | none |
| R41 | (F1) Pin ancestors of nested mounts by self-binds; dev/ino check before every call | a call refused after a legitimate rename |
| R42 | (F3) Refuse view paths equal to or under `/tmp`, `/dev/shm`, `/dev`, `/proc`, or `/` | evidence under `/tmp` must be moved |
| R43 | (F4) Only programs under an executable mount of the view; canonical path everywhere | programs elsewhere go to the tools dir |
| R44 | (F13) Refuse a working directory inside a `--ro` path | another workdir needed |

## Interface changes made in stage 2

- I4: `FsView.masked`; probe reads an optional `FsView` on stdin; TMPDIR at the flat and off levels; `WorkerReport`
  streamed by each stage, the launcher writes the final line; `CallGroup::kill()` returns `Result`.
- I6: `RunnerConfig.hidden`; `ProxyConfig.question_id`; `ToolOutcome.sandbox_change`; `Approver::can_answer()`;
  timeout header form. I8: `runner_config`, `run-tool`.
- Still to correct (F10, if the fix wave did not): `Hashed` line kinds, `WorkerReport.error` meaning, the `hidden`
  comment, the fixed `missing` phrase list, the `ended` header.

## Deferred, by stage (from the final review's triage)

- **First thing in stage 3:** `hash_tree` listing escaping (newline/non-UTF-8 paths), one unreadable entry fails the
  tree, overlapping roots counted twice, crosses devices; session fsync and `CallGroup` drop on runtime threads (use
  `spawn_blocking`); the probe runs twice in run-tool; `builder` null in the `session` entry; `dfir-harness --sandbox
  off run-tool` parses as a prompt; a result is lost if close fails; `print!` panics on a broken pipe; decide whether
  `tool_result.image.data` (up to ~6.7 MB base64 inline, duplicating the blob) becomes a BlobRef.
- **Stage 4:** D10 reuses `t<N>` after a crash between an approval and its `tool_call` (count `approval.call` too);
  `Locked` is transient inside a process that spawns children (flock is shared with a child until exec) — document in
  `Session::attach`/D8 and retry; tool calls must stay sequential (the mask pre-check assumes it).
- **Stage 5:** truncate long sandbox summaries in the status line; question flood (no dedup or limit per host); a stuck
  tty question blocks later ones.
- **Stage 6:** aarch64 `--all-targets` warnings in `tests/restrictions.rs`; the airgap bundle build.
- From stage 1, still open: `list_sessions` fails on one malformed log; attach does not check `seq`/`parent`; GpgHome's
  Drop should use `gpgconf --kill all`.
- The manual check list at the end of the stage-2 plan has not been run on a desktop.

## Reference sources

Clone read-only, outside the repository; none is a dependency.

| Source | Where | Use |
|---|---|---|
| factum-rs | `github.com/overcuriousity/factum-rs`, commit `c7a9d31`, BSD-3-Clause | Integrity code (stage 1) |
| Manifest | `github.com/overcuriousity/overcuriousity-dev-manifest`, tag `v2026.11.1` | Rules and templates |
| Codex | `github.com/openai/codex`, `codex-rs/linux-sandbox` | seccomp pattern, loopback relay (stage 2) |
| pi | `github.com/earendil-works/pi`, commit `ad335fe` | Loop, providers, compaction (stages 3, 4) |

## Facts about the development container

Checked 2026-11-12, stage 2.

- Runs as root; kernel 6.18.44; Landlock ABI 7; no x32 ABI; no IPv6; cgroup v1 only. User, mount, PID and network
  namespaces work. The unprivileged and cgroup v2 paths are tested only in CI.
- CI runner (ubuntu-latest): Landlock ABI 8; AppArmor restricts unprivileged user namespaces until
  `kernel.apparmor_restrict_unprivileged_userns=0`; cgroup v2 delegation works under `systemd-run --user --scope -p
  Delegate=yes` with the test binary run directly (not through cargo, which would stay a member of the scope).
- Rust 1.99.1 with both musl targets installs through rustup on first use (rust-toolchain.toml).
- Not preinstalled; installed in stage 2 like this: `cargo install --locked cargo-deny`; `pip install ziglang
  cargo-zigbuild`; `pip install shellcheck-py`. cargo-about is not installed.
- gpg 2.4.4 and python3 3.13 (`/usr/local/bin/python3`) are present.
- A long `CARGO_TARGET_DIR` breaks the proxy tests (Unix socket path limit); keep it short.
- The GitHub token cannot re-run a workflow job (403); push a commit instead.

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically.
- No extra guides or documents unless asked.
