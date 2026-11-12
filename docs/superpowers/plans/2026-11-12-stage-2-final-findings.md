# Final whole-branch review: findings to fix (one fix wave)

Branch range reviewed: 2475264..144ddc8. The reviewer's reproduction scripts lived in the stage-2 session's scratchpad and are gone; each item below says how it was reproduced.
Each item: what the reviewer found (verbatim or close), then the controller's ruling (binding).

## C1 (Critical) — a rename between calls moves harness files and --ro inputs out from under their mounts, at the full level, with no question

runner.rs:820 (`masks_changed` checks only kind, link and canonical form) and :898; view.rs:36-76 (nothing pins the
directories between a writable bind and a mount inside it). Renaming a mount point gives EBUSY, but renaming a directory
*above* one does not; the next call binds whatever now sits at the old path. Reproduced with built-ins only
(`find . -maxdepth 0 -exec /bin/sh -c '…' ;`), root and uid 65534:
- workdir = $HOME: `mv .config x`, recreate `.config/dfir-harness/allow.toml` (+ `.lock`) with `programs=["python3"]`
  → next call runs python3 without a question; persists into later sessions; a planted config.toml could set
  `sandbox.level="off"`.
- `--ro evidence/img` inside the workdir: `mv evidence moved`, recreate `evidence/img/disk.txt` = FORGED → next call's
  `cat` returns FORGED as the read-only input.
- renaming `~/.local` exposes earlier sessions' logs.
Ruling (F1): fix in both layers.
1. Worker, full level: for every mount planned inside a writable bind (workdir; tools dir in network calls), bind every
   directory between the writable bind and that mount onto itself (read-write as its parent, flags as planned), so a
   rename or rmdir of an ancestor inside the call fails with EBUSY. Test: inside one call, `mv` of an ancestor of a --ro
   path and of a masked path fails.
2. Runner, every level: in `new`, record (st_dev, st_ino) of each --ro path, each masked path, and each ancestor of them
   up to the enclosing bind root; before every call compare and, on any change, refuse the call with an `[tN error]`
   naming the path (the flat level cannot pin; this catches it between calls). Test: `mv` variants of the existing
   tests/runner.rs:643 test for a masked path and for a --ro path — the call after the rename refuses.
3. Read allow.toml through a directory descriptor (or a dev/ino-checked path) recorded at start, so a swapped
   directory is never read as the user's rules.

## I1 — a degraded network call can read --ro inputs under a read-only system path, unrecorded

flat.rs:103-122: `unexpressed()` counts an input as exposed only under a writable bind, but Landlock's read rule on
/opt (/usr, /etc) covers what lies under it. Reproduced with `--ro <sys>/evidence` + network `cat`: full level "No
such file"; DFH_TEST_DENY=userns prints the secret; missing silent. Breaks spec 5.3.
Ruling (F2): in a network call at the flat level, any input or output planned Empty that lies under any Landlock rule
is reachable: record a fixed phrase ("inputs hidden from network calls") in missing. Test it.

## I2 — a view path equal to a fixed mount target is silently covered

view.rs:59-75: the stable sort puts the fresh tmpfs over a bind at the same path. `cd /tmp` workdir: `cat note` fails;
`write` reports Created but the file does not exist. Same for --ro /tmp, /dev/shm, /dev, /proc, /.
Ruling (F3): `ToolRunner::new` refuses a workdir, --ro path, tools dir or outputs dir that equals or lies under /tmp,
/dev/shm, /dev, /proc, or equals / — one sentence naming the path. Test.

## I3 — program resolution by path

view.rs:89-99, runner.rs:349-378. (a) A name with a slash resolves to any host file (evidence, /proc/self/environ);
the harness hashes it before policy (breaks D18) and the hash is not raced against cancel. (b) Nothing is
canonicalised: a rule for `<work>/x -> /usr/bin/id` ran python3 after `ln -sf /usr/bin/python3 x`; the log's
program.path is the link (breaks D13).
Ruling (F4): canonicalise the resolved program; accept only a program that lies under an executable mount of the view
(the tools dir and system paths); otherwise an error result ("`<argv0>` is not a program the sandbox can run; …"
one sentence). The question, the stored rule and the log use the canonical path. Race the hash against cancel
(on cancel: aborted result). Tests for the link case and a slash path outside executable mounts.

## I4 — D11 warning meaningless when a delegated call group cannot be made; swap file

runner.rs:845 `note_missing_group` appends "cgroup limits" without regrading → level "full", summary "full", run-tool
prints "the call ran with the sandbox full, not full as the probe found." cgroup.rs:79 fails the group whenever
memory.swap.max is absent (cgroup.memory=noswap).
Ruling (F5): regrade the level when a phrase is added after the worker graded it (one shared function, not a second
copy of grade()); tolerate an absent memory.swap.max (ENOENT only) and record nothing extra. Tests.

## I5 — `ToolRunner::new` refuses to start when allow.toml or its lock is read-only

runner.rs:886 `private_file` opens existing files with write(true); a hardened 0400 allow.toml or a root-managed
config dir fails with EACCES.
Ruling (F6): create only when missing (create_new; AlreadyExists is fine); never open an existing file for writing in
`new`. Test with a 0400 allow.toml (as root, skip-by-name if the check cannot be meaningful as root — use uid 65534
via setpriv where needed, or assert on the open mode).

## Must-fix triage items (reviewer)

- F7: protocol.rs:162 and I4: `WorkerReport.error` is also set for a filter kill and for NoReport — fix the doc in both.
- F8 (with C1): `mounts::empty` skips a missing mask target silently — make a missing mask target a setup error in
  the worker (the runner guarantees it exists), so the runner pre-check is not the only guard.

## Minors to fix in this wave

- F9 (M1): agent working files are committed: `.superpowers/sdd/2026-11-12-stage-2-sandbox-policy/task-9-report.md`
  and `task-11-report.md`. Remove them from the index with `git rm --cached` (keep the files on disk); confirm
  `git ls-files .superpowers` is empty.
- F10 (M2): interface drift — I4 `Hashed` lines (`link`, `special`); I4/protocol `error` (F7); I6 `hidden` comment and
  runner.rs doc say "config and data dirs" but the code hides the sessions root; add the fixed `missing` phrase list
  to I4 (stage 5 needs it); add the `ended` header form to I6 or remove it (make it `error`).
- F11 (M5): add `log.seal_dir` and every `models.*.api_key_file` (and `models.*.file`) to `hidden` in
  `Config::runner_config`.
- F12 (M6): at the flat level without a cgroup, RLIMIT_NPROC is not set — record "process count limit" in missing
  (add to the fixed phrases).
- F13 (M7): a workdir inside a --ro path: refuse in `ToolRunner::new` with one sentence (the evidence would be
  writable).
- F14 (M8): show the R40 warning also when Landlock is missing altogether (any level other than full); fix the plan's
  manual check list to use a built-in (`ls`/`cat`) instead of `id` where the check expects no question
  (docs/superpowers/plans/2026-11-12-stage-2-sandbox-policy.md, `git add -f`).

## Not in this wave (controller handles or later stages)

M3 (image data inline in tool_result), M4 (HANDOFF), R28 tightening, and the "can wait" triage list.
