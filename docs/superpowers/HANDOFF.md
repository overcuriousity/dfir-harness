# Handoff: dfir-harness, stage 5 to stage 6

Written 2026-11-16 at the end of the stage-5 session (branch `claude/wonderful-carson-ban13j`, pushed, not merged;
no pull request is open).

## State

- Stage 5 is complete: the handoff's "first thing" list, the whole deferred backlog (two sub-agents in worktrees,
  merged), and all 9 tasks of `plans/2026-11-12-stage-5-tui.md`. Executed inline with TDD, then one whole-branch
  review by a fresh reviewer (0 Critical, 4 Important, 13 Minor) and one fix pass (`351afef`) for the four Important
  findings and seven Minor ones that were re-graded. CHANGELOG has the stage-5 entry; the interface file follows
  the code (I0 D10, I2, I3, I4, I5, I7, I8, I9).
- Locally: `cargo test --workspace --all-features` 1009 passed, clippy `-D warnings`, fmt and `cargo deny check`
  green. Check CI on the head commit before anything else.
- The interface was run on a real pty through `script(1)` (`tests/tui.rs`: quit, a prompt with an approval and a
  hostile escape sequence, a refused start). **Not done: the hand checks of plan task 9 in a real terminal by a
  person, and any run against a real model endpoint** (none reachable here). Do both first; neither wire format has
  met a real server.

## Open questions for the user (not decided)

From stages 1 to 4, unchanged: `MANIFEST.sha256.asc` removal is only a WARN; exporting an open session; verify not
checking `v`, unique ids, first entry; (e) R28 built-ins with `network=true` run unasked; (f) listed hosts pass
before resolving, CONNECT to any port; (g) below the full level harness dirs inside the working directory are
reachable (warned, R40); (h) degraded Landlock limits the port only; (l) `abort` while idle succeeds.

Decided in stage 5 by the user: (m) a failed compaction ends with `CompactionEnd{entry: null, error}`; the whole
backlog was in scope. Left to the implementer: `branch` writes no entry of its own (documented in I7).

New in stage 5:
- (n) A logged builder-1 request that actually contained a repeated-and-colliding call id (`c1`, `c1`, `c1~2`) now
  verifies as `request_mismatch`; the builder version was not raised. Raise it instead?
- (o) `list_sessions` leaves a session with an unreadable log out silently. Show a line for it?
- (p) Exec questions have no timeout (the spec times out connections only). In the interface a question waits
  until answered or the run is aborted.
- (q) `-r` without an id starts a new session and opens the picker over it, so an empty closed session is left
  behind when another one is resumed.

## Rulings made in stage 5 (each is the user's to overturn; cost if wrong)

| # | Ruling | Cost if wrong |
|---|---|---|
| R1 | The agent emits `MessageEnd` for user messages (after `RunStart` for the prompt that starts a run) | JSON and RPC clients see one more event per user message |
| R2 | `AgentHandle::replay()` gives a branch as events; `App::load` takes those, not `messages()` | an added I7 method |
| R3 | The actor answers state, messages, tree, seal, label and replay beside a run; `branch` is the one thing that runs; seals are serialised. No red test: there is no seam to make the log or gpg slow | a regression to inline awaiting would go unnoticed |
| R4 | A failed compaction inside a run keeps its `Warning` beside `CompactionEnd{error}`; the interface takes the text from the warning | none |
| R5 | An abort during a pre-emptive compaction logs no assistant message and no turn request; after an overflow the message has `stop: aborted` | a log shape |
| R6 | `on_event` takes the time; `Action` has `OpenTree` and `OpenResume`; the loop supplies picker rows | plan signatures differ |
| R7 | The output under a finished call is the result text the model got; of a running call only the last 64 KiB | the full stream is not scrollable in the interface (it is in the blob) |
| R8 | The loop tests are unit tests in `tui/run.rs` and use `target/debug/dfir-harness` beside the test binary as the worker | they need the binary built (`cargo test -p dfir-harness` builds it) |
| R9 | No kitty keyboard protocol: Shift+Enter works where the terminal reports it, Ctrl+J always | a newline key that some terminals do not send |
| R10 | No 100 ms tick while busy (nothing animates); a 1 s tick while a connection question counts down | the plan text differs |
| R11 | Status tests assert strings, not snapshots; `startup_items(state, hash_inputs)` reads `State.layers`; the degraded wording is `Applied::summary` | wording |
| R12 | Task 7 before task 4; tasks 4 and 8 and the pre-items had no separately watched red run | a test that cannot fail |
| R13 | A prompt argument without `-p` opens the interface and is sent as the first message | none |
| R14 | A question is allowed only when the last draw showed it with at least one detail row; deny and abort always work | a very small pane cannot allow |
| R15 | Closing is announced and can be given up by a second signal or Ctrl+C ("…is not closed; the next attach recovers it"); no test for the give-up path | an unclosed session after an impatient exit |
| R16 | The pre-items and the split of `agent.rs` are one commit (`4bddd8b`) | no per-item commit to bisect |

## First thing in stage 6

- The hand checks and a real endpoint (above).
- `/new` and `/resume` await the new start and the old close inline: with `--hash-inputs` the screen stands still
  for as long as the hash takes, and it cannot be given up. Run the switch beside the loop.
- gpg and the interface's terminal: `gpg.rs` passes `--no-tty` but leaves `GPG_TTY` and sets no pinentry mode. With
  a curses or tty pinentry a seal may draw on the interface's screen and compete for keys. Not tested; needs a
  key with a passphrase.
- Model change and branch are not "busy" in the interface, so Esc does not abort a model change that waits.

From the review's minors, not fixed:
- A replay that arrives late after `/tree` clears a prompt sent in between (narrow window).
- A paste goes to the main input while a dialog note or a picker filter has the keys.
- The panic hook is global: a panic in a spawned task restores the terminal while the loop draws on.
- State is re-read after every `MessageEnd` and `ToolEnd`; `tree_rows` is quadratic in the entries.
- `Ids::after` overflows on a tampered log that names `t18446744073709551615`.
- Without bracketed paste a multi-line paste arrives as keys and submits line by line.
- Tests missing: SIGTERM and panic restore on a pty; output volume through the loop; the give-up path of closing.

From the backlog agents, not done:
- A session taken by another process between the lock check in `source` and `Agent::start`'s attach is refused
  only after the probe and `GET /models`; closing it needs a lock-without-append in `dfh-session`.
- A sessions root under `/tmp` is refused only by `ToolRunner::new`, so a closed and sealed session is left.
- `Sink::push` writes each output chunk to the blob on the runtime thread; `Guarded::changed` stats before each
  call. Output beyond the 1 GiB cap is still forwarded as events.
- run-tool: a line being typed (not yet entered) when a question appears cannot be dropped without `tcflush`
  (`nix` feature `term`).

Stage 6 as before: aarch64 `--all-targets` warnings; the airgap bundle (`AIRGAP.md` is a stub); the 64 GiB sparse
file in the hash-cancel test; the unreadable-entry test under CAP_DAC_OVERRIDE. Tool calls must stay sequential.

## Reference sources

As before: factum-rs (`c7a9d31`), the manifest (`v2026.11.1`), Codex `linux-sandbox`, pi (`ad335fe`). Clone them
outside the repository.

## Facts about the development container

- `CARGO_TARGET_DIR` must not be under `/root` (mode 0700); `/home/user/t` worked. One build directory is about
  12 GB; three at once filled the session's disk allowance, so delete a sub-agent's directory when it is done.
- `cargo install --locked cargo-deny cargo-insta` takes about ten minutes.
- The manifest is not in the repository: `git clone --depth 1 --branch v2026.11.1
  https://github.com/overcuriousity/overcuriousity-dev-manifest` outside it.
- `cargo test --workspace --all-features --no-fail-fast` takes about five minutes with four cores.
- `script(1)` gives a pty without a size: `stty cols 100 rows 30` first, or nothing is drawn. ratatui sends only
  changed cells, so a test can wait for a word, not for a phrase.
- Do not `pkill -f` a pattern that the shell's own command line contains.
- The GitHub MCP tools read CI runs and job logs; check CI after each push.

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically.
- No extra guides or documents unless asked.
