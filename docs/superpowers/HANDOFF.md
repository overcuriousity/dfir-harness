# Handoff: dfir-harness, stage 4 to stage 5

Written 2026-11-16 at the end of the stage-4 session (branch `claude/ecstatic-wozniak-osdyy3`, pushed, not merged;
no pull request is open).

## State

- Stage 4 is complete: all 8 tasks of `plans/2026-11-12-stage-4-sessions-control.md` and the previous handoff's
  "first thing in stage 4" list. Executed inline (one session, TDD per task), then one whole-branch review by a
  fresh reviewer (0 Critical, 3 Important, 13 Minor) and one fix pass (`d85fc02`) for the three Important findings
  and one Minor that was re-graded. CHANGELOG has the stage-4 entry; the interface file follows the code (I3, I5,
  I7, I8, I9).
- CI: green on `d85fc02`, all nine jobs. Locally: `cargo test --workspace --all-features`, clippy `-D warnings`,
  fmt and `cargo deny check` green.
- Not done: a run against a real model endpoint (none reachable here). Neither wire format has met a real server.
  Do that first when one is available: the TUI is built on the same event stream.

## Open questions for the user (not decided)

From stages 1 and 2, unchanged: `MANIFEST.sha256.asc` removal is only a WARN; exporting an open session; verify not
checking `v`, unique ids, first entry; (e) R28 built-ins with `network=true` run unasked; (f) listed hosts pass
before resolving, CONNECT to any port; (g) below the full level harness dirs inside the working directory are
reachable (warned, R40); (h) degraded Landlock limits the port only.

Decided earlier, still in force: `docs/superpowers/` stays in the tree until the first PoC release, which is cut on
a proper main branch without it; print mode leaves stdout empty on an error or abort; redirects are never followed.

New in stage 4:
- (l) `abort` while idle succeeds (Task 6, I9); the plan's review-focus line asked for an error response.
- (m) A failed compaction has `CompactionStart` and no `CompactionEnd`. The reviewer would rather have an end event
  with an error field; stage 5's spinner has to end on the `Warning` or the reply until this is decided.

## Rulings made in stage 4 (each is the user's to overturn; cost if wrong)

| # | Ruling | Cost if wrong |
|---|---|---|
| T1 | `Session::create`/`attach` insert `session_id` themselves; a mismatch is FAIL `entry_session` in both verifiers; an entry without the key is not judged | an I3 key |
| T2 | A request of the current builder version that cannot be rebuilt is WARN `request_unrebuilt` | a level |
| T3 | `model_change` carries `{model, system_prompt, profile}`; `branch` appends one when the new branch's newest basis differs from what the process uses (before a model change or a resume) | I3 differs from the plan; a branch can write an entry and the leaf is then that entry |
| T4 | `summary_request` takes no `BuildOptions`; `compaction::plan(branch, window)` is the one function agent and `Rebuilder` share | a signature |
| T5 | The summary request clips each tool result to 2000 characters and names its id | the summary sees less |
| T6 | Every unresolved overflow is an assistant message with `stop: error` that says what can be done | wording |
| T7 | A message that arrives while idle starts a run at once, without a `Queue` event; `Queue` is emitted under the queue lock | event order |
| T8 | A run that ends `Error` or `Length` leaves the queues; what is queued starts the next run at once | with a dead server each queued message burns a retry cycle |
| T9 | An abort with a question open gives the runner's "[t1 denied] … withdrawn" result (`policy.by` `withdrawn`) | none |
| T10 | Queues, abort and `set_model` landed as one commit (`2021b56`): they share the actor loop | no per-task commit to bisect |
| T11 | No idle seal after `set_model`, `label` or the entry `branch` writes; manual `compact` does seal | unsealed entries until the next run or close |
| T12 | RPC: a `label` command beyond I9's table; `note` only with `deny`; an approval id must have been shown and not resolved; a prompt argument is a usage error; a closed stdout exits 1; `Warning` events are not repeated on stderr | protocol details |
| T13 | `sessions` has a header row; control characters in the first prompt are shown as `\xHH` | output format |
| T14 | `-r` compares the first entry's `workdir` with the working directory; an entry without one is not refused | a foreign log resumes anywhere |
| T15 | Provider: API-key redaction is a substring match before clipping; a stream that ends before any event is `Connect` (retried); `server_info` keeps the configured model's element, bare; the fake `/models` lists `fake` and `fake-model` | a key that JSON escapes differently is not matched |
| T16 | The binary's test harness lives in `crates/dfir-harness/tests/common/mod.rs` (modes, resume, rpc) | none |

## First thing in stage 5

Before the plan's task 1, in this order:
- Split `crates/dfh-agent/src/agent.rs` (about 1250 lines): the actor and handle, the run loop (`run`, `turns`,
  `reply`, `run_calls`), compaction and model change. No behaviour change; the suite is the check.
- `set_model` cannot be aborted: it hashes `models.<name>.file` and waits for `/models`; `abort` does nothing to it
  and `shutdown` waits for it.
- A `branch` that writes no entry is not durable: after a kill before the next append, a resume continues on the
  old leaf. Decide whether `branch` always writes an entry.
- The actor awaits `Seal`, `State`, `Tree`, `Branch` and `Label` inline, so a run is not polled meanwhile (the
  gpg case of the previous handoff is one instance). The TUI asks for state often.
- Question (m) above.

From the review's minors, not fixed:
- An abort during an overflow-triggered compaction ends as `Error` ("could not be compacted: it was aborted"), not
  `Aborted`; on the pre-emptive path a warning and an unsent turn `model_request` are logged. No test.
- A stdin line that is not UTF-8 ends the RPC server (exit 1) instead of getting an error response.
- `--mode rpc -r` without an id prints the session table on stdout (not a protocol line).
- RPC `prompt` accepts an empty `message`, and reports success when the agent has stopped.
- A refused resume probes the sandbox and sends `GET /models` before the lock is tried (nothing is appended).
- The compaction entry is parsed by two structs (`context.rs`, `compaction.rs`) with different required fields.
- `context_tokens` re-parses the branch on a runtime thread several times per turn.
- The finish reason in "the server ended the reply with `…`" (`openai.rs`) is neither redacted nor clipped.
- Tests missing: a label written during a run; verify after two compactions across a model change; abort during
  compaction.

Still open from the previous handoff's deferred list: bound or coalesce `ToolOutput` events (the TUI needs it);
`--mode json | head -1` and `warning:` tests; NaN/inf sampling values refused in `load`; the
redacted-thinking-of-another-model test; on resume `matches` compares against the resume point (document in I3);
verify's rebuild is quadratic in long sessions; the hash_tree link line ` -> ` is ambiguous; a refused run-tool start
leaves a session behind; the renamed-id collision with a real `c1~2`; D10 `t<N>` reuse after a crash between an
approval and its `tool_call`; `list_sessions` fails as a whole on one unreadable session (so do `sessions` and
`-c`). Tool calls must stay sequential.

Stage 5 as before: blocking calls left on runtime threads (`Ids::next`, `blob_writer`, `call_group`, rules);
status-line truncation; question flood and a stuck tty question. What stage 5 can build on: `term::line` and
`term::block` (the binary) escape control characters; `State` and `TreeNode` are `Serialize`; the events of I7 are
complete, RPC mode shows every one of them and is the quickest way to watch the stream by hand.
Stage 6: aarch64 `--all-targets` warnings; the airgap bundle (`AIRGAP.md` is a stub); the 64 GiB sparse file in the
hash-cancel test; the unreadable-entry test under CAP_DAC_OVERRIDE.

## Reference sources

As before: factum-rs (`c7a9d31`), the manifest (`v2026.11.1`), Codex `linux-sandbox`, pi (`ad335fe`). Clone them
outside the repository.

## Facts about the development container

As in stage 2, plus:
- `CARGO_TARGET_DIR` must not be under `/root` (mode 0700): the uid-65534 tests cannot reach the tools dir there.
  `/home/user/t` worked.
- `cargo install --locked cargo-deny` builds in about five minutes.
- The GitHub MCP tools read CI runs and job logs; check CI after each push — four stage-3 runs failed on a flake
  before anyone looked.

## Facts about the development container

As in stage 3 (`CARGO_TARGET_DIR` not under `/root`; `/home/user/t` worked; `cargo install --locked cargo-deny`
takes about five minutes), plus:
- The manifest is not in the repository: `git clone --depth 1 --branch v2026.11.1
  https://github.com/overcuriousity/overcuriousity-dev-manifest` outside it worked.
- `cargo test --workspace --all-features --no-fail-fast` takes about three minutes; without `--no-fail-fast` cargo
  stops at the first failing test binary and hides the rest.
- A second build directory per sub-agent (`/home/user/t2`) avoids the cargo lock; a worktree per sub-agent avoids
  the git index.
- The GitHub MCP tools read CI runs and job logs; check CI after each push.

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically.
- No extra guides or documents unless asked.
