# Handoff: dfir-harness, stage 3 to stage 4

Written 2026-11-13 at the end of the stage-3 session (branch `claude/admiring-clarke-h0t939`, not yet merged).

## State

- Stage 2's fix wave (F1-F14) got its scoped re-review at the start of this session: all fourteen addressed; one
  regression (the harness created a missing `log.seal_dir`) and five minors were fixed in task 0b together with the
  handoff's "first thing in stage 3" list.
- Stage 3 is complete: all 12 tasks of `plans/2026-11-12-stage-3-first-agent.md`, each with a task review and fix
  rounds, then a whole-branch review (0 Critical, 8 Important) and one fix wave (`c1e1595`..`b34f2b0`) whose scoped
  re-review found everything addressed. CHANGELOG has the stage-3 entry.
- CI: green through `572c399`; the fix wave's run was in progress at writing. Two CI flakes were found and fixed
  (`e3504b8` an unbiased select between the program hash and the cancel; `d302eef` a session lock shared with a child
  until its exec — `create`/`attach` now retry for up to 1 s, D8).
- Not done: plan task 12 step 5, a run against a real model endpoint (none reachable here). Neither wire format has
  met a real server; do that first when one is available.

## Open questions for the user (not decided)

From stages 1 and 2, unchanged: (a)-(h) of the previous handoff — `MANIFEST.sha256.asc` removal is only a WARN;
exporting an open session; (c) the session id in the `session` entry (decided 2026-11-13: record it, see stage 4); verify not checking `v`, unique ids, first entry;
(e) R28 built-ins with `network=true` run unasked; (f) listed hosts pass before resolving, CONNECT to any port;
(g) below the full level harness dirs inside the working directory are reachable (warned, R40); (h) degraded
Landlock limits the port only.

New in stage 3:
- (i) Decided 2026-11-13: `docs/superpowers/` stays in the tree until the first PoC release, which is cut on a proper
  main branch without it.
- (j) Print mode leaves stdout empty on an error or abort (the partial text is only in the log). Ruled so that a
  script never takes a partial answer as the answer.
- (k) A model behind a redirect now fails (redirects are never followed, so the key and body cannot leave for
  another host).

## Rulings made in stage 3 (each is the user's to overturn; cost if wrong)

| # | Ruling | Cost if wrong |
|---|---|---|
| S1 | Tool-call validation messages: "Argument `<loc>` must be a/an <type>.", "… must be one of: a, b.", nested "Missing required argument `edits[0].newText`."; coercion only where the schema type asks | message rewording |
| S2 | Known arguments listed alphabetically (no serde_json `preserve_order`, which would reorder every request body) | message order |
| S3 | `repair_json` keeps `\u` only before 4 hex digits (lowercase Windows paths) | none |
| S4 | A `null` optional argument counts as absent | none |
| S5 | Fake server: strict routing, `Sse` data-only frames, `Slow`/`Stall` semantics | none |
| S6 | Proxy-env test re-executes the test binary (no `set_var`, `unsafe` is forbidden) | indirect test |
| S7 | A stream cut after content (also mid tool call) is not retried and ends as an error | one more failed turn |
| S8 | The header wait allows `idle + body_len / 32 KiB/s`; body reads keep the plain idle timeout | slow servers detected later |
| S9 | No redirects; user name and password stripped from every logged or displayed URL | a redirecting server fails |
| S10 | An error `message` entry keeps the text and thinking that already arrived | none |
| S11 | Synthetic "Aborted before this call ran." also for complete calls in replies that ended error/aborted | none |
| S12 | Builder v1: repeated call ids renamed `<id>~2` in the request only; user images become the placeholder for text-only models; reported usage only in `context_tokens` | a builder rule each |
| S13 | Triage system prompt lists only `read` and `exec` | prompt differs from spec text by two lines |
| S14 | `model_request.model` is `ModelConfig.name` | none |
| S15 | `ToolStart` comes from a runner hook after the `tool_call` entry is synced, so after the approval events | the TUI shows the question before the start |
| S16 | `[profile.dev.package.sha2] opt-level = 3` (every start hashes the binary) | slightly longer first build |
| S17 | `inputs`: changed paths in listing order, at most 20; a failed hash writes an entry with `error`; unreadable entries and mount points below an input are warned about; the start hash is announced and cancellable | an I3 key |
| S18 | Refusals before a session exit 1; empty prompt and missing mode exit 2; a second signal while closing exits 130 at once (attach recovers the session) | an exit code |
| S19 | `verify` keeps its own exit code on a closed pipe; export and seal exit 0 there | none |
| S20 | Commit trailers of sub-agents name the model that wrote the commit | mixed trailer names |
| S21 | Key or model file replaced mid-session inside a view path: every later call is refused | restart after key rotation |

## First thing in stage 4

From the user (2026-11-13): record the session id in the `session` and `resume` entries (I3 format change; verify
checks it against the directory name).

From the final review's minors (`final-review.md` was a session file; the points are here):
- A golden test pinning the bytes (SHA-256 of `body_bytes`) of a small builder-1 request in both formats: today a
  reworded tool description passes every test and turns every older log into `FAIL request_mismatch`.
- Replace occurrences of the API key in server error bodies before they reach `Status.body`, the log and stderr.
- Record the model name the server reports (`served`) beside the configured one before the message form is frozen.
- A request of the current builder version that cannot be rebuilt should be a WARN, not a hidden NOTE.
- Escape C0/C1 control characters of model and server text written to a terminal (needed for the TUI anyway).
- After one thinking-binding 400, stop replaying thinking for the rest of the run.
- Keep only the model's own element of the `GET /models` answer in `session`/`resume`.
- Clip the raw argument text repeated in validation errors (~200 characters).
- Treat a clean end of stream before any event as a connection failure (retryable).
- I5: state that the text-tag fallback is Chat Completions only, and that `Assistant.model` is the configured id.

Deferred to stage 4 with its features: an overflow leaves no log record of why the run ended (compaction rewrites
the path); bound or coalesce `ToolOutput` events; `--mode json | head -1` and `warning:` tests; NaN/inf sampling
values refused in `load`; the redacted-thinking-of-another-model test (with `set_model`); abort tests that script
what their names claim; agent.rs is ~900 lines and grows; on resume `matches` compares against the resume point
(document in I3); verify's rebuild is quadratic in long sessions; the hash_tree link line ` -> ` is ambiguous; a
refused run-tool start leaves a session behind; the renamed-id collision with a real `c1~2`; `model_change` must
carry the prompt if a model change can change it. From stage 2, still for stage 4: D10 `t<N>` reuse after a crash
between an approval and its `tool_call`; tool calls must stay sequential.

Stage 5: blocking calls left on runtime threads (`Ids::next`, `blob_writer`, `call_group`, rules); a manual seal
pauses the run while gpg signs; status-line truncation; question flood and a stuck tty question.
Stage 6: aarch64 `--all-targets` warnings; the airgap bundle; the 64 GiB sparse file in the hash-cancel test on file
systems with a smaller maximum; the unreadable-entry test under CAP_DAC_OVERRIDE.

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

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically.
- No extra guides or documents unless asked.
