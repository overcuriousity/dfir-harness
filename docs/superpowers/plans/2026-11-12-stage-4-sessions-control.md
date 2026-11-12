# Stage 4: Sessions and Control Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A session can be resumed, branched and compacted; a running agent can be steered, queued and aborted;
and all of it can be driven by another program through `--mode rpc`.

**Architecture:** Everything lands in the agent actor of stage 3 as new commands on `AgentHandle`, plus one new
mode in the binary. Compaction and branching add entry types but never rewrite the log. The context builder gains
nothing new except the compaction request; its version stays 1.

**Tech Stack:** as stage 3.

**Spec:** `docs/superpowers/specs/2026-11-12-dfir-harness-design.md` (sections 4 CLI, 8.2, 10, 11, 13).
**Interfaces:** `docs/superpowers/plans/2026-11-12-interfaces.md`, sections I0 (D5, D8, D24, D25), I2, I3
(`resume`, `compaction`, `model_change`, `label`), I7, I9.

## Global Constraints

- The log is append-only. Branching, compaction and labels append; nothing hides or rewrites an earlier entry.
- Compaction numbers from the spec: trigger when the estimate exceeds the context window minus a reserve; the
  reserve is the smaller of 16384 and a quarter of the window; the recent part kept is the smaller of 20000 and
  30 percent of the window; the cut never falls on a tool result.
- A context-overflow error triggers exactly one compaction and one retry.
- Steering never skips the remaining tool calls of the current message.
- Abort drops the model stream and kills the worker's process tree.
- Where nobody can answer an approval: print and JSON deny; RPC forwards the question to the client.
- No `unsafe`; no `unwrap` or `expect` outside tests; tests use the fake server and real workers.
- Commit after every task.

## Review Focus

- A session is resumed while its first process still runs: "The session is open in another process.", exit 1,
  nothing appended. (Task 2)
- A session that died in the middle of a tool call is resumed: the call has no result; the next request carries a
  synthetic aborted result and the model continues. (Task 2)
- The part kept after compaction is by itself larger than the window (one giant tool result): the retry overflows
  again; the run ends with "The conversation does not fit the context window even after compaction.", it does not
  loop. (Task 4)
- A steering message arrives in the instant a run ends: it starts a new run; it is never dropped. (Task 5)
- `abort` while idle, an `approval_response` for an unknown id, a command with a missing field, a line that is not
  JSON: each gets an error response; the process keeps serving. (Task 8)
- The RPC client closes stdin during a run: the run is aborted, the session closed and sealed, exit code 0. (Task 8)

---

### Task 1: Check the interfaces against stage 3

**Files:**
- Modify: `docs/superpowers/plans/2026-11-12-interfaces.md`, this plan

- [ ] **Step 1: Compare** I5 and I7 with the code: `AgentHandle` (every method, including the ones that still
  return `NotYet`), `State`, `TreeNode`, `Event`, `RunOutcome`, `AgentConfig`, `SessionSource`, `build_request`,
  `BuildOptions`, `context_tokens`, `Rebuilder`, `Client::send`, `ProviderError::Overflow`, the test `Rig`.

Run: `cargo test --workspace 2>&1 | tail -3` — Expected: green.

- [ ] **Step 2: Correct and commit** as in stage 2, task 1.

---

### Task 2: Resume, and the `sessions` command

**Files:**
- Create: `crates/dfir-harness/src/commands/sessions.rs`
- Modify: `crates/dfh-agent/src/agent.rs`, `crates/dfir-harness/src/{cli,setup,main}.rs`
- Test: `crates/dfh-agent/tests/resume.rs`, `crates/dfir-harness/tests/resume.rs`

**Interfaces:**
- Consumes: `Session::attach`, `list_sessions`, `resolve_session`, `SessionSource::Attach`.
- Produces: `-c` (continue the newest session of this working directory), `-r ID` (resume that session), `-r`
  without an id (print the list of `sessions` and exit 1 with "Pass a session id to -r."; stage 5 replaces this
  with a picker in the TUI), `dfir-harness sessions`.

- [ ] **Step 1: Write the failing tests**

```rust
// agent
#[tokio::test] async fn attaching_appends_a_resume_entry_with_the_current_facts() {}
#[tokio::test] async fn a_resumed_session_continues_the_conversation() {
    // run "remember 42" (Text "ok"); shutdown; attach with script [Text("42")]; run "what was it?"
    // => the request body contains the first user message and the first answer before the new prompt
}
#[tokio::test] async fn tool_call_ids_continue_after_a_resume() {}                  // t1 before, t2 after
#[tokio::test] async fn a_tool_call_left_without_a_result_is_answered_as_aborted_after_resume() {
    // write by hand: session, message(user), message(assistant with call c1), tool_call t1 — no tool_result, no close.
    // attach, run "continue" => the request has a tool result for c1 with "Aborted before this call ran."
}
#[tokio::test] async fn thinking_from_before_the_resume_is_not_replayed() {}       // D24, Anthropic model
#[tokio::test] async fn resuming_with_another_model_records_it_in_the_resume_entry() {}
// binary
#[test] fn c_continues_the_newest_session_of_this_directory() {}
#[test] fn c_without_an_earlier_session_starts_a_new_one_and_says_so() {}          // stderr "No earlier session here; starting a new one."
#[test] fn r_with_an_id_resumes_that_session() {}
#[test] fn r_without_an_id_lists_the_sessions_and_exits_1() {}
#[test] fn a_session_of_another_directory_is_refused_with_its_directory() {
    // "The session belongs to /other/dir; start dfir-harness there."
}
#[test] fn resuming_a_session_that_is_open_elsewhere_is_refused() {                // hold the lock in the test process
}
#[test] fn sessions_lists_this_directory_newest_first() {
    // columns: short id (8), created (local time), entries, first prompt (60 characters); "No sessions for this directory." when empty
}
#[test] fn the_resumed_session_still_verifies() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** On attach the actor restores the tool-call and approval counters by counting
  entries, and `State` from the branch. `--ro`, `--profile`, `--network` and `--sandbox` on a resume are the new
  process's flags, recorded in the `resume` entry; they are not inherited from the first run.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat: resume sessions; sessions command"`

---

### Task 3: Branching, the tree and labels

**Files:**
- Create: `crates/dfh-agent/src/tree.rs`
- Modify: `crates/dfh-agent/src/agent.rs`
- Test: `crates/dfh-agent/tests/tree.rs`

**Interfaces:**
- Consumes: `Session::{set_leaf, branch, entries}`.
- Produces: `AgentHandle::{tree, branch, label}`, `TreeNode` (I7).

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn the_tree_lists_every_entry_with_its_parent_and_marks_the_current_branch() {}
#[tokio::test] async fn a_node_summary_is_the_first_80_characters_of_what_the_entry_says() {
    // user message: its text; assistant: its text or "→ exec cat note.txt"; tool_result: its header line;
    // compaction: "compaction: " + summary; others: the type name
}
#[tokio::test] async fn branching_to_an_earlier_message_continues_from_there() {
    // run A, run B; branch(to the assistant message of A); run C
    // => C's user message has that entry as parent; the request for C contains A and not B;
    //    log.jsonl still holds B, in file order before C
}
#[tokio::test] async fn after_branching_the_old_branch_is_off_branch_in_the_tree() {}
#[tokio::test] async fn branching_back_to_the_old_leaf_restores_it() {}
#[tokio::test] async fn branching_is_refused_while_a_run_is_in_progress() {}       // Err: "Wait for the run to finish or abort it first."
#[tokio::test] async fn branching_to_an_unknown_entry_is_refused() {}
#[tokio::test] async fn a_label_is_an_entry_and_shows_on_its_target() {}           // label{target, label "found it"}; tree node.label
#[tokio::test] async fn a_null_label_removes_the_label() {}
#[tokio::test] async fn a_branched_session_verifies_and_its_request_hashes_rebuild() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** `branch` accepts any entry id and calls `set_leaf`; the context builder already copes
  with a leaf that leaves tool calls unanswered. `label` entries are skipped by the builder. The newest `label`
  entry for a target wins.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): branching, tree and labels"`

---

### Task 4: Compaction

**Files:**
- Create: `crates/dfh-agent/src/compaction.rs`
- Modify: `crates/dfh-agent/src/{agent,context,rebuild}.rs`
- Test: unit tests in `compaction.rs`; `crates/dfh-agent/tests/compaction.rs`

**Interfaces:**
- Consumes: `context_tokens`, `build_request`, `Client`.
- Produces: `AgentHandle::compact`; `Event::{CompactionStart, CompactionEnd}`;

```rust
pub struct Budget { pub window: u64, pub reserve: u64, pub keep_recent: u64 }
pub fn budget(context_window: u64) -> Budget;
pub fn needs_compaction(tokens: u64, budget: &Budget) -> bool;                 // tokens > window - reserve
/// Index into `branch` of the first entry to keep, or None when nothing can be cut.
pub fn cut_point(branch: &[&Entry], budget: &Budget) -> Option<usize>;
pub fn summary_request(to_summarise: &[&Entry], previous_summary: Option<&str>, options: &BuildOptions) -> dfh_provider::Request;
```

- [ ] **Step 1: Write the failing unit tests**

```rust
#[test] fn the_budget_follows_the_spec() {
    assert_eq!(budget(65536), Budget { window: 65536, reserve: 16384, keep_recent: 19660 });   // 30% of 65536 = 19660
    assert_eq!(budget(200000), Budget { window: 200000, reserve: 16384, keep_recent: 20000 });
    assert_eq!(budget(8192), Budget { window: 8192, reserve: 2048, keep_recent: 2457 });
}
#[test] fn compaction_is_needed_above_the_window_minus_the_reserve() {
    let b = budget(65536); assert!(!needs_compaction(49152, &b)); assert!(needs_compaction(49153, &b));
}
#[test] fn the_cut_keeps_about_the_recent_budget_and_lands_on_a_message() {
    // 40 turns of ~1000 tokens each, window 65536 => the kept part is >= 19660 tokens and < 19660 + one turn;
    // branch[cut].ty == Message
}
#[test] fn the_cut_never_separates_a_tool_result_from_its_call() {
    // when the budget boundary falls on a tool_result or tool_call entry, the cut moves back to the assistant message that made the call
}
#[test] fn a_branch_that_is_all_recent_cannot_be_cut() {}                       // None
#[test] fn the_cut_never_reaches_before_the_previous_compaction() {}
#[test] fn the_summary_request_has_no_tools_and_one_user_message() {
    // system == SUMMARY_SYSTEM; tools empty; messages == [User(text)], where text contains the previous summary under
    // "Earlier summary:", each message as "USER: …", "ASSISTANT: …", "TOOL CALL exec: {…}", "TOOL RESULT [t3 exit=0 …]: …",
    // and ends with SUMMARY_INSTRUCTION
}
#[test] fn images_and_thinking_are_left_out_of_the_summary_request() {}        // an image becomes "[image]"
```

The two fixed texts (part of builder version 1):

```rust
pub const SUMMARY_SYSTEM: &str = "You summarise a working session so that it can continue with less context. \
You do not continue the session and you do not call tools.";
pub const SUMMARY_INSTRUCTION: &str = "Write the summary now. Keep: the user's goals and constraints; what was \
examined and where it is (full paths); every finding together with the tool result id it rests on, like [t12]; \
what failed and why; what is still open and the next step. Leave out pleasantries and anything already superseded. \
Answer with the summary only.";
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement the pure functions.** Token cost of an entry for `cut_point`: `estimate_tokens` over its
  message text or result text, plus 1200 per image.
- [ ] **Step 4: Write the failing agent tests**

```rust
#[tokio::test] async fn compaction_runs_before_a_request_that_would_exceed_the_budget() {
    // context_window 4096; fill the branch with runs until the estimate exceeds 3072; the next prompt's script starts with
    // Text("SUMMARY") => events CompactionStart, CompactionEnd{tokens_before > tokens_after};
    // entries gain model_request{purpose "compaction"}, compaction{summary "SUMMARY", first_kept, tokens_before}
    // the following turn's body starts with the summary message, then the kept messages
}
#[tokio::test] async fn an_overflow_error_compacts_once_and_retries_once() {
    // script: Raw 400 "prompt is too long", Text("SUMMARY"), Text("answer") => outcome Done; exactly one compaction entry
}
#[tokio::test] async fn a_second_overflow_after_compaction_ends_the_run_with_a_clear_message() {
    // script: 400 overflow, Text("SUMMARY"), 400 overflow => outcome Error; the assistant error text is
    // "The conversation does not fit the context window even after compaction."
}
#[tokio::test] async fn overflow_with_nothing_to_cut_ends_the_run_without_a_summary_request() {}
#[tokio::test] async fn compact_on_request_works_when_idle_and_is_refused_while_running() {}
#[tokio::test] async fn compact_with_nothing_to_cut_is_an_error_that_says_so() {}       // "Nothing to compact yet."
#[tokio::test] async fn a_failed_summary_request_leaves_the_log_without_a_compaction_entry() {}
#[tokio::test] async fn thinking_from_before_a_compaction_is_not_replayed() {}          // D24
#[tokio::test] async fn compaction_request_hashes_rebuild_in_verify() {}               // Rebuilder handles purpose "compaction"
#[tokio::test] async fn a_second_compaction_summarises_the_first_summary_too() {}
```

- [ ] **Step 5: Implement in the actor.** Before step 2 of a run (stage 3, task 9): if
  `needs_compaction(context_tokens(branch), budget)`, compact. On `ProviderError::Overflow`: if this run has not yet
  compacted for this request, compact and send again; otherwise end with the message above. The summary is the
  concatenated text blocks of the reply; an empty summary is a failure. `tokens_after` is `context_tokens` of the
  new branch.
- [ ] **Step 6: Run** `cargo test -p dfh-agent` — Expected: PASS.
- [ ] **Step 7: Commit** — `git commit -m "feat(agent): compaction, automatic and on overflow"`

---

### Task 5: Steering and follow-up

**Files:**
- Modify: `crates/dfh-agent/src/agent.rs`
- Test: `crates/dfh-agent/tests/queues.rs`

**Interfaces:**
- Produces: `AgentHandle::{steer, follow_up}`; `Event::Queue`; `prompt` while busy behaves as `follow_up`.

The loop of stage 3 gains two steps. After the tool calls of a message (step 6): take every queued steering
message, append each as a user `message`; if any was taken or the message had tool calls, go to the next turn.
When the run would end: if a follow-up is queued, take one, append it, start the next turn; otherwise end.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn a_steering_message_is_injected_after_the_current_tool_calls() {
    // script: ToolCalls[exec sleep 1, exec cat a], Text("ok"); steer("also check b") while t1 runs
    // => order of entries: …tool_result t1, tool_call t2, tool_result t2, message(user "also check b"), model_request…
    //    both tool calls ran
}
#[tokio::test] async fn a_steering_message_during_a_final_answer_starts_another_turn() {
    // Reply::Slow text; steer while it streams => after the assistant message, the user message is appended and a second request is made
}
#[tokio::test] async fn several_steering_messages_are_injected_together_in_order() {}
#[tokio::test] async fn steering_while_idle_starts_a_run() {}
#[tokio::test] async fn a_follow_up_runs_after_the_current_run_would_have_ended() {
    // one RunStart and one RunEnd; two user messages; the second request follows the first answer
}
#[tokio::test] async fn follow_ups_are_taken_one_at_a_time_in_order() {}
#[tokio::test] async fn a_prompt_while_busy_is_queued_as_a_follow_up() {}
#[tokio::test] async fn the_queue_event_reports_both_counts_on_every_change() {}     // Queue{steering 1, follow_ups 0} then {0, 0}
#[tokio::test] async fn a_steering_message_sent_as_the_run_ends_is_not_lost() {
    // 200 iterations: steer immediately after seeing the final MessageEnd; every message appears in the log exactly once
}
#[tokio::test] async fn the_idle_seal_is_made_once_after_the_queues_are_empty() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** The queues live in the actor; commands are processed between awaits of the run with
  `tokio::select!` over the command channel and the current operation, so a `steer` is accepted while a request or
  a tool is in flight.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): steering and follow-up queues"`

---

### Task 6: Abort

**Files:**
- Modify: `crates/dfh-agent/src/agent.rs`
- Test: `crates/dfh-agent/tests/abort.rs`

**Interfaces:**
- Consumes: the `CancellationToken` passed to `Client::send` and `ToolRunner::run`.
- Produces: `AgentHandle::abort`; `RunOutcome::Aborted`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn aborting_a_streaming_reply_logs_the_partial_message_as_aborted() {
    // Reply::Slow; abort after the first delta => message{stop "aborted", content [Text("Hel")]}; RunEnd{Aborted}
}
#[tokio::test] async fn aborting_a_running_tool_kills_its_process_tree() {
    // exec sh -c 'sleep 300 & sleep 300 & wait' (allowed by the rig's approver); abort after ToolStart
    // => tool_result{is_error true, text "[t1 aborted]"}; within 2 s no process with the marker argument is left
}
#[tokio::test] async fn the_remaining_tool_calls_of_the_message_do_not_run() {       // no tool_call entry for the second call
}
#[tokio::test] async fn the_next_request_answers_the_unrun_calls_as_aborted() {}
#[tokio::test] async fn aborting_during_a_retry_wait_ends_the_run_at_once() {}
#[tokio::test] async fn aborting_a_pending_approval_withdraws_the_question() {}       // ApprovalResolved{answer "withdrawn"}
#[tokio::test] async fn abort_clears_both_queues() {}                                 // Queue{0, 0}
#[tokio::test] async fn abort_while_idle_does_nothing_and_succeeds() {}
#[tokio::test] async fn a_new_prompt_after_an_abort_starts_a_normal_run() {}
#[tokio::test] async fn an_aborted_run_is_still_sealed_when_idle() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** One token per run, cancelled by `abort`; a fresh token for the next run.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): abort"`

---

### Task 7: Changing the model

**Files:**
- Modify: `crates/dfh-agent/src/agent.rs`
- Test: `crates/dfh-agent/tests/model.rs`

**Interfaces:**
- Produces: `AgentHandle::set_model`; `Event::ModelChanged`; the `model_change` entry (I3).

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn changing_the_model_appends_its_identity_and_uses_it_for_the_next_request() {
    // two FakeServers; set_model("second") => model_change{model{name "second", base_url of the second, …}};
    // the next run's request arrives at the second server
}
#[tokio::test] async fn an_unknown_model_name_is_refused_with_the_known_names() {}
#[tokio::test] async fn the_model_cannot_change_during_a_run() {}
#[tokio::test] async fn thinking_from_the_previous_model_is_not_replayed() {}        // D24
#[tokio::test] async fn a_model_without_image_input_gets_placeholders_for_earlier_images() {}
#[tokio::test] async fn request_hashes_after_a_model_change_rebuild_in_verify() {}
#[tokio::test] async fn the_context_window_of_the_new_model_decides_about_compaction() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** Build the new `Client` and its identity first (file hash, `server_info`); only then
  append `model_change` and swap.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): change the model inside a session"`

---

### Task 8: RPC mode

**Files:**
- Create: `crates/dfir-harness/src/modes/rpc.rs`
- Modify: `crates/dfir-harness/src/{cli,main}.rs`
- Test: `crates/dfir-harness/tests/rpc.rs`

**Interfaces:**
- Consumes: every `AgentHandle` method; `Event`.
- Produces: `--mode rpc`, the protocol of I9.

- [ ] **Step 1: Write the failing tests** (`tests/rpc.rs` has a small client: spawn the binary, write lines, read
  lines with a timeout, split responses from events)

```rust
#[test] fn every_response_carries_the_id_and_name_of_its_command() {
    // {"id":"7","type":"get_state"} => {"type":"response","id":"7","command":"get_state","success":true,"data":{…State…}}
}
#[test] fn prompt_answers_at_once_and_the_events_of_the_run_follow() {}
#[test] fn get_messages_returns_the_branch_with_entry_ids() {}
#[test] fn steer_and_follow_up_reach_the_running_agent() {}
#[test] fn abort_ends_the_run_with_outcome_aborted() {}
#[test] fn an_approval_is_forwarded_and_answered_by_the_client() {
    // exec python3 => event approval_request{question{id "a1", kind "exec", subject "python3", detail.argv}};
    // {"type":"approval_response","approval":"a1","answer":"once"} => the tool runs
}
#[test] fn an_approval_answer_with_a_note_denies_with_that_note() {}
#[test] fn set_model_compact_get_tree_branch_and_seal_work() {}
#[test] fn an_unknown_command_gets_an_error_response_and_the_process_keeps_serving() {
    // {"id":"1","type":"nope"} => success false, error "Unknown command `nope`."; a following get_state succeeds
}
#[test] fn a_line_that_is_not_json_gets_an_error_response_with_a_null_id() {}
#[test] fn a_missing_field_is_named() {}                                      // prompt without message => "`prompt` needs `message`."
#[test] fn an_approval_response_for_an_unknown_id_is_an_error() {}
#[test] fn events_and_responses_are_whole_lines_and_never_interleave() {}     // every line parses as JSON, under concurrent output
#[test] fn closing_stdin_aborts_closes_and_seals_and_exits_0() {}
#[test] fn rpc_mode_can_resume_a_session() {}                                 // -r ID --mode rpc
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** One task reads stdin lines and answers commands; one task forwards events; both write
  through one mutex-guarded stdout, one `write_all` per line. `interactive_approvals: true`. Nothing but protocol
  lines goes to stdout; the sandbox summary and warnings go to stderr.
- [ ] **Step 4: Run everything**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace && cargo deny check`
Expected: green.

- [ ] **Step 5: Try it by hand**

```bash
printf '%s\n' '{"id":"1","type":"get_state"}' | dfir-harness --mode rpc
```
Expected: one response line with the state, then exit 0.

- [ ] **Step 6: Commit and push** — `git commit -m "feat: RPC mode"`

---

## Done when

- All tests are green locally and in CI.
- A session can be resumed with `-c` and `-r`, branched, compacted, steered and aborted through RPC.
- Every session produced by these tests' scenarios verifies, with request hashes rebuilt.
- The interface file matches the code.
