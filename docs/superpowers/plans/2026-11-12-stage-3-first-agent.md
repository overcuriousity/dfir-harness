# Stage 3: First Agent Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `dfir-harness -p "…"` and `--mode json` run a complete agent turn loop against a Chat Completions or an
Anthropic Messages endpoint, with all four tools running through the stage 2 sandbox and every step in the log.

**Architecture:** `dfh-provider` holds the message types, the two streaming clients, tool-call tolerance and a
scripted fake server for tests. `dfh-agent` gains the context builder, the system prompt, and an actor that owns
the session and runs pi's loop one tool at a time, emitting events. The binary adds print and JSON modes.

**Tech Stack:** `tokio`, `reqwest` 0.13 with `rustls` and `ring`, `serde_json`; hand-written server-sent-event
parsing; no JSON Schema crate.

**Spec:** `docs/superpowers/specs/2026-11-12-dfir-harness-design.md` (sections 4, 7, 8.2, 9, 10, 11, 13).
**Interfaces:** `docs/superpowers/plans/2026-11-12-interfaces.md`, sections I0 (D14, D16, D17, D18, D22 to D25),
I2, I3, I5, I6, I7, I8.

## Global Constraints

- Exactly one place opens sockets in this stage: the model client. No telemetry, update check or catalog fetch.
- The model client ignores proxy environment variables; it uses a proxy only when `models.<name>.proxy` is set.
- Diagnostics never contain the API key; the `authorization` and `x-api-key` headers are never logged.
- Tools run one at a time, in the order of the message.
- An entry is written and synced before its effect is used; an event is emitted after its entry is durable.
- Limits from the spec: retry three attempts, backoff from 2 s, on connection errors, 408, 429 and 5xx, honouring
  `Retry-After`; token estimate characters / 3.5 plus 1200 per image; the system prompt under about 600 tokens.
- No `unsafe`; no `unwrap` or `expect` outside tests; test names read as sentences; tests run against the fake
  server on loopback and real workers, never mocks.
- Commit after every task.

## Reference sources

```bash
git clone https://github.com/earendil-works/pi /tmp/ref/pi && git -C /tmp/ref/pi checkout ad335fe
```

If that commit cannot be fetched, use the default branch and expect small differences. Files under `packages/`:
`agent/src/agent-loop.ts` (loop), `ai/src/api/openai-completions.ts`, `ai/src/api/anthropic-messages.ts`,
`ai/src/utils/{streaming-json,json-parse,validation,overflow,retry}.ts`, `coding-agent/src/core/system-prompt.ts`.
Read them for behaviour; this plan decides the shapes. Before task 6, load the `claude-api` skill if the session
has it: the Anthropic wire format in that task was checked against it on 2026-11-12.

## Review Focus

- The server closes the stream in the middle of a tool call's arguments: the call is not run with half its
  arguments; the turn ends as an error after the retries, and what arrived is in the log. (Tasks 5, 6, 7)
- A model emits a tool call for a tool that does not exist, or the same call id twice: each gets an error result
  naming the valid tools; the loop continues. (Task 9)
- The config names a model whose `base_url` is unreachable: one sentence naming the URL after the retries, exit
  code 1, and a closed, sealed session. (Tasks 7, 11)
- The API key file is unreadable, or `default_model` names no `[models.*]` table: refused at startup with the key's
  name, before a session is created. (Task 11)
- A prompt arrives on stdin together with `-p` and no argument (a pipe): it is read as the prompt; an empty prompt
  is refused. (Task 11)
- The model returns only thinking and no text or tool call: the run ends `Done`, print mode prints an empty line
  and exits 0, and the log holds the message. (Task 9)

---

### Task 1: Check the interfaces against stage 2

**Files:**
- Modify: `docs/superpowers/plans/2026-11-12-interfaces.md`, this plan

- [ ] **Step 1: Compare** I4 and I6 with the code: `ToolRunner::{new, run, reject, available}`, `ToolCall`,
  `ToolOutcome`, `RunnerConfig`, `SandboxSettings`, `Approver`, `Question`, `Answer`, `DenyAll`, `Profile`,
  `NetworkMode`, `SharedSession`, the `tool_call` and `tool_result` payloads, `ToolRequest::HashTree`,
  `BuiltinResult::Hashed`. If `reject` does not exist yet, it is added in task 9 of this plan; note that here.
  Checked 2026-11-12: `reject` exists (`runner.rs`), so task 9 adds nothing to `runner.rs`.

Run: `cargo test --workspace 2>&1 | tail -3` — Expected: green.

- [ ] **Step 2: Read *Proof results*** in the stage 2 plan. If `Applied.uid` is `RootNoCaps` or any `missing`
  phrase differs from I4, the system prompt's `sandbox:` line in task 8 shows `Applied::summary()` as it is; nothing
  else in this plan depends on the route taken.

- [ ] **Step 3: Correct and commit** as in stage 2, task 1.

---

### Task 2: Message types

**Files:**
- Create: `crates/dfh-provider/src/{error,types}.rs`
- Modify: `crates/dfh-provider/src/lib.rs`

**Interfaces:**
- Produces: `Block`, `Message`, `Usage`, `StopReason`, `Api`, `ModelConfig`, `ToolDef`, `Request`, `StreamEvent`,
  `ProviderError`, `estimate_tokens` (I5).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn an_assistant_message_has_its_pinned_form() {
    let m = Message::Assistant { content: vec![
            Block::Thinking { text: "hm".into(), signature: Some("sig".into()), redacted: None },
            Block::Text { text: "hi".into() },
            Block::ToolCall { id: "call_1".into(), name: "read".into(), arguments: json!({"path": "a"}), recovered: false }],
        model: "qwen3-coder".into(), usage: Usage { input: 10, output: 5, cache_read: 0, cache_write: 0, reported: true },
        stop: StopReason::ToolUse, error: None };
    assert_eq!(canonical(&m), r#"{"content":[{"signature":"sig","text":"hm","type":"thinking"},{"text":"hi","type":"text"},{"arguments":{"path":"a"},"id":"call_1","name":"read","type":"tool_call"}],"error":null,"model":"qwen3-coder","role":"assistant","stop":"toolUse","usage":{"cache_read":0,"cache_write":0,"input":10,"output":5,"reported":true}}"#);
    assert_eq!(serde_json::from_str::<Message>(&canonical(&m)).unwrap(), m);
}
#[test] fn a_user_message_and_a_tool_result_have_their_pinned_forms() {
    // {"content":[{"text":"q","type":"text"},{"data":"AAAA","mime":"image/png","type":"image"}],"role":"user"}
    // {"call_id":"call_1","content":[{"text":"[t1 ok]","type":"text"}],"is_error":false,"role":"tool_result","tool":"read"}
}
#[test] fn the_stop_reasons_are_spelled_as_in_the_spec() { /* "stop","length","toolUse","error","aborted" */ }
#[test] fn optional_block_fields_are_left_out_when_empty() {
    // Thinking without signature/redacted has only text and type; ToolCall with recovered false has no "recovered" key;
    // recovered true serialises "recovered":true
}
#[test] fn tokens_are_estimated_as_characters_over_3_5_plus_1200_per_image() {
    assert_eq!(estimate_tokens(7, 0), 2); assert_eq!(estimate_tokens(8, 0), 3); assert_eq!(estimate_tokens(0, 2), 2400);
}
```

`canonical` in tests is `serde_json::to_value` with keys sorted; copy the ten-line sorter into
`crates/dfh-provider/src/testkit.rs` rather than depending on `dfh-session`.

- [ ] **Step 2: Run** `cargo test -p dfh-provider` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** the types with the serde attributes of I5.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(provider): message types"`

---

### Task 3: Tool-call tolerance

**Files:**
- Create: `crates/dfh-provider/src/toolcall/{mod,repair,validate,text}.rs`

**Interfaces:**
- Produces: `repair_json`, `validate` (I5);
  `pub(crate) fn text_tool_calls(text: &str) -> Option<(String, Vec<(String, serde_json::Value)>)>` (the text with
  the calls removed, and the calls).

- [ ] **Step 1: Write the failing tests**

```rust
// repair
#[test] fn valid_json_is_returned_unchanged() {}
#[test] fn an_empty_argument_text_is_an_empty_object() { assert_eq!(repair_json("").unwrap(), json!({})); }
#[test] fn a_raw_newline_or_tab_inside_a_string_is_escaped() {
    assert_eq!(repair_json("{\"content\": \"a\nb\tc\"}").unwrap(), json!({"content": "a\nb\tc"}));
}
#[test] fn an_invalid_backslash_escape_keeps_its_backslash() {
    assert_eq!(repair_json(r#"{"path": "C:\Users\x"}"#).unwrap(), json!({"path": "C:\\Users\\x"}));
}
#[test] fn valid_escapes_are_left_alone() { /* \n \" \\ \u00e4 */ }
#[test] fn text_that_cannot_be_repaired_is_an_error_naming_the_position() {}       // `{"a": ` => Err containing "line 1"
// validate
fn schema() -> Value { json!({"type":"object","additionalProperties":false,"required":["path"],"properties":{
    "path":{"type":"string"},"offset":{"type":"integer"},"network":{"type":"boolean"},
    "argv":{"type":"array","items":{"type":"string"}},
    "edits":{"type":"array","items":{"type":"object","required":["oldText","newText"],"properties":{"oldText":{"type":"string"},"newText":{"type":"string"}}}}}}) }
#[test] fn conforming_arguments_pass_unchanged() {}
#[test] fn a_numeric_string_becomes_an_integer() { /* {"path":"a","offset":"10"} => offset 10 */ }
#[test] fn true_and_false_as_strings_become_booleans() {}
#[test] fn a_number_where_a_string_is_expected_becomes_a_string() {}
#[test] fn an_array_or_object_sent_as_a_json_string_is_parsed() { /* "argv":"[\"ls\",\"-l\"]" => ["ls","-l"] */ }
#[test] fn a_missing_required_argument_is_named() { assert_eq!(validate(&schema(), json!({})).unwrap_err(), "Missing required argument `path`."); }
#[test] fn an_unknown_argument_is_named_with_the_known_ones() {
    // {"path":"a","pth":1} => "Unknown argument `pth`. Known arguments: path, offset, network, argv, edits."
}
#[test] fn a_wrong_type_is_named_with_its_location() { /* edits[0].oldText = 1.5 … => "Argument `edits[0].newText` is missing." etc. */ }
#[test] fn arguments_that_are_not_an_object_are_refused() { /* Value::String("garbage") => "The arguments were not valid JSON: garbage" */ }
// text fallback
#[test] fn a_tool_call_tag_in_the_text_is_recovered() {
    let (rest, calls) = text_tool_calls("I'll look.\n<tool_call>{\"name\": \"read\", \"arguments\": {\"path\": \"a\"}}</tool_call>").unwrap();
    assert_eq!(rest, "I'll look.");
    assert_eq!(calls, vec![("read".to_string(), json!({"path": "a"}))]);
}
#[test] fn several_tags_give_several_calls_in_order() {}
#[test] fn a_tag_whose_content_cannot_be_repaired_is_left_in_the_text() {}        // None
#[test] fn text_without_a_tag_is_none() {}
#[test] fn other_text_formats_are_not_recognised() { /* ```json {"name":…} ```, <function=read>, [TOOL_CALLS] => None */ }
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** `repair_json`: try `serde_json::from_str`; on failure walk the text once, tracking
  whether the position is inside a string, replacing raw control characters by their escapes and doubling a
  backslash that is not followed by one of `" \ / b f n r t u`; parse again. `validate` supports `type`
  (`object`, `string`, `integer`, `number`, `boolean`, `array`), `properties`, `required`, `items`, `enum`,
  `additionalProperties: false` (D14).
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(provider): tool-call repair, validation with coercion, text fallback"`

---

### Task 4: The fake model server

**Files:**
- Create: `crates/dfh-provider/src/testkit.rs`
- Modify: `crates/dfh-provider/Cargo.toml` (`[dev-dependencies] dfh-provider = { path = ".", features = ["testkit"] }`)

**Interfaces:**
- Produces: `testkit::{FakeServer, Reply}` (I5).

- [ ] **Step 1: Write the failing tests** (they speak raw HTTP with `tokio::net::TcpStream`, since no client exists yet)

```rust
#[tokio::test] async fn a_text_reply_is_streamed_in_chat_completions_format() {
    // POST /chat/completions => 200, content-type text/event-stream; data lines carry choices[0].delta.content
    // pieces that concatenate to the text; then finish_reason "stop"; then a usage chunk; then "data: [DONE]"
}
#[tokio::test] async fn the_same_reply_on_messages_is_in_anthropic_format() {
    // event: message_start, content_block_start, content_block_delta (text_delta)…, content_block_stop,
    // message_delta (stop_reason "end_turn", usage.output_tokens), message_stop
}
#[tokio::test] async fn tool_calls_are_streamed_with_their_arguments_split_in_two() {}
#[tokio::test] async fn replies_are_served_in_script_order_and_requests_are_recorded() {}
#[tokio::test] async fn a_raw_reply_sends_its_status_headers_and_body() {}
#[tokio::test] async fn an_exhausted_script_answers_500_with_a_clear_body() {}      // "fake server: script exhausted"
#[tokio::test] async fn models_lists_the_fake_model() {}                             // GET /models => {"data":[{"id":"fake"}]}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement** on `tokio::net::TcpListener` bound to `127.0.0.1:0`: read the head and a
  `Content-Length` body, answer with `Connection: close`. `Reply::Text` and `Reply::ToolCalls` are rendered in the
  format the path implies; a text is split into three deltas. Tool-call ids are `call_1`, `call_2` … on
  `/chat/completions` and `toolu_1` … on `/messages`. Usage is always `input 100, output 20`. `FakeServer` stops on
  drop.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "test(provider): scripted fake model server"`

---

### Task 5: Chat Completions

**Files:**
- Create: `crates/dfh-provider/src/{client,sse,openai}.rs`
- Test: `crates/dfh-provider/tests/openai.rs`

**Interfaces:**
- Consumes: the types, `repair_json`, `text_tool_calls`, `FakeServer`.
- Produces: `Client::{new, body, send, server_info}`, `request_body`, `body_bytes` (I5) for `Api::Openai`;
  `pub(crate) struct SseParser` (`push(&[u8]) -> Vec<SseEvent { event: Option<String>, data: String }>`), reused
  by task 6.

- [ ] **Step 1: Write the failing tests**

```rust
// body (unit tests, no server)
#[test] fn the_request_body_has_its_pinned_form() {
    // system "S", one user text "q", tools [read], model {model:"m", max_tokens:8192, sampling:{temperature:0.2,seed:7}} =>
    // {"max_tokens":8192,"messages":[{"content":"S","role":"system"},{"content":"q","role":"user"}],"model":"m","seed":7,
    //  "stream":true,"stream_options":{"include_usage":true},"temperature":0.2,
    //  "tools":[{"function":{"description":"…","name":"read","parameters":{…}},"type":"function"}]}
}
#[test] fn without_tools_the_tools_key_is_absent() {}
#[test] fn an_assistant_tool_call_is_sent_with_its_arguments_as_a_json_string() {}
#[test] fn thinking_blocks_are_not_sent_back() {}
#[test] fn a_user_image_is_sent_as_a_data_url_part() {}        // {"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}
#[test] fn an_image_in_a_tool_result_follows_the_tool_messages_as_a_user_message() {
    // assistant with two calls; results r1 (text + image), r2 (text) =>
    // …, {"role":"tool","tool_call_id":"c1","content":"…"}, {"role":"tool","tool_call_id":"c2","content":"…"},
    //    {"role":"user","content":[{"type":"text","text":"Image returned by call c1:"},{"type":"image_url",…}]}
}
#[test] fn the_same_request_always_gives_the_same_bytes() {}   // body_bytes twice, equal

// stream (against FakeServer)
#[tokio::test] async fn a_text_reply_becomes_an_assistant_message_and_text_events() {
    // content [Text("Hello world")], stop Stop, usage {100, 20, reported true}, model "m"; events concatenate to the text
}
#[tokio::test] async fn tool_calls_are_assembled_from_their_fragments() {}             // stop ToolUse; arguments parsed
#[tokio::test] async fn reasoning_content_and_reasoning_both_become_thinking() {}      // Reply::Sse with each key
#[tokio::test] async fn missing_usage_is_estimated_and_marked_unreported() {}          // reported false, output = estimate of the text
#[tokio::test] async fn malformed_arguments_are_repaired() {}                          // raw newline inside a string
#[tokio::test] async fn arguments_beyond_repair_are_kept_as_raw_text() {}              // arguments == Value::String(raw)
#[tokio::test] async fn a_tool_call_tag_in_plain_text_is_recovered_when_no_structured_call_came() {
    // Block::ToolCall { id: "recovered_1", recovered: true, .. }; stop ToolUse; the tag is gone from the text block
}
#[tokio::test] async fn a_tag_is_not_recovered_when_a_structured_call_exists() {}
#[tokio::test] async fn finish_reason_length_is_stop_length() {}
#[tokio::test] async fn a_stream_that_ends_inside_a_tool_call_is_a_protocol_error() {
    // Reply::Sse without finish_reason and without [DONE] => Err(ProviderError::Protocol(_))
}
#[tokio::test] async fn an_error_object_inside_the_stream_is_a_status_error() {}       // data: {"error":{"message":"boom"}}
#[tokio::test] async fn the_api_key_is_sent_as_a_bearer_token_and_never_logged() {}    // requests() header check; tracing capture has no key
#[tokio::test] async fn proxy_variables_in_the_environment_are_ignored() {
    // HTTPS_PROXY/HTTP_PROXY/ALL_PROXY set to an unroutable address: the request still reaches the fake server
}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement**

- `Client::new`: `rustls::crypto::ring::default_provider().install_default()` once (ignore "already installed");
  `reqwest::Client::builder().no_proxy()`, then `.proxy(reqwest::Proxy::all(url))` only when `model.proxy` is set;
  connect timeout 30 s; no overall timeout (streams are long).
- `request_body` merges `sampling` into the top level last, so a user can override `max_tokens` but not `messages`,
  `model`, `stream` or `tools` (those four are written after the merge).
- `send`: `POST {base_url}/chat/completions`, `Authorization: Bearer <key>` when a key is set. Read with
  `response.chunk()`; each wait is wrapped in `tokio::time::timeout(idle_timeout_s)`; the whole read is raced
  against `cancel`.
- Stream mapping: `choices[0].delta.content` to text; `.reasoning_content` or `.reasoning` to thinking;
  `.tool_calls[]` accumulated by `index` (the first fragment carries `id` and `function.name`); `finish_reason`
  `stop` to `Stop`, `length` to `Length`, `tool_calls` or `function_call` to `ToolUse`; any tool call makes the
  stop `ToolUse` unless it is `Length`. `usage.prompt_tokens`, `completion_tokens`,
  `prompt_tokens_details.cached_tokens`.
- Retry and overflow arrive in task 7; here a non-2xx answer is `ProviderError::Status`.

- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(provider): Chat Completions with streaming"`

---

### Task 6: Anthropic Messages

**Files:**
- Create: `crates/dfh-provider/src/anthropic.rs`
- Test: `crates/dfh-provider/tests/anthropic.rs`

**Interfaces:**
- Produces: the same `Client` surface for `Api::Anthropic`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn the_request_body_has_its_pinned_form() {
    // {"max_tokens":8192,"messages":[{"content":[{"text":"q","type":"text"}],"role":"user"}],"model":"m","stream":true,
    //  "system":"S","tools":[{"description":"…","input_schema":{…},"name":"read"}]}
}
#[test] fn consecutive_tool_results_share_one_user_message() {
    // {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"…"}],"is_error":false},
    //                           {"type":"tool_result","tool_use_id":"toolu_2",…}]}
}
#[test] fn an_image_in_a_tool_result_stays_inside_the_tool_result() {
    // content: [{"type":"text",…},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]
}
#[test] fn a_signed_thinking_block_of_the_same_model_is_replayed_unchanged() {
    // {"type":"thinking","thinking":"hm","signature":"sig"} precedes the text of that assistant message
}
#[test] fn an_empty_thinking_text_with_a_signature_is_still_replayed() {}
#[test] fn thinking_without_a_signature_or_from_another_model_is_dropped() {}
#[test] fn a_redacted_thinking_block_is_replayed_as_redacted_thinking() {}     // {"type":"redacted_thinking","data":"…"}
#[test] fn the_sampling_table_can_set_thinking_and_output_config() {}          // sampling {thinking:{type:"adaptive"}} appears top level

#[tokio::test] async fn a_text_reply_becomes_an_assistant_message() {}         // stop Stop; usage input 100 output 20
#[tokio::test] async fn a_tool_use_block_is_assembled_from_input_json_deltas() {}
#[tokio::test] async fn thinking_and_signature_deltas_fill_a_thinking_block() {}
#[tokio::test] async fn cache_tokens_are_reported() {}                          // cache_read_input_tokens, cache_creation_input_tokens
#[tokio::test] async fn max_tokens_is_stop_length_and_refusal_is_an_error_with_its_category() {
    // stop_reason "refusal", stop_details {category:"cyber"} => stop Error, error Some("The model declined the request (cyber).")
}
#[tokio::test] async fn an_error_event_ends_the_stream_as_a_status_error() {}  // event: error {"type":"error","error":{"type":"overloaded_error",…}}
#[tokio::test] async fn the_required_headers_are_sent() {
    // x-api-key: <key>; anthropic-version: 2026-10-21; content-type: application/json; no authorization, no anthropic-beta
}
#[tokio::test] async fn a_stream_that_ends_before_message_stop_is_a_protocol_error() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement**

- `POST {base_url}/messages` (D23). Whether a thinking block is replayed is decided by the caller: the body
  builder sends every `Block::Thinking` it is given that has a signature or a redacted payload and whose message's
  `model` equals the request's model; `dfh-agent` removes the others beforehand (task 8, D24).
- Events: `message_start` (`message.usage.input_tokens`, `cache_read_input_tokens`,
  `cache_creation_input_tokens`), `content_block_start` (`text`, `thinking`, `redacted_thinking`, `tool_use`),
  `content_block_delta` (`text_delta`, `thinking_delta`, `signature_delta`, `input_json_delta`),
  `content_block_stop` (parse the accumulated tool input with `repair_json`), `message_delta` (`stop_reason`,
  `usage.output_tokens`), `message_stop`, `ping` (ignored), `error`. Unknown event and block types are ignored.
- `stop_reason`: `end_turn` and `stop_sequence` to `Stop`; `max_tokens` to `Length`; `tool_use` to `ToolUse`;
  `refusal` to `Error`; anything else to `Error` with the value in the message.
- `eager_input_streaming` is not set and no `fallbacks` are requested: `base_url` may be a compatible server that
  rejects unknown fields, and a silent change of model is not acceptable in a recorded session. Both can be set
  through the sampling table by a user who wants them, as far as they need no beta header.

- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(provider): Anthropic Messages with streaming"`

---

### Task 7: Retry, overflow, idle timeout, abort

**Files:**
- Create: `crates/dfh-provider/src/{retry,overflow}.rs`
- Modify: `crates/dfh-provider/src/client.rs`
- Test: `crates/dfh-provider/tests/resilience.rs`

**Interfaces:**
- Produces: `ProviderError::Overflow`; `StreamEvent::Retry`;
  `pub fn is_overflow(status: u16, body: &str) -> bool`;
  `pub fn is_thinking_binding_error(status: u16, body: &str) -> bool` (400 and the body contains
  "`signature` in `thinking` block"), used by the agent for D24.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn the_known_overflow_messages_are_recognised() {
    for body in ["prompt is too long: 213462 tokens > 200000 maximum", "This model's maximum context length is 8192 tokens",
                 "context_length_exceeded", "the request exceeds the available context size", "exceed_context_size_error",
                 "input is too long for requested model", "greater than the context length"] { assert!(is_overflow(400, body), "{body}"); }
    assert!(is_overflow(413, ""));
    assert!(!is_overflow(400, "invalid api key"));
    assert!(!is_overflow(500, "prompt is too long"));
}
#[tokio::test(start_paused = true)] async fn a_503_is_retried_after_2_then_4_seconds_and_then_succeeds() {
    // script: Raw 503, Raw 503, Text; events: Retry{attempt 1, delay_ms 2000}, Retry{attempt 2, delay_ms 4000}; result Ok
}
#[tokio::test(start_paused = true)] async fn three_failures_end_with_the_last_error() {}       // Err(Status{code:503,..}); 3 requests seen
#[tokio::test(start_paused = true)] async fn retry_after_is_honoured() {}                        // 429 with Retry-After: 7 => delay_ms 7000
#[tokio::test] async fn a_400_is_not_retried() {}                                                // 1 request seen
#[tokio::test] async fn a_refused_connection_is_retried_and_reported_as_connect() {}             // base_url on a closed port; message names the URL
#[tokio::test] async fn an_overflow_answer_is_an_overflow_error_and_not_retried() {}
#[tokio::test] async fn a_stalled_stream_times_out_after_the_idle_timeout_and_is_retried() {}    // Reply::Stall, idle_timeout_s 1
#[tokio::test] async fn cancelling_returns_the_partial_message_as_aborted() {
    // Reply::Slow: two deltas, then a long pause; cancel after the first event => Ok(Assistant{stop: Aborted, content [Text("Hel")]})
}
#[tokio::test] async fn cancelling_during_a_retry_wait_returns_at_once() {}
#[tokio::test] async fn a_stream_cut_after_content_arrived_is_not_retried() {
    // content was already emitted to on_event: Err(Protocol), 1 request seen (a retry would duplicate the deltas)
}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** Retryable: connection errors, idle timeout before the first content, 408, 429, 5xx.
  Delay `2 s * 2^(attempt-1)`, or `Retry-After` seconds when present (capped at 60 s). Three attempts in total.
  Compare overflow patterns case-insensitively; read pi's `overflow.ts` and add any pattern it has that the test
  list lacks.
- [ ] **Step 4: Run** `cargo test -p dfh-provider` — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(provider): retry, overflow detection, idle timeout and abort"`

---

### Task 8: Tools, system prompt and the context builder

**Files:**
- Create: `crates/dfh-agent/src/{tools,prompt,context}.rs`
- Modify: `crates/dfh-agent/src/entries.rs` (typed `session`/`resume`, `model_request`, `ModelIdentity`)

**Interfaces:**
- Consumes: `dfh_provider::{Message, Block, ToolDef, Request, ModelConfig, validate, estimate_tokens}`,
  `dfh_session::{Entry, EntryType}`, the `tool_call` and `tool_result` payloads.
- Produces: `CONTEXT_BUILDER_VERSION`, `tool_defs`, `system_prompt`, `PromptEnv`, `BuildOptions`, `build_request`
  (I7); `pub fn parse_tool_call(name: &str, arguments: Value, profile: Profile) -> Result<ToolCall, (&'static str, String)>`
  (validated and coerced, or the `policy.by` value and a message); `pub fn context_tokens(branch: &[&Entry]) -> u64`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn the_four_tools_have_the_parameters_of_the_spec() {
    let defs = tool_defs(Profile::Analysis);
    assert_eq!(defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["read", "write", "edit", "exec"]);
    assert_eq!(required(&defs[0]), ["path"]);            assert_eq!(properties(&defs[0]), ["path", "offset", "limit"]);
    assert_eq!(required(&defs[1]), ["path", "content"]);
    assert_eq!(required(&defs[2]), ["path", "edits"]);   // edits[]: required oldText, newText
    assert_eq!(required(&defs[3]), ["argv"]);            assert_eq!(properties(&defs[3]), ["argv", "network", "timeout"]);
}
#[test] fn triage_offers_only_read_and_exec() {}
#[test] fn the_system_prompt_is_the_text_of_the_spec_with_the_environment_filled_in() {
    // equals the block in spec section 10 with: working directory: /w ; read-only inputs: /e1, /e2 (or "none") ;
    // tools directory: /t ; sandbox: full   network: public   profile: analysis
}
#[test] fn the_system_prompt_stays_under_600_estimated_tokens() {}
#[test] fn a_context_file_is_appended_after_a_blank_line() {}
#[test] fn arguments_are_validated_and_coerced_into_a_tool_call() {
    // ("exec", {"argv":"[\"ls\"]","network":"true"}) => ToolCall::Exec { argv: ["ls"], network: true, timeout: None }
    // ("exec", {"argv":[]}) => Err(("invalid", "`argv` must name a program."))
    // ("bash", {…}) => Err(("unknown_tool", "No tool named `bash`. The tools are: read, write, edit, exec."))
    // ("write", …) under Triage => Err(("unknown_tool", …are: read, exec.))
}

// build_request: each test builds entries by hand
#[test] fn messages_follow_the_branch_from_root_to_leaf() {
    // session, message(user "q"), message(assistant with call c1), tool_call t1(provider_id c1), tool_result t1, message(assistant "done")
    // => [User, Assistant, ToolResult{call_id "c1", tool "read", content [Text("[t1 ok]\n…")], is_error false}, Assistant]
}
#[test] fn entries_off_the_branch_are_not_in_the_context() {}
#[test] fn an_image_result_is_passed_to_a_model_with_image_input() {}        // content [Text, Image]
#[test] fn for_a_model_without_image_input_an_image_becomes_a_one_line_placeholder() {
    // content [Text("[t1 ok]\n[image/png, 48213 bytes: this model does not accept images]")]
}
#[test] fn a_tool_call_without_a_result_gets_a_synthetic_aborted_result() {
    // assistant with calls c1, c2; only c1 has a result; then a user message
    // => ToolResult c1, ToolResult{c2, is_error true, content [Text("Aborted before this call ran.")]}, User
}
#[test] fn the_context_starts_after_the_newest_compaction() {
    // …, compaction{summary "S", first_kept: id of entry k}, … => [User("Summary of the earlier conversation:\nS"), entries from k on, then those after the compaction]
}
#[test] fn thinking_is_kept_only_after_the_newest_compaction_resume_or_model_change() {
    // assistant A1 (thinking, signature) ; resume ; assistant A2 (thinking, signature) => A1 without its Thinking block, A2 with it
}
#[test] fn thinking_is_removed_everywhere_when_replay_is_off() {}
#[test] fn thinking_is_removed_for_a_chat_completions_model() {}
#[test] fn the_builder_is_deterministic() {}                                  // two calls, equal Requests
#[test] fn context_tokens_are_the_last_usage_plus_an_estimate_of_what_follows() {
    // last assistant usage input 1000 + output 200, then a tool result of 700 characters and one image => 1200 + 200 + 1200
}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** Tool descriptions are the four lines of the system prompt's `<tools>` block.
  `timeout` is an integer of seconds. `build_request` never reads anything but its arguments: no clock, no
  environment. The summary message and the placeholder texts above are part of builder version 1; changing any of
  them means raising `CONTEXT_BUILDER_VERSION`.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): tool definitions, system prompt and context builder"`

---

### Task 9: The agent and its loop

**Files:**
- Create: `crates/dfh-agent/src/{agent,events,facts}.rs`
- Modify: `crates/dfh-agent/Cargo.toml`
  (dev: `dfh-provider` with `testkit`)
- Test: `crates/dfh-agent/tests/loop.rs`, `crates/dfh-agent/tests/common/mod.rs`

**Interfaces:**
- Consumes: `Client`, `ToolRunner`, `build_request`, `parse_tool_call`, `Session`.
- Produces: `AgentConfig`, `Agent::start`, `SessionSource`, `AgentHandle::{prompt, answer, state, messages, seal,
  shutdown}`, `State`, `Event`, `RunOutcome`, `DeltaKind` (I7). `steer`, `follow_up`, `abort`, `compact`,
  `set_model`, `tree`, `branch`, `label` exist and return `AgentError::NotYet("stage 4")`.
  `tests/common`: `pub struct Rig` (temporary config, data and working directories, a `FakeServer`, an
  `AgentHandle`, the event receiver) with `Rig::new(script).await`, `rig.run(prompt).await -> Vec<Event>` (collects
  until `RunEnd`), `rig.entries()`.

`ToolRunner::reject` exists since stage 2 (I6). `Agent::start` probes once with `ToolRunner::probe` before it
creates the session, writes the result into the `session` entry's `sandbox.available` and passes it on as
`RunnerConfig.probed`.

The actor is one task that owns the session (behind `SharedSession`), the runner and the client, and receives
commands on an unbounded channel. One run:

1. Append the user `message`. Emit `RunStart`.
2. Emit `TurnStart`. Build the request (`build_request`, then `request_body`, `body_bytes`); append
   `model_request` with the SHA-256 of the bytes; send; forward `StreamEvent`s as `MessageDelta` and `Retry`.
3. `Err(Overflow)`: stage 4 compacts; here it ends the run as `Error`. `Err` whose body satisfies
   `is_thinking_binding_error`: once per request, rebuild with `replay_thinking: false` and send again (a second
   `model_request` entry with `thinking_replayed: false`). Any other `Err`: append an assistant `message` with
   `stop: Error` and the error text; end the run as `Error`.
4. Append the assistant `message`; emit `MessageEnd`. `stop: Aborted` ends the run as `Aborted`.
5. `stop: Length`: `reject` every tool call with `by: "length"` and
   `"The reply was cut off at the output limit before this call was complete. Issue it again."`. With no tool
   call, end the run as `Length`.
6. Otherwise, for each tool call in order: `parse_tool_call`; on error `reject`; else emit `ToolStart`, `run`
   (forwarding output as `ToolOutput`), emit `ToolEnd`. A call id already answered in this message is rejected
   with `by: "invalid"`.
7. Emit `TurnEnd`. If the message had tool calls, go to 2. Otherwise end the run as `Done`.
8. At the end of a run: with `seal_on_idle`, seal with reason `idle` on a blocking thread through
   `dfh_session::seal(dir, …)` (D26), emit `Sealed`, or `Warning` with the outcome's warning; emit `RunEnd`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn a_prompt_with_a_text_answer_is_one_turn() {
    let mut rig = Rig::new(vec![Reply::Text("hello".into())]).await;
    let events = rig.run("hi").await;
    assert_eq!(kinds(&events), ["run_start", "turn_start", "message_start", "message_delta", "message_delta", "message_delta",
                                "message_end", "turn_end", "sealed", "run_end"]);
    assert_eq!(types(&rig.entries()), ["session", "message", "model_request", "message"]);
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
}
#[tokio::test] async fn a_tool_call_runs_in_the_sandbox_and_its_result_goes_back_to_the_model() {
    // script: ToolCalls[("exec", r#"{"argv":["cat","note.txt"]}"#)], Text("it says hello")
    // entries: session, message, model_request, message, tool_call, tool_result, model_request, message
    // the second request body's last message is the tool result and contains "[t1 exit=0" and "hello"
}
#[tokio::test] async fn the_logged_hash_is_the_hash_of_the_bytes_the_server_received() {
    // sha256(body_bytes(server.requests()[0])) == model_request.body_sha256
}
#[tokio::test] async fn two_tool_calls_in_one_message_run_in_order_one_at_a_time() {}   // ToolStart t1, ToolEnd t1, ToolStart t2, ToolEnd t2
#[tokio::test] async fn invalid_arguments_become_an_error_result_and_the_loop_continues() {
    // ("read", "{}") => tool_call{policy.by "invalid"}, tool_result{is_error true, text "[t1 error]\nMissing required argument `path`."}
}
#[tokio::test] async fn an_unknown_tool_gets_an_error_result_naming_the_tools() {}
#[tokio::test] async fn a_duplicate_call_id_is_answered_once_and_rejected_once() {}
#[tokio::test] async fn a_reply_cut_off_at_the_limit_fails_its_tool_calls_and_asks_again() {
    // Reply::Sse with a tool call and finish_reason "length"; then Text("ok") => tool_result text contains "Issue it again."; outcome Done
}
#[tokio::test] async fn a_reply_cut_off_without_tool_calls_ends_the_run_as_length() {}
#[tokio::test] async fn a_reply_with_only_thinking_ends_the_run_as_done() {}
#[tokio::test] async fn a_server_error_after_retries_ends_the_run_as_error_and_is_logged() {
    // last entry: message{role assistant, stop "error", error "…503…"}; events contain two Retry
}
#[tokio::test] async fn an_event_is_emitted_only_after_its_entry_is_on_disk() {
    // on every MessageEnd{entry} and ToolEnd{call}: read_entries(dir) already contains that entry / that tool_result
}
#[tokio::test] async fn the_session_entry_records_the_facts_of_the_spec() {
    // harness.version, harness.binary_sha256 (64 hex), host, user, workdir, ro_paths, profile "analysis",
    // sandbox.requested "auto", sandbox.available.level, network "public", model{name, api, base_url, model, max_tokens,
    // sampling, images, context_window, file_sha256 null, verified false, server {"data":[{"id":"fake"}]}}, system_prompt, builder 1
}
#[tokio::test] async fn a_model_file_is_hashed_into_the_identity() {}               // file_sha256 = sha256 of the file; verified true
#[tokio::test] async fn an_idle_seal_follows_each_run_and_seal_close_suppresses_it() {}
#[tokio::test] async fn shutdown_appends_close_and_seals() {}                       // last entry close; a seal with reason "close"
#[tokio::test] async fn approvals_are_denied_without_events_when_not_interactive() {}   // python3 => "[t1 denied]"; no approval_request event
#[tokio::test] async fn an_interactive_approval_is_requested_and_answered() {
    // interactive_approvals true: ApprovalRequest arrives; handle.answer(id, Answer::Once); ApprovalResolved; the call runs
}
#[tokio::test] async fn a_thinking_binding_error_is_retried_once_without_thinking() {
    // Anthropic model; history with a signed thinking block; script: Raw 400 {"error":{"message":"messages.1.content.0: Invalid `signature` in `thinking` block. …"}}, Text("ok")
    // => two model_request entries (thinking_replayed true, then false); a Warning event; outcome Done
}
#[tokio::test] async fn the_same_loop_works_against_the_anthropic_format() {}       // the tool-call test with api "anthropic"
#[tokio::test] async fn state_reports_model_context_use_and_seal_position() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement** `facts.rs` (host name from `/proc/sys/kernel/hostname`, user from `$USER` or the uid,
  SHA-256 of `/proc/self/exe` and of the model file on a blocking thread, `Client::server_info`), then `events.rs`,
  then `agent.rs` as described. `interactive_approvals` selects between `DenyAll` and an approver that emits
  `ApprovalRequest` and resolves on `AgentHandle::answer`.
- [ ] **Step 4: Run** `cargo test -p dfh-agent` — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): the agent actor and its turn loop"`

---

### Task 10: Hashing the inputs

**Files:**
- Create: `crates/dfh-agent/src/inputs.rs`
- Test: `crates/dfh-agent/tests/inputs.rs`

**Interfaces:**
- Consumes: `ToolRequest::HashTree`, `BuiltinResult::Hashed`, `Session::put_blob`.
- Produces: with `hash_inputs`, an `inputs` entry (`phase: "start"`) before the first run and one
  (`phase: "close"`, `matches`, `changed`) at shutdown (I3).

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn the_inputs_are_listed_and_hashed_at_start() {
    // ro dir with a (5 bytes) and sub/b (0 bytes) => inputs{phase start, files 2, bytes 5, listing: BlobRef};
    // the blob's lines are "<sha256>  5  <ro>/a" and "<sha256 of empty>  0  <ro>/sub/b"
}
#[tokio::test] async fn unchanged_inputs_match_at_close() {}                 // inputs{phase close, matches true, changed []}
#[tokio::test] async fn a_changed_input_is_named_at_close() {
    // the test rewrites <ro>/a between start and shutdown => matches false, changed ["<ro>/a"]; a Warning event names the count
}
#[tokio::test] async fn without_the_flag_no_inputs_entry_is_written() {}
#[tokio::test] async fn with_the_sandbox_off_a_warning_says_hashing_is_the_only_detection() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** The hash runs as a worker call that is not a model tool call: it takes no `t<N>` id and
  writes no `tool_call` entry. `changed` holds at most 20 paths. The timeout is `max_timeout_s`.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(agent): optional hashing of read-only inputs at start and close"`

---

### Task 11: Print mode, JSON mode and the command line

**Files:**
- Create: `crates/dfir-harness/src/modes/{mod,print,json}.rs`, `crates/dfir-harness/src/setup.rs`
- Modify: `crates/dfir-harness/src/{main,cli,config}.rs`, `crates/dfir-harness/Cargo.toml`
  (dev: `dfh-provider` with `testkit`)
- Test: `crates/dfir-harness/tests/modes.rs`

**Interfaces:**
- Consumes: `Agent::start`, `AgentHandle`, `Event`, `Config`.
- Produces: `setup::agent_config(config: &Config, cli: &Cli, env) -> Result<AgentConfig, CliError>`;
  `dfir-harness [PROMPT] -p`, `--mode json`, `--ro`, `--profile`, `--model`, `--network`, `--sandbox`,
  `--hash-inputs`, `--context`.

- [ ] **Step 1: Write the failing tests** (the binary against a `FakeServer`; config written to a temporary
  `XDG_CONFIG_HOME` with `base_url` = the server's URL)

```rust
#[test] fn print_mode_writes_the_final_text_and_exits_0() {}              // stdout == "hello\n"; stderr has "sandbox: " and "session: "
#[test] fn print_mode_with_a_tool_call_prints_only_the_final_text() {}
#[test] fn print_mode_exits_1_when_the_run_ends_in_an_error() {}          // Raw 500 x3; stderr one sentence
#[test] fn print_mode_exits_1_on_length() {}
#[test] fn print_mode_reads_the_prompt_from_stdin_when_no_argument_is_given() {}
#[test] fn an_empty_prompt_is_refused() {}                                // exit 2 or 1 with "No prompt given."
#[test] fn json_mode_prints_the_session_header_then_one_event_per_line() {
    // line 1: {"type":"session","id":…,"dir":…,"model":"local","sandbox":…,"network":"public","profile":"analysis"}
    // every further line parses as JSON with a "type"; the last is {"type":"run_end","outcome":"done"}
}
#[test] fn the_flags_override_the_config() {                               // --network off --profile triage --sandbox off => header and session entry
}
#[test] fn model_selects_a_named_model_and_an_unknown_name_lists_the_known_ones() {}
#[test] fn a_missing_default_model_is_refused_before_a_session_is_created() {
    // config without [models.*]: exit 1, "config.toml names no model; add a [models.<name>] table and default_model."; no session directory
}
#[test] fn an_unreadable_api_key_file_is_refused_with_the_key_name() {}
#[test] fn the_context_file_and_the_config_agents_md_are_appended_to_the_system_prompt() {
    // <config dir>/AGENTS.md is used; --context FILE replaces it; an AGENTS.md in the working directory is never read
}
#[test] fn ro_paths_are_canonical_in_the_session_entry_and_a_missing_one_is_refused() {}
#[test] fn the_session_of_a_print_run_verifies() {}                       // dfir-harness verify <dir> => exit 0
#[test] fn without_p_or_mode_the_binary_says_the_tui_arrives_in_stage_5() {}
#[test] fn sigint_closes_and_seals_the_session_before_exiting_130() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** Print: collect the text blocks of the last assistant `MessageEnd`; print them at
  `RunEnd`; exit 0 only for `Done`. Both modes print the sandbox summary and the session directory on stderr at
  start, and `Warning` events on stderr. Both use `interactive_approvals: false`. On `SIGINT` or `SIGTERM`
  (`tokio::signal`): `shutdown`, exit 130. `main` builds a multi-thread runtime only after the worker check.
- [ ] **Step 4: Run** `cargo test -p dfir-harness` — Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat: print and JSON modes"`

---

### Task 12: Rebuilding request hashes in `verify`

**Files:**
- Create: `crates/dfh-agent/src/rebuild.rs`
- Modify: `crates/dfir-harness/src/commands/verify.rs`
- Test: `crates/dfh-agent/tests/rebuild.rs`, `crates/dfir-harness/tests/modes.rs`

**Interfaces:**
- Consumes: `dfh_session::RequestRebuilder`, `build_request`, `request_body`, `body_bytes`.
- Produces: `Rebuilder` (I7), passed by the `verify` command as `VerifyOptions.rebuilder`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn every_request_of_a_real_session_rebuilds_to_its_logged_hash() {
    // run the tool-call scenario of task 9, then for each model_request index i:
    // Rebuilder.rebuild(&entries, i) == Some(hash in the entry)
}
#[tokio::test] async fn a_changed_message_no_longer_rebuilds() {}        // edit one user text in memory => rebuild != logged
#[test] fn a_request_of_another_builder_version_is_not_rebuilt() {}      // builder 2 => None
#[test] fn verify_reports_request_mismatch_for_a_log_whose_message_was_edited_and_resealed() {
    // CLI: edit a message line, delete the seals, seal again => verify exit 1 with "FAIL request_mismatch"
}
```

- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** For the request at `index`: the branch is the path from the request's `parent` to the
  root within `entries[..index]`; the system prompt, profile and model identity come from the newest `session`,
  `resume` or `model_change` entry on that path; `replay_thinking` from the entry's `thinking_replayed`; a
  `ModelConfig` is filled from the identity (no key, no client). `purpose: "compaction"` returns `None` until
  stage 4 adds it.
- [ ] **Step 4: Run everything**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace && cargo deny check`
Expected: green.

- [ ] **Step 5: Try it by hand** against a real endpoint if one is reachable; otherwise say so in the commit body.

```bash
mkdir -p /tmp/w && cd /tmp/w && echo "the key is 42" > note.txt
dfir-harness -p "Read note.txt and tell me the key. Cite the tool result."
dfir-harness verify "$(ls -d ~/.local/share/dfir-harness/sessions/*/* | tail -1)" --verbose
```
Expected: an answer naming 42 and citing `[t1]`; `RESULT OK` or `RESULT WARN` (unsigned seal).

- [ ] **Step 6: Commit and push** — `git commit -m "feat: verify rebuilds model request hashes"`

---

## Done when

- All tests are green locally and in CI.
- Print and JSON modes complete a run with tool calls against the fake server in both wire formats.
- `verify` on a session written by the agent reports no failure and rebuilds every request hash.
- The interface file matches the code.
