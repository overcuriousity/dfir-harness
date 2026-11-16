#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::{Rig, kinds, model, types};
use dfh_agent::{Agent, SessionSource};
use dfh_agent::{Answer, Event, RunOutcome};
use dfh_provider::testkit::FakeServer;
use dfh_provider::testkit::Reply;
use dfh_provider::{Api, body_bytes};
use dfh_sandbox::LevelRequest;
use dfh_session::EntryType;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn calls(list: &[(&str, &str)]) -> Reply {
    Reply::ToolCalls(list.iter().map(|(name, args)| (name.to_string(), args.to_string())).collect())
}

/// One Chat Completions chunk with `delta` and `finish_reason`.
fn chunk(delta: Value, finish: Option<&str>) -> String {
    json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}).to_string()
}

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

fn of_type(rig: &Rig, ty: EntryType) -> Vec<Value> {
    rig.entries().into_iter().filter(|entry| entry.ty == ty).map(|entry| entry.data).collect()
}

fn tool_ends(events: &[Event]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::ToolEnd { call, text, .. } => Some((call.clone(), text.clone())),
            _ => None,
        })
        .collect()
}

fn outcome(events: &[Event]) -> RunOutcome {
    match events.last() {
        Some(Event::RunEnd { outcome }) => *outcome,
        other => panic!("the last event is not RunEnd: {other:?}"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prompt_with_a_text_answer_is_one_turn() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    let events = rig.run("hi").await;
    assert_eq!(
        kinds(&events),
        [
            "run_start",
            "message_end",
            "turn_start",
            "message_start",
            "message_delta",
            "message_delta",
            "message_delta",
            "message_end",
            "turn_end",
            "sealed",
            "run_end"
        ]
    );
    assert_eq!(types(&rig.entries()), ["session", "message", "model_request", "message"]);
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
    let messages = of_type(&rig, EntryType::Message);
    assert_eq!(messages[0], json!({"role": "user", "content": [{"type": "text", "text": "hi"}]}));
    assert_eq!(messages[1]["content"], json!([{"type": "text", "text": "hello"}]));
    assert_eq!(messages[1]["model"], "fake-model");
    assert_eq!(messages[1]["served"], "fake");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_runs_in_the_sandbox_and_its_result_goes_back_to_the_model() {
    let mut rig = Rig::new(vec![calls(&[("exec", r#"{"argv":["cat","note.txt"]}"#)]), text("it says hello")]).await;
    let events = rig.run("what does note.txt say?").await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    assert_eq!(
        types(&rig.entries()),
        ["session", "message", "model_request", "message", "tool_call", "tool_result", "model_request", "message"]
    );
    let requests = rig.server.requests();
    assert_eq!(requests.len(), 2);
    let last = requests[1]["messages"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["role"], "tool");
    let shown = last.to_string();
    assert!(shown.contains("[t1 exit=0") && shown.contains("hello"), "{shown}");
    let output: Vec<String> = events
        .iter()
        .filter_map(|event| match event {
            Event::ToolOutput { call, text } if call == "t1" => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(output.concat(), "hello\n");
    let call = &of_type(&rig, EntryType::ToolCall)[0];
    assert_eq!((call["call"].as_str(), call["provider_id"].as_str()), (Some("t1"), Some("call_1")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_logged_hash_is_the_hash_of_the_bytes_the_server_received() {
    let mut rig = Rig::new(vec![calls(&[("exec", r#"{"argv":["cat","note.txt"]}"#)]), text("ok")]).await;
    rig.run("hi").await;
    let logged: Vec<String> = of_type(&rig, EntryType::ModelRequest)
        .iter()
        .map(|request| request["body_sha256"].as_str().unwrap().to_string())
        .collect();
    let received: Vec<String> = rig.server.requests().iter().map(|body| sha256_hex(&body_bytes(body))).collect();
    assert_eq!(logged, received);
    // The raw bytes on the wire, too.
    let raw: Vec<String> = rig
        .server
        .raw_requests()
        .iter()
        .filter(|request| request.method == "POST")
        .map(|request| sha256_hex(&request.body))
        .collect();
    assert_eq!(logged, raw);
    let request = &of_type(&rig, EntryType::ModelRequest)[0];
    assert_eq!(request["model"], "local");
    assert_eq!(request["builder"], 1);
    assert_eq!(request["purpose"], "turn");
    assert_eq!(request["thinking_replayed"], true);
    assert_eq!(request["sampling"], json!({}));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_tool_calls_in_one_message_run_in_order_one_at_a_time() {
    let script =
        vec![calls(&[("exec", r#"{"argv":["cat","note.txt"]}"#), ("read", r#"{"path":"note.txt"}"#)]), text("done")];
    let mut rig = Rig::new(script).await;
    let events = rig.run("hi").await;
    let order: Vec<(String, String)> = events
        .iter()
        .filter_map(|event| match event {
            Event::ToolStart { call, .. } => Some(("start".to_string(), call.clone())),
            Event::ToolEnd { call, .. } => Some(("end".to_string(), call.clone())),
            _ => None,
        })
        .collect();
    let expected = [("start", "t1"), ("end", "t1"), ("start", "t2"), ("end", "t2")];
    assert_eq!(order, expected.map(|(a, b)| (a.to_string(), b.to_string())));
    let results: Vec<String> =
        of_type(&rig, EntryType::ToolResult).iter().map(|r| r["call"].as_str().unwrap().to_string()).collect();
    assert_eq!(results, ["t1", "t2"]);
    assert_eq!(outcome(&events), RunOutcome::Done);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_arguments_become_an_error_result_and_the_loop_continues() {
    let mut rig = Rig::new(vec![calls(&[("read", "{}")]), text("sorry")]).await;
    let events = rig.run("hi").await;
    let call = &of_type(&rig, EntryType::ToolCall)[0];
    assert_eq!(call["policy"]["by"], "invalid");
    let result = &of_type(&rig, EntryType::ToolResult)[0];
    assert_eq!(result["is_error"], true);
    assert_eq!(result["text"], "[t1 error]\nMissing required argument `path`.");
    assert_eq!(rig.server.requests().len(), 2);
    assert_eq!(outcome(&events), RunOutcome::Done);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_tool_gets_an_error_result_naming_the_tools() {
    let mut rig = Rig::new(vec![calls(&[("shell", r#"{"cmd":"ls"}"#)]), text("sorry")]).await;
    let events = rig.run("hi").await;
    let call = &of_type(&rig, EntryType::ToolCall)[0];
    assert_eq!((call["policy"]["by"].as_str(), call["tool"].as_str()), (Some("unknown_tool"), Some("shell")));
    let result = &of_type(&rig, EntryType::ToolResult)[0];
    assert_eq!(result["text"], "[t1 error]\nNo tool named `shell`. The tools are: read, write, edit, exec.");
    assert_eq!(tool_ends(&events), [("t1".to_string(), result["text"].as_str().unwrap().to_string())]);
    assert_eq!(outcome(&events), RunOutcome::Done);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_call_id_is_answered_once_and_rejected_once() {
    let start = |index: u32| {
        let call = json!({"index": index, "id": "call_same", "type": "function",
            "function": {"name": "read", "arguments": ""}});
        chunk(json!({"role": "assistant", "tool_calls": [call]}), None)
    };
    let arguments = |index: u32| {
        let call = json!({"index": index, "function": {"arguments": r#"{"path":"note.txt"}"#}});
        chunk(json!({"tool_calls": [call]}), None)
    };
    let frames = vec![
        start(0),
        arguments(0),
        start(1),
        arguments(1),
        chunk(json!({}), Some("tool_calls")),
        "[DONE]".to_string(),
    ];
    let mut rig = Rig::new(vec![Reply::Sse(frames), text("ok")]).await;
    let events = rig.run("hi").await;
    let calls = of_type(&rig, EntryType::ToolCall);
    assert_eq!(calls.len(), 2, "{calls:#?}");
    assert_eq!(
        (calls[0]["provider_id"].as_str(), calls[1]["provider_id"].as_str()),
        (Some("call_same"), Some("call_same"))
    );
    assert_eq!(calls[0]["policy"]["outcome"], "allow");
    assert_eq!(
        (calls[1]["policy"]["outcome"].as_str(), calls[1]["policy"]["by"].as_str()),
        (Some("deny"), Some("invalid"))
    );
    let results = of_type(&rig, EntryType::ToolResult);
    assert_eq!(results[0]["is_error"], false);
    assert_eq!(
        results[1]["text"],
        "[t2 error]\nAnother call in this message already has the id `call_same`, so this one did not run. Issue it \
         again. The tools are: read, write, edit, exec."
    );
    // Both answers reach the model, under ids the endpoint can tell apart.
    let messages = rig.server.requests()[1]["messages"].as_array().unwrap().clone();
    let ids: Vec<&str> =
        messages.iter().filter(|m| m["role"] == "tool").map(|m| m["tool_call_id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["call_same", "call_same~2"]);
    assert_eq!(outcome(&events), RunOutcome::Done);
}

fn cut_off_call() -> Reply {
    let call = json!({"index": 0, "id": "call_1", "type": "function",
        "function": {"name": "write", "arguments": r#"{"path":"out.txt","content":"par"#}});
    Reply::Sse(vec![
        chunk(json!({"role": "assistant", "tool_calls": [call]}), None),
        chunk(json!({}), Some("length")),
        "[DONE]".to_string(),
    ])
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_cut_off_at_the_limit_fails_its_tool_calls_and_asks_again() {
    let mut rig = Rig::new(vec![cut_off_call(), text("ok")]).await;
    let events = rig.run("hi").await;
    let call = &of_type(&rig, EntryType::ToolCall)[0];
    assert_eq!(call["policy"]["by"], "length");
    let result = &of_type(&rig, EntryType::ToolResult)[0];
    let shown = result["text"].as_str().unwrap();
    assert!(shown.contains("Issue it again."), "{shown}");
    assert!(!rig.work.join("out.txt").exists());
    assert_eq!(rig.server.requests().len(), 2);
    assert_eq!(outcome(&events), RunOutcome::Done);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_cut_off_without_tool_calls_ends_the_run_as_length() {
    let frames = vec![
        chunk(json!({"role":"assistant","content":"The answer is"}), None),
        chunk(json!({}), Some("length")),
        "[DONE]".to_string(),
    ];
    let mut rig = Rig::new(vec![Reply::Sse(frames)]).await;
    let events = rig.run("hi").await;
    assert_eq!(outcome(&events), RunOutcome::Length);
    assert_eq!(of_type(&rig, EntryType::Message)[1]["stop"], "length");
    assert_eq!(rig.server.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_with_only_thinking_ends_the_run_as_done() {
    let frames = vec![
        chunk(json!({"role":"assistant","reasoning_content":"hmm"}), None),
        chunk(json!({}), Some("stop")),
        "[DONE]".to_string(),
    ];
    let mut rig = Rig::new(vec![Reply::Sse(frames)]).await;
    let events = rig.run("hi").await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::MessageDelta { kind: dfh_agent::DeltaKind::Thinking, text } if text == "hmm"))
    );
    let reply = &of_type(&rig, EntryType::Message)[1];
    assert_eq!(reply["content"], json!([{"type": "thinking", "text": "hmm"}]));
    assert_eq!(reply["stop"], "stop");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_error_after_retries_ends_the_run_as_error_and_is_logged() {
    let unavailable =
        || Reply::Raw { status: 503, headers: vec![("retry-after".into(), "0".into())], body: "overloaded".into() };
    let mut rig = Rig::new(vec![unavailable(), unavailable(), unavailable()]).await;
    let events = rig.run("hi").await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    assert_eq!(events.iter().filter(|e| matches!(e, Event::Retry { .. })).count(), 2);
    let entries = rig.entries();
    let last = entries.last().unwrap();
    assert_eq!(last.ty, EntryType::Message);
    assert_eq!((last.data["role"].as_str(), last.data["stop"].as_str()), (Some("assistant"), Some("error")));
    let error = last.data["error"].as_str().unwrap();
    assert!(error.contains("503"), "{error}");
    assert!(events.iter().any(|e| matches!(e, Event::MessageEnd { entry, .. } if *entry == last.id)));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_arrived_before_a_broken_stream_is_kept_in_the_error_message() {
    // Text, then the connection closes before the reply is complete: an error after the content started is
    // not retried.
    let frames = vec![
        chunk(json!({"role":"assistant","reasoning_content":"thinking"}), None),
        chunk(json!({"content":"partial"}), None),
    ];
    let mut rig = Rig::new(vec![Reply::Sse(frames)]).await;
    let events = rig.run("hi").await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    let last = rig.entries().last().unwrap().data.clone();
    assert_eq!(last["stop"], "error");
    assert_eq!(last["content"], json!([{"type": "thinking", "text": "thinking"}, {"type": "text", "text": "partial"}]));
    assert!(last["error"].as_str().unwrap().contains("ended before the reply was complete"), "{last}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_event_is_emitted_only_after_its_entry_is_on_disk() {
    let script =
        vec![calls(&[("exec", r#"{"argv":["cat","note.txt"]}"#), ("nope", "{}"), ("read", "{}")]), text("done")];
    let mut rig = Rig::new(script).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    let (mut messages, mut starts, mut results) = (0, 0, 0);
    loop {
        let event = rig.next().await;
        match &event {
            Event::ToolStart { call, .. } => {
                let on_disk =
                    rig.entries().iter().any(|e| e.ty == EntryType::ToolCall && e.data["call"] == call.as_str());
                assert!(on_disk, "the call {call} is not on disk");
                starts += 1;
            }
            Event::MessageEnd { entry, .. } => {
                assert!(rig.entries().iter().any(|e| e.id == *entry), "{entry} is not on disk");
                messages += 1;
            }
            Event::ToolEnd { call, .. } => {
                let on_disk =
                    rig.entries().iter().any(|e| e.ty == EntryType::ToolResult && e.data["call"] == call.as_str());
                assert!(on_disk, "the result of {call} is not on disk");
                results += 1;
            }
            Event::Sealed { tree_size, .. } => assert_eq!(*tree_size, rig.entries().len() as u64),
            Event::RunEnd { .. } => break,
            _ => {}
        }
    }
    // The prompt and the two replies.
    assert_eq!((messages, starts, results), (3, 3, 3));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_entry_records_the_facts_of_the_spec() {
    let rig = Rig::new(vec![]).await;
    let entries = rig.entries();
    assert_eq!(entries[0].ty, EntryType::Session);
    let data = &entries[0].data;
    assert_eq!(data["harness"]["version"], "0.0.0-test");
    let binary = data["harness"]["binary_sha256"].as_str().unwrap();
    assert_eq!(binary.len(), 64);
    assert!(binary.chars().all(|c| c.is_ascii_hexdigit()), "{binary}");
    assert_eq!(binary, sha256_hex(&fs::read("/proc/self/exe").unwrap()));
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    assert_eq!(data["host"], host.trim());
    assert!(!data["user"].as_str().unwrap().is_empty());
    assert_eq!(data["workdir"], rig.work.to_str().unwrap());
    assert_eq!(data["ro_paths"], json!([]));
    assert_eq!(data["profile"], "analysis");
    assert_eq!(data["sandbox"]["requested"], "auto");
    assert!(data["sandbox"]["available"]["level"].is_string(), "{data}");
    assert_eq!(data["network"], "public");
    assert_eq!(
        data["model"],
        json!({
            "name": "local", "api": "openai", "base_url": rig.server.url(), "model": "fake-model",
            "max_tokens": 1024, "sampling": {}, "images": false, "context_window": 65536,
            "file_sha256": null, "verified": false, "server": {"id": "fake-model"},
        })
    );
    let prompt = data["system_prompt"].as_str().unwrap();
    assert!(prompt.contains(&format!("working directory: {}", rig.work.display())), "{prompt}");
    let available = data["sandbox"]["available"]["level"].as_str().unwrap();
    assert!(prompt.contains(&format!("sandbox: {available}")), "{prompt}");
    assert_eq!(data["builder"], 1);
    // The tools directory the prompt names exists: the probe created it.
    assert!(rig.data_dir.join("tools").is_dir());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_file_is_hashed_into_the_identity() {
    let rig = Rig::with(vec![], |config, base| {
        let file = base.join("weights.gguf");
        fs::write(&file, b"not really a model").unwrap();
        config.model_files.insert("local".into(), file);
    })
    .await;
    let model = &rig.entries()[0].data["model"];
    assert_eq!(model["file_sha256"], sha256_hex(b"not really a model"));
    assert_eq!(model["verified"], true);
}

fn seals(rig: &Rig) -> Vec<String> {
    common::seals(&rig.session_dir)
}

fn seal_reason(rig: &Rig, name: &str) -> String {
    common::seal_reason(&rig.session_dir, name)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_seal_follows_each_run_and_seal_close_suppresses_it() {
    let mut rig = Rig::new(vec![text("one"), text("two")]).await;
    let first = rig.run("a").await;
    assert_eq!(seals(&rig).len(), 1);
    let second = rig.run("b").await;
    let names = seals(&rig);
    assert_eq!(names.len(), 2, "{names:?}");
    let sizes: Vec<u64> = [&first, &second]
        .iter()
        .map(|events| {
            events
                .iter()
                .find_map(|e| match e {
                    Event::Sealed { tree_size, signed, .. } => {
                        assert!(!signed);
                        Some(*tree_size)
                    }
                    _ => None,
                })
                .unwrap()
        })
        .collect();
    assert_eq!(sizes, [4, 7]);
    assert!(names.iter().all(|name| seal_reason(&rig, name) == "idle"));

    let mut quiet = Rig::with(vec![text("one")], |config, _| config.seal_on_idle = false).await;
    let events = quiet.run("a").await;
    assert!(!kinds(&events).contains(&"sealed".to_string()));
    assert!(seals(&quiet).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_appends_close_and_seals() {
    let mut rig = Rig::with(vec![text("one")], |config, _| config.seal_on_idle = false).await;
    rig.run("a").await;
    let handle = rig.handle().clone();
    handle.shutdown().await.unwrap();
    let entries = rig.entries();
    assert_eq!(entries.last().unwrap().ty, EntryType::Close);
    let names = seals(&rig);
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(seal_reason(&rig, &names[0]), "close");
    assert!(names[0].starts_with(&format!("{}_", entries.len())), "{names:?}");
    // The session is free again: it can be attached.
    drop(dfh_session::Session::attach(&rig.session_dir, json!({})).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn approvals_are_denied_without_events_when_not_interactive() {
    let mut rig = Rig::new(vec![calls(&[("exec", r#"{"argv":["python3","-c","print(1)"]}"#)]), text("ok")]).await;
    let events = rig.run("hi").await;
    let ends = tool_ends(&events);
    assert!(ends[0].1.starts_with("[t1 denied]"), "{ends:?}");
    assert!(!kinds(&events).iter().any(|kind| kind.starts_with("approval")));
    let approval = &of_type(&rig, EntryType::Approval)[0];
    assert_eq!(approval["answer"], "deny");
    assert_eq!(of_type(&rig, EntryType::ToolCall)[0]["policy"]["by"], "no_approver");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interactive_approval_is_requested_and_answered() {
    let script = vec![calls(&[("exec", r#"{"argv":["python3","-c","print(6 * 7)"]}"#)]), text("42")];
    let mut rig = Rig::with(script, |config, _| config.interactive_approvals = true).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    let mut seen = Vec::new();
    let question = loop {
        let event = rig.next().await;
        seen.push(event.clone());
        if let Event::ApprovalRequest { question } = event {
            break question;
        }
    };
    assert_eq!((question.id.as_str(), question.call.as_str(), question.subject.as_str()), ("a1", "t1", "python3"));
    assert!(rig.handle().state().await.unwrap().busy);
    rig.handle().answer(question.id.clone(), Answer::Once);
    let rest = rig.until_run_end().await;
    let resolved =
        rest.iter().position(|e| matches!(e, Event::ApprovalResolved { id, answer } if id == "a1" && answer == "once"));
    let started = rest.iter().position(|e| matches!(e, Event::ToolStart { .. }));
    let ended = rest.iter().position(|e| matches!(e, Event::ToolEnd { .. }));
    // The call is logged once the answer is: its start follows the question.
    assert!(resolved.unwrap() < started.unwrap() && started < ended, "{rest:?}");
    assert!(!seen.iter().any(|e| matches!(e, Event::ToolStart { .. })), "{seen:?}");
    let ends = tool_ends(&rest);
    assert!(ends[0].1.starts_with("[t1 exit=0") && ends[0].1.contains("42"), "{ends:?}");
    assert_eq!(of_type(&rig, EntryType::Approval)[0]["answer"], "once");
    assert_eq!(outcome(&rest), RunOutcome::Done);
}

fn signed_thinking_reply() -> Reply {
    let frames = [
        json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"fake",
            "content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":1}}}),
        json!({"type":"content_block_start","index":0,
            "content_block":{"type":"thinking","thinking":"","signature":""}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"let me see"}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"c2lnbmVk"}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
        json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"first"}}),
        json!({"type":"content_block_stop","index":1}),
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},
            "usage":{"output_tokens":5}}),
        json!({"type":"message_stop"}),
    ];
    Reply::Sse(frames.iter().map(Value::to_string).collect())
}

/// The answer of a server that refuses a replayed thinking block (D24).
fn refused() -> Reply {
    let error = json!({"type": "invalid_request_error",
        "message": "messages.1.content.0: Invalid `signature` in `thinking` block. The block was changed."});
    Reply::Raw {
        status: 400,
        headers: vec![("content-type".into(), "application/json".into())],
        body: json!({"type": "error", "error": error}).to_string(),
    }
}

fn anthropic(config: &mut dfh_agent::AgentConfig) {
    let url = config.models["local"].base_url.clone();
    config.models.insert("local".into(), model(&url, Api::Anthropic));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_thinking_binding_error_is_retried_once_without_thinking() {
    let mut rig = Rig::with(vec![signed_thinking_reply(), refused(), text("ok")], |config, _| anthropic(config)).await;
    assert_eq!(outcome(&rig.run("q1").await), RunOutcome::Done);
    let events = rig.run("q2").await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    let replayed: Vec<Value> =
        of_type(&rig, EntryType::ModelRequest).iter().map(|r| r["thinking_replayed"].clone()).collect();
    assert_eq!(replayed, [json!(true), json!(true), json!(false)]);
    assert!(events.iter().any(|e| matches!(e, Event::Warning { .. })), "{events:?}");
    let requests = rig.server.requests();
    assert!(requests[1].to_string().contains("c2lnbmVk"), "{}", requests[1]);
    assert!(!requests[2].to_string().contains("c2lnbmVk"), "{}", requests[2]);
    // One assistant message for the turn, from the second attempt.
    let messages = of_type(&rig, EntryType::Message);
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[3]["content"], json!([{"type": "text", "text": "ok"}]));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_loop_works_against_the_anthropic_format() {
    let script = vec![calls(&[("exec", r#"{"argv":["cat","note.txt"]}"#)]), text("it says hello")];
    let mut rig = Rig::with(script, |config, _| anthropic(config)).await;
    let events = rig.run("what does note.txt say?").await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    assert_eq!(
        types(&rig.entries()),
        ["session", "message", "model_request", "message", "tool_call", "tool_result", "model_request", "message"]
    );
    let requests = rig.server.requests();
    let last = requests[1]["messages"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["role"], "user");
    let shown = last.to_string();
    assert!(shown.contains("tool_result") && shown.contains("toolu_1"), "{shown}");
    assert!(shown.contains("[t1 exit=0") && shown.contains("hello"), "{shown}");
    let logged: Vec<String> = of_type(&rig, EntryType::ModelRequest)
        .iter()
        .map(|request| request["body_sha256"].as_str().unwrap().to_string())
        .collect();
    let received: Vec<String> = requests.iter().map(|body| sha256_hex(&body_bytes(body))).collect();
    assert_eq!(logged, received);
}

#[tokio::test(flavor = "multi_thread")]
async fn state_reports_model_context_use_and_seal_position() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    let before = rig.handle().state().await.unwrap();
    assert_eq!((before.model.as_str(), before.busy, before.context_window), ("local", false, 65536));
    assert_eq!((before.sealed_size, before.tree_size, before.seal_signed), (0, 1, None));
    assert_eq!(before.session_dir, rig.session_dir);
    let available = rig.entries()[0].data["sandbox"]["available"]["level"].as_str().unwrap().to_string();
    assert!(before.sandbox.starts_with(&available), "{} / {available}", before.sandbox);
    assert_eq!((before.steering, before.follow_ups), (0, 0));
    rig.run("hi").await;
    let after = rig.handle().state().await.unwrap();
    // The fake server reports 100 tokens in and 20 out.
    assert_eq!(after.context_tokens, 120);
    assert_eq!((after.sealed_size, after.tree_size, after.seal_signed), (4, 4, Some(false)));
    let name = rig.session_dir.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.ends_with(&format!("_{}", after.session_id)), "{name} / {}", after.session_id);
    let messages = rig.handle().messages().await.unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[1].0, rig.entries()[3].id);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_thinking_binding_error_the_run_replays_no_thinking() {
    let script = vec![signed_thinking_reply(), refused(), calls(&[("read", r#"{"path":"note.txt"}"#)]), text("done")];
    let mut rig = Rig::with(script, |config, _| anthropic(config)).await;
    assert_eq!(outcome(&rig.run("q1").await), RunOutcome::Done);
    assert_eq!(outcome(&rig.run("q2").await), RunOutcome::Done);
    let replayed: Vec<Value> =
        of_type(&rig, EntryType::ModelRequest).iter().map(|r| r["thinking_replayed"].clone()).collect();
    assert_eq!(replayed, [json!(true), json!(true), json!(false), json!(false)]);
    assert!(!rig.server.requests()[3].to_string().contains("thinking"), "the turn after the tool call");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_thinking_binding_error_is_not_retried_and_ends_the_run_as_an_error() {
    let script = vec![signed_thinking_reply(), refused(), refused()];
    let mut rig = Rig::with(script, |config, _| anthropic(config)).await;
    assert_eq!(outcome(&rig.run("q1").await), RunOutcome::Done);
    let events = rig.run("q2").await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    let replayed: Vec<Value> =
        of_type(&rig, EntryType::ModelRequest).iter().map(|r| r["thinking_replayed"].clone()).collect();
    assert_eq!(replayed, [json!(true), json!(true), json!(false)]);
    assert_eq!(rig.server.requests().len(), 3);
    let last = rig.entries().last().unwrap().data.clone();
    assert_eq!(last["stop"], "error");
    assert!(last["error"].as_str().unwrap().contains("`signature` in `thinking` block"), "{last}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_cut_inside_a_tool_calls_arguments_runs_nothing_and_ends_as_an_error() {
    let call = json!({"index": 0, "id": "call_1", "type": "function",
        "function": {"name": "write", "arguments": r#"{"path":"out.txt","con"#}});
    let frames = vec![chunk(json!({"role": "assistant", "tool_calls": [call]}), None)];
    let mut rig = Rig::new(vec![Reply::Sse(frames)]).await;
    let events = rig.run("hi").await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    assert!(of_type(&rig, EntryType::ToolCall).is_empty());
    assert!(of_type(&rig, EntryType::ToolResult).is_empty());
    let last = rig.entries().last().unwrap().clone();
    assert_eq!(last.ty, EntryType::Message);
    assert_eq!((last.data["role"].as_str(), last.data["stop"].as_str()), (Some("assistant"), Some("error")));
    assert!(!rig.work.join("out.txt").exists());
    assert_eq!(rig.server.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn at_the_level_off_the_prompt_and_the_state_say_off() {
    let rig = Rig::with(vec![], |config, _| config.runner.sandbox.level = LevelRequest::Off).await;
    let data = &rig.entries()[0].data;
    assert_eq!(data["sandbox"]["requested"], "off");
    let prompt = data["system_prompt"].as_str().unwrap();
    assert!(prompt.contains("sandbox: off   network: public"), "{prompt}");
    assert_eq!(rig.handle().state().await.unwrap().sandbox, "off");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_during_an_open_question_withdraws_it_aborts_the_run_and_closes() {
    let script = vec![calls(&[("exec", r#"{"argv":["python3","-c","print(1)"]}"#)]), text("never")];
    let mut rig = Rig::with(script, |config, _| config.interactive_approvals = true).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    while !matches!(rig.next().await, Event::ApprovalRequest { .. }) {}
    let shutdown = tokio::spawn(rig.handle().clone().shutdown());
    let rest = rig.until_run_end().await;
    shutdown.await.unwrap().unwrap();
    assert!(
        rest.iter().any(|e| matches!(e, Event::ApprovalResolved { id, answer } if id == "a1" && answer == "withdrawn")),
        "{rest:?}"
    );
    assert_eq!(outcome(&rest), RunOutcome::Aborted);
    assert_eq!(of_type(&rig, EntryType::Approval)[0]["answer"], "withdrawn");
    assert_eq!(of_type(&rig, EntryType::ToolCall)[0]["policy"]["by"], "withdrawn");
    assert_eq!(rig.server.requests().len(), 1);
    assert_eq!(rig.entries().last().unwrap().ty, EntryType::Close);
    let names = seals(&rig);
    assert!(names.iter().any(|name| seal_reason(&rig, name) == "close"), "{names:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_last_handle_closes_and_seals_the_session() {
    let mut rig = Rig::with(vec![text("one")], |config, _| config.seal_on_idle = false).await;
    rig.run("a").await;
    rig.drop_handle();
    let mut rest = Vec::new();
    while let Some(event) = rig.next_or_end().await {
        rest.push(event);
    }
    assert!(rest.iter().any(|e| matches!(e, Event::Sealed { .. })), "{rest:?}");
    let entries = rig.entries();
    assert_eq!(entries.last().unwrap().ty, EntryType::Close);
    let names = seals(&rig);
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(seal_reason(&rig, &names[0]), "close");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_that_fails_after_the_session_exists_closes_and_seals_it() {
    let dirs = common::dirs();
    let server = FakeServer::start(vec![]).await;
    let mut config = common::agent_config(&dirs, &server.url());
    // The probe skips a hidden path that does not exist; the runner must create it, and a file is in the way.
    let blocker = dirs.base.join("blocker");
    fs::write(&blocker, "").unwrap();
    config.runner.hidden.push(blocker.join("inside"));
    let started = Agent::start(config, SessionSource::New { sessions_root: dirs.sessions.clone() }).await;
    assert!(started.is_err());
    let keyed: Vec<_> = fs::read_dir(&dirs.sessions).unwrap().map(|entry| entry.unwrap().path()).collect();
    assert_eq!(keyed.len(), 1);
    let sessions: Vec<_> = fs::read_dir(&keyed[0]).unwrap().map(|entry| entry.unwrap().path()).collect();
    assert_eq!(sessions.len(), 1);
    let entries = dfh_session::read_entries(&sessions[0]).unwrap();
    assert_eq!(types(&entries), ["session", "close"]);
    let names = common::seals(&sessions[0]);
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(common::seal_reason(&sessions[0], &names[0]), "close");
}

fn tool_output(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::ToolOutput { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_prints_many_small_pieces_gives_few_output_events() {
    let program = "import sys, time\nfor i in range(400):\n    sys.stdout.write('é%d\\n' % i)\n    \
                   sys.stdout.flush()\n    time.sleep(0.001)\n";
    let arguments = json!({"argv": ["python3", "-c", program]}).to_string();
    let mut rig = Rig::with(vec![calls(&[("exec", &arguments)]), text("ok")], |config, _| {
        fs::create_dir_all(config.runner.allow_file.parent().unwrap()).unwrap();
        fs::write(&config.runner.allow_file, "[always]\nprograms = [\"python3\"]\n").unwrap();
    })
    .await;
    let started = std::time::Instant::now();
    let events = rig.run("go").await;
    let periods = usize::try_from(started.elapsed().as_millis() / 50).unwrap();
    let output = tool_output(&events);
    let expected: String = (0..400).map(|i| format!("é{i}\n")).collect();
    assert_eq!(output.concat(), expected);
    assert!(output.len() <= periods + 2, "{} events in {periods} periods of 50 ms", output.len());
    let last_output = events.iter().rposition(|event| matches!(event, Event::ToolOutput { .. })).unwrap();
    let end = events.iter().position(|event| matches!(event, Event::ToolEnd { .. })).unwrap();
    assert!(last_output < end);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_output_arrives_whole_in_events_of_bounded_size() {
    let mut rig = Rig::new(vec![calls(&[("exec", r#"{"argv":["cat","big.txt"]}"#)]), text("ok")]).await;
    let content: String = (0..150_000).map(|i| format!("€{i} ")).collect();
    fs::write(rig.work.join("big.txt"), &content).unwrap();
    let events = rig.run("go").await;
    let output = tool_output(&events);
    assert_eq!(output.concat(), content);
    let largest = output.iter().map(String::len).max().unwrap();
    assert!(largest <= 8 * 1024 + 3, "an event of {largest} bytes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prompt_for_an_agent_that_has_stopped_is_refused() {
    let rig = Rig::new(vec![]).await;
    let later = rig.handle().clone();
    rig.handle().clone().shutdown().await.unwrap();
    let error = later.prompt("hi".into(), vec![]).unwrap_err();
    assert_eq!(error.to_string(), "The agent has stopped, so it takes no more commands.");
}
