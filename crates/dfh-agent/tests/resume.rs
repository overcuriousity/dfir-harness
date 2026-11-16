#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Resuming a session (spec 8.2, 10): `Agent::start` with `SessionSource::Attach`.

mod common;

use common::{Rig, dirs, model, types};
use dfh_agent::{Event, NetworkMode, Profile, RunOutcome};
use dfh_provider::Api;
use dfh_provider::testkit::Reply;
use dfh_session::{EntryType, Session};
use serde_json::{Value, json};

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

fn exec_cat() -> Reply {
    Reply::ToolCalls(vec![("exec".into(), r#"{"argv":["cat","note.txt"]}"#.into())])
}

fn of_type(rig: &Rig, ty: EntryType) -> Vec<Value> {
    rig.entries().into_iter().filter(|entry| entry.ty == ty).map(|entry| entry.data).collect()
}

fn anthropic(config: &mut dfh_agent::AgentConfig) {
    let url = config.models["local"].base_url.clone();
    config.models.insert("local".into(), model(&url, Api::Anthropic));
}

/// A reply with a signed thinking block, in the Anthropic format.
fn signed_thinking_reply() -> Reply {
    let frames = [
        json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant",
            "model":"fake-model","content":[],"stop_reason":null,"stop_sequence":null,
            "usage":{"input_tokens":10,"output_tokens":1}}}),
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

#[tokio::test(flavor = "multi_thread")]
async fn attaching_appends_a_resume_entry_with_the_current_facts() {
    let mut rig = Rig::new(vec![text("ok")]).await;
    rig.run("hi").await;
    let first = of_type(&rig, EntryType::Session).remove(0);
    let (dirs, session_dir) = rig.into_dirs().await;
    let rig = Rig::attach(dirs, &session_dir, vec![], |config, _| {
        config.runner.profile = Profile::Triage;
        config.runner.network = NetworkMode::Off;
    })
    .await;
    assert_eq!(types(&rig.entries()), ["session", "message", "model_request", "message", "close", "resume"]);
    let resume = of_type(&rig, EntryType::Resume).remove(0);
    assert_eq!((resume["profile"].as_str(), resume["network"].as_str()), (Some("triage"), Some("off")));
    assert_eq!((first["profile"].as_str(), first["network"].as_str()), (Some("analysis"), Some("public")));
    assert_eq!(resume["session_id"], first["session_id"]);
    assert_eq!(resume["model"]["base_url"].as_str(), Some(rig.server.url().as_str()));
    // The prompt of the requests that follow is the resuming process's own.
    assert!(resume["system_prompt"].as_str().unwrap().contains("exec"));
    assert_ne!(resume["system_prompt"], first["system_prompt"]);
    let state = rig.handle().state().await.unwrap();
    assert_eq!((state.profile, state.network), (Profile::Triage, NetworkMode::Off));
    assert_eq!(state.session_dir, session_dir);
    assert_eq!(state.sealed_size, 5, "the close seal of the first run");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resumed_session_continues_the_conversation() {
    let mut rig = Rig::new(vec![text("ok")]).await;
    rig.run("remember 42").await;
    let (dirs, session_dir) = rig.into_dirs().await;
    let mut rig = Rig::attach(dirs, &session_dir, vec![text("42")], |_, _| {}).await;
    let events = rig.run("what was it?").await;
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
    let body = &rig.server.requests()[0];
    let said: Vec<(&str, &str)> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] != "system")
        .map(|message| (message["role"].as_str().unwrap(), message["content"].as_str().unwrap_or_default()))
        .collect();
    assert_eq!(said, [("user", "remember 42"), ("assistant", "ok"), ("user", "what was it?")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_call_ids_continue_after_a_resume() {
    let mut rig = Rig::new(vec![exec_cat(), text("ok")]).await;
    rig.run("read it").await;
    let (dirs, session_dir) = rig.into_dirs().await;
    let mut rig = Rig::attach(dirs, &session_dir, vec![exec_cat(), text("ok")], |_, _| {}).await;
    rig.run("again").await;
    let calls: Vec<String> =
        of_type(&rig, EntryType::ToolCall).iter().map(|call| call["call"].as_str().unwrap().to_string()).collect();
    assert_eq!(calls, ["t1", "t2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_left_without_a_result_is_answered_as_aborted_after_resume() {
    let dirs = dirs();
    let message = |value: Value| value;
    let session_dir = {
        let mut session = Session::create(&dirs.sessions, &dirs.work, json!({"crashed": true})).unwrap();
        session
            .append(EntryType::Message, message(json!({"role": "user", "content": [{"type": "text", "text": "go"}]})))
            .unwrap();
        session
            .append(
                EntryType::Message,
                json!({"role": "assistant", "model": "fake-model", "stop": "toolUse", "error": null,
                       "usage": {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "reported": false},
                       "content": [{"type": "tool_call", "id": "c1", "name": "exec",
                                    "arguments": {"argv": ["cat", "note.txt"]}, "recovered": false}]}),
            )
            .unwrap();
        session
            .append(
                EntryType::ToolCall,
                json!({"call": "t1", "tool": "exec", "arguments": {"argv": ["cat", "note.txt"]}, "provider_id": "c1",
                       "program": null, "network": false, "sandbox": null,
                       "limits": {"memory_mb": 4096, "pids": 256, "timeout_s": 600},
                       "policy": {"outcome": "allow", "by": "builtin", "reason": null}}),
            )
            .unwrap();
        // Dropped without `close`: the process died while the call ran.
        session.dir().to_path_buf()
    };
    let mut rig = Rig::attach(dirs, &session_dir, vec![text("carrying on")], |_, _| {}).await;
    let events = rig.run("continue").await;
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
    let messages = rig.server.requests()[0]["messages"].as_array().unwrap().clone();
    let result = messages.iter().find(|message| message["role"] == "tool").expect("a tool result");
    assert_eq!(result["tool_call_id"], "c1");
    assert!(result["content"].as_str().unwrap().contains("Aborted before this call ran."), "{result}");
    assert_eq!(messages.last().unwrap()["content"], "continue");
    // The next call does not reuse the id of the one that never finished.
    assert_eq!(types(&rig.entries())[..5], ["session", "message", "message", "tool_call", "resume"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn thinking_from_before_the_resume_is_not_replayed() {
    let mut rig = Rig::with(vec![signed_thinking_reply(), text("second")], |config, _| anthropic(config)).await;
    rig.run("one").await;
    rig.run("two").await;
    assert!(rig.server.requests()[1].to_string().contains("c2lnbmVk"), "replayed within the attachment");
    let (dirs, session_dir) = rig.into_dirs().await;
    let mut rig = Rig::attach(dirs, &session_dir, vec![text("third")], |config, _| anthropic(config)).await;
    rig.run("three").await;
    let body = rig.server.requests()[0].to_string();
    assert!(body.contains("first") && !body.contains("c2lnbmVk") && !body.contains("let me see"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn resuming_with_another_model_records_it_in_the_resume_entry() {
    let mut rig = Rig::new(vec![text("ok")]).await;
    rig.run("hi").await;
    let (dirs, session_dir) = rig.into_dirs().await;
    let mut rig = Rig::attach(dirs, &session_dir, vec![text("again")], |config, _| {
        let mut other = config.models["local"].clone();
        other.name = "second".into();
        other.model = "other-model".into();
        config.models.insert("second".into(), other);
        config.model = "second".into();
    })
    .await;
    rig.run("hi again").await;
    let resume = of_type(&rig, EntryType::Resume).remove(0);
    assert_eq!(
        (resume["model"]["name"].as_str(), resume["model"]["model"].as_str()),
        (Some("second"), Some("other-model"))
    );
    assert_eq!(rig.server.requests()[0]["model"], "other-model");
    assert_eq!(of_type(&rig, EntryType::ModelRequest).last().unwrap()["model"], "second");
}

#[tokio::test(flavor = "multi_thread")]
async fn branching_to_before_the_resume_keeps_the_requests_rebuildable() {
    let mut rig = Rig::new(vec![text("ok")]).await;
    rig.run("hi").await;
    let answer = rig.entries().pop().unwrap().id;
    let (dirs, session_dir) = rig.into_dirs().await;
    // The resuming process has another profile, so another system prompt and tool list.
    let mut rig = Rig::attach(dirs, &session_dir, vec![text("again")], |config, _| {
        config.runner.profile = Profile::Triage;
    })
    .await;
    rig.handle().branch(answer).await.unwrap();
    rig.run("once more").await;
    let entries = rig.entries();
    let recorded = entries.iter().rfind(|entry| entry.ty == EntryType::ModelChange).expect("the basis in use");
    assert_eq!(recorded.data["profile"], "triage");
    let index = entries.iter().rposition(|entry| entry.ty == EntryType::ModelRequest).unwrap();
    let logged = dfh_session::merkle::parse_hex(entries[index].data["body_sha256"].as_str().unwrap()).unwrap();
    use dfh_session::RequestRebuilder;
    assert_eq!(dfh_agent::Rebuilder.rebuild(&entries, index), Some(logged));
}
