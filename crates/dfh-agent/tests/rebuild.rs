#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `verify`'s rebuilder: every logged request body hash, rebuilt from the log alone.

mod common;

use common::{Rig, agent_config, dirs, model};
use dfh_agent::{Agent, BuildOptions, Event, Profile, Rebuilder, SessionSource, build_request};
use dfh_provider::testkit::{FakeServer, Reply};
use dfh_provider::{Api, body_bytes, request_body};
use dfh_session::merkle::parse_hex;
use dfh_session::{Entry, EntryType, RequestRebuilder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn exec_cat() -> Reply {
    Reply::ToolCalls(vec![("exec".into(), r#"{"argv":["cat","note.txt"]}"#.into())])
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

/// The index and logged hash of every `model_request` entry.
fn requests(entries: &[Entry]) -> Vec<(usize, [u8; 32])> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.ty == EntryType::ModelRequest)
        .map(|(index, entry)| (index, parse_hex(entry.data["body_sha256"].as_str().unwrap()).unwrap()))
        .collect()
}

fn assert_all_rebuild(entries: &[Entry], expected: usize) {
    let requests = requests(entries);
    assert_eq!(requests.len(), expected, "{entries:?}");
    for (index, logged) in requests {
        assert_eq!(common::rebuilt(entries, index), Some(logged), "the request at {index}");
    }
}

async fn until_run_end(events: &mut tokio::sync::mpsc::UnboundedReceiver<Event>) {
    loop {
        let event = tokio::time::timeout(std::time::Duration::from_secs(60), events.recv()).await.unwrap().unwrap();
        if matches!(event, Event::RunEnd { .. }) {
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_request_of_a_real_session_rebuilds_to_its_logged_hash() {
    // The tool-call scenario in both wire formats.
    let mut rig = Rig::new(vec![exec_cat(), Reply::Text("it says hello".into())]).await;
    rig.run("what does note.txt say?").await;
    assert_all_rebuild(&rig.entries(), 2);
    let mut rig = Rig::with(vec![exec_cat(), Reply::Text("it says hello".into())], |config, _| anthropic(config)).await;
    rig.run("what does note.txt say?").await;
    assert_all_rebuild(&rig.entries(), 2);

    // A replayed thinking block, and the retry without it.
    let script = vec![signed_thinking_reply(), refused(), Reply::Text("ok".into())];
    let mut rig = Rig::with(script, |config, _| anthropic(config)).await;
    rig.run("q1").await;
    rig.run("q2").await;
    let entries = rig.entries();
    let replayed: Vec<Value> = entries
        .iter()
        .filter(|entry| entry.ty == EntryType::ModelRequest)
        .map(|entry| entry.data["thinking_replayed"].clone())
        .collect();
    assert_eq!(replayed, [json!(true), json!(true), json!(false)]);
    assert_all_rebuild(&entries, 3);

    // A resumed session, whose requests after the `resume` entry have its new system prompt.
    let dirs = dirs();
    let server = FakeServer::start(vec![Reply::Text("one".into()), exec_cat(), Reply::Text("two".into())]).await;
    let config = agent_config(&dirs, &server.url());
    let (handle, mut events) =
        Agent::start(config, SessionSource::New { sessions_root: dirs.sessions.clone() }).await.unwrap();
    let dir = handle.state().await.unwrap().session_dir;
    handle.prompt("first".into(), vec![]).unwrap();
    until_run_end(&mut events).await;
    handle.shutdown().await.unwrap();
    let mut config = agent_config(&dirs, &server.url());
    config.context_file = Some("Notes of the case.".into());
    let (handle, mut events) = Agent::start(config, SessionSource::Attach { dir: dir.clone() }).await.unwrap();
    handle.prompt("second".into(), vec![]).unwrap();
    until_run_end(&mut events).await;
    handle.shutdown().await.unwrap();
    let systems: Vec<String> =
        server.requests().iter().map(|body| body["messages"][0]["content"].as_str().unwrap().to_string()).collect();
    assert!(!systems[0].contains("Notes of the case.") && systems[2].contains("Notes of the case."), "{systems:?}");
    let entries = dfh_session::read_entries(&dir).unwrap();
    assert!(entries.iter().any(|entry| entry.ty == EntryType::Resume));
    assert_all_rebuild(&entries, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn oauth_turn_tool_replay_and_compaction_hashes_rebuild_without_a_credential() {
    let read = Reply::ToolCalls(vec![("Read".into(), r#"{"path":"note.txt"}"#.into())]);
    let script = vec![
        read,
        Reply::Text("first answer".into()),
        Reply::Text("second answer".into()),
        Reply::Text("SUMMARY".into()),
    ];
    let mut rig = Rig::with(script, |config, _| {
        let url = config.models["local"].base_url.clone();
        let mut oauth = model(&url, Api::AnthropicOauth);
        oauth.api_key = Some("sk-ant-oat01-test".into());
        oauth.context_window = 4096;
        config.models.insert("local".into(), oauth);
    })
    .await;
    rig.run("read the note").await;
    rig.run(&format!("second question {}", "abcdef ".repeat(650))).await;
    rig.handle().compact().await.unwrap();

    let entries = rig.entries();
    let session = entries.iter().find(|entry| entry.ty == EntryType::Session).unwrap();
    assert_eq!(session.data["model"]["api"], "anthropic_oauth");
    let logged = requests(&entries);
    let purposes: Vec<&str> =
        logged.iter().map(|(index, _)| entries[*index].data["purpose"].as_str().unwrap()).collect();
    assert_eq!(purposes, ["turn", "turn", "turn", "compaction"]);
    let bodies = rig.server.requests();
    assert_eq!(bodies.len(), 4);
    assert!(bodies.iter().all(|body| body["system"].is_array()), "{bodies:?}");
    assert_eq!(bodies[1]["messages"][1]["content"][0]["name"], "Read");
    assert_all_rebuild(&entries, 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_message_no_longer_rebuilds() {
    let mut rig = Rig::new(vec![exec_cat(), Reply::Text("it says hello".into())]).await;
    rig.run("what does note.txt say?").await;
    let mut entries = rig.entries();
    let user = entries.iter().position(|entry| entry.ty == EntryType::Message).unwrap();
    assert_eq!(entries[user].data["content"][0]["text"], "what does note.txt say?");
    entries[user].data["content"][0]["text"] = json!("what does note.txt not say?");
    let requests = requests(&entries);
    assert_eq!(requests.len(), 2);
    for (index, logged) in requests {
        let rebuilt = common::rebuilt(&entries, index);
        assert!(rebuilt.is_some_and(|hash| hash != logged), "the request at {index}: {rebuilt:?}");
    }
}

fn entry(seq: u64, parent: Option<&str>, ty: EntryType, data: Value) -> Entry {
    Entry {
        v: 1,
        seq,
        id: format!("{seq:08x}"),
        parent: parent.map(str::to_string),
        t: "2026-11-13T10:00:00.000Z".into(),
        mono_ms: seq,
        ty,
        data,
    }
}

/// A `session` entry, a user message and a `model_request` entry, with `request` merged into its payload; the
/// logged hash is that of the body the builder of version 1 makes for the first two.
fn small_log(session_model: bool, request: Value) -> Vec<Entry> {
    let config = model("http://127.0.0.1:9/v1", Api::Openai);
    let identity = json!({"name": "local", "api": "openai", "base_url": "http://127.0.0.1:9/v1", "model": "fake-model",
        "context_window": 65536, "max_tokens": 1024, "images": false, "sampling": {}, "file_sha256": null,
        "verified": false, "server": null});
    let session = json!({"profile": "analysis", "model": if session_model { identity } else { Value::Null },
        "system_prompt": if session_model { json!("You are a test.") } else { Value::Null },
        "builder": if session_model { json!(1) } else { Value::Null }});
    let user = json!({"role": "user", "content": [{"type": "text", "text": "hi"}]});
    let mut entries =
        vec![entry(0, None, EntryType::Session, session), entry(1, Some("00000000"), EntryType::Message, user)];
    let branch: Vec<&Entry> = entries.iter().collect();
    let options = BuildOptions {
        system_prompt: "You are a test.",
        profile: Profile::Analysis,
        model: &config,
        replay_thinking: true,
    };
    let body = request_body(&config, &build_request(&branch, &options));
    let mut data = json!({"body_sha256": hex::encode(Sha256::digest(body_bytes(&body))), "model": "local",
        "sampling": {}, "builder": 1, "purpose": "turn", "thinking_replayed": true});
    data.as_object_mut().unwrap().extend(request.as_object().unwrap().clone());
    entries.push(entry(2, Some("00000001"), EntryType::ModelRequest, data));
    entries
}

#[test]
fn a_request_of_another_builder_version_is_not_rebuilt() {
    let entries = small_log(true, json!({}));
    let logged = parse_hex(entries[2].data["body_sha256"].as_str().unwrap()).unwrap();
    assert_eq!(common::rebuilt(&entries, 2), Some(logged));
    assert_eq!(Rebuilder.builder_version(), dfh_agent::CONTEXT_BUILDER_VERSION);
    assert_eq!(common::rebuilt(&small_log(true, json!({"builder": 2})), 2), None);
}

#[test]
fn a_compaction_request_or_a_session_without_a_model_is_not_rebuilt() {
    assert_eq!(common::rebuilt(&small_log(true, json!({"purpose": "compaction"})), 2), None);
    assert_eq!(common::rebuilt(&small_log(false, json!({})), 2), None);
    // Not a request, and an index past the end.
    assert_eq!(common::rebuilt(&small_log(true, json!({})), 1), None);
    assert_eq!(common::rebuilt(&small_log(true, json!({})), 3), None);
}
