#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Changing the model inside a session (spec 10).

mod common;

use std::time::Duration;

use common::{Rig, model};
use dfh_agent::{AgentConfig, Event, Rebuilder, RunOutcome};
use dfh_provider::testkit::{FakeServer, Reply};
use dfh_provider::{Api, ModelConfig};
use dfh_session::merkle::parse_hex;
use dfh_session::{EntryType, RequestRebuilder};
use serde_json::{Value, json};

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

fn of_type(rig: &Rig, ty: EntryType) -> Vec<Value> {
    rig.entries().into_iter().filter(|entry| entry.ty == ty).map(|entry| entry.data).collect()
}

/// A rig whose configuration also has the model `second` at another fake server; `adjust` sees both models.
async fn two_models(
    first: Vec<Reply>,
    second: Vec<Reply>,
    api: Api,
    adjust: impl FnOnce(&mut ModelConfig, &mut ModelConfig),
) -> (Rig, FakeServer) {
    let other = FakeServer::start(second).await;
    let url = other.url();
    let rig = Rig::with(first, |config: &mut AgentConfig, _| {
        let mut local = model(&config.models["local"].base_url, api);
        let mut second = model(&url, api);
        second.name = "second".into();
        second.model = "other-model".into();
        adjust(&mut local, &mut second);
        config.models.insert("local".into(), local);
        config.models.insert("second".into(), second);
    })
    .await;
    (rig, other)
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_the_model_appends_its_identity_and_uses_it_for_the_next_request() {
    let (mut rig, other) = two_models(vec![text("one")], vec![text("two")], Api::Openai, |_, _| {}).await;
    rig.run("first").await;
    rig.handle().set_model("second".into()).await.unwrap();
    let change = rig.entries().pop().unwrap();
    assert_eq!(change.ty, EntryType::ModelChange);
    let identity = &change.data["model"];
    assert_eq!(identity["name"], "second");
    assert_eq!(identity["model"], "other-model");
    assert_eq!(identity["base_url"].as_str(), Some(other.url().as_str()));
    let keys: Vec<&String> = change.data.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["model", "profile", "system_prompt"]);
    assert_eq!(change.data["system_prompt"], rig.entries()[0].data["system_prompt"]);
    assert_eq!(rig.next().await, Event::ModelChanged { model: "second".into() });
    let state = rig.handle().state().await.unwrap();
    assert_eq!(state.model, "second");
    let events = rig.run("second").await;
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
    assert_eq!((rig.server.requests().len(), other.requests().len()), (1, 1));
    assert_eq!(other.requests()[0]["model"], "other-model");
    assert!(other.requests()[0].to_string().contains("one"), "the conversation goes along");
    assert_eq!(of_type(&rig, EntryType::ModelRequest)[1]["model"], "second");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_model_name_is_refused_with_the_known_names() {
    let (rig, _other) = two_models(vec![], vec![], Api::Openai, |_, _| {}).await;
    let error = rig.handle().set_model("third".into()).await.unwrap_err();
    assert_eq!(error.to_string(), "No model named `third`. The models are: local, second.");
    assert_eq!(rig.entries().len(), 1);
    assert_eq!(rig.handle().state().await.unwrap().model, "local");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_model_cannot_change_during_a_run() {
    let slow = Reply::Slow(vec!["a".into(), "b".into()], Duration::from_millis(300));
    let (mut rig, _other) = two_models(vec![slow], vec![], Api::Openai, |_, _| {}).await;
    rig.handle().prompt("hi".into(), vec![]);
    let error = rig.handle().set_model("second".into()).await.unwrap_err();
    assert_eq!(error.to_string(), "Wait for the run to finish or abort it first.");
    rig.until_run_end().await;
    assert!(of_type(&rig, EntryType::ModelChange).is_empty());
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
async fn thinking_from_the_previous_model_is_not_replayed() {
    // The same model id behind both names: only the change itself keeps the thinking back.
    let (mut rig, other) =
        two_models(vec![signed_thinking_reply(), text("again")], vec![text("two")], Api::Anthropic, |_, second| {
            second.model = "fake-model".into();
        })
        .await;
    rig.run("one").await;
    rig.run("two").await;
    assert!(rig.server.requests()[1].to_string().contains("c2lnbmVk"), "replayed to the model that wrote it");
    rig.handle().set_model("second".into()).await.unwrap();
    rig.run("three").await;
    let body = other.requests()[0].to_string();
    assert!(body.contains("first") && !body.contains("c2lnbmVk") && !body.contains("let me see"), "{body}");
}

/// A reply that starts with a redacted thinking block, in the Anthropic format.
fn redacted_thinking_reply() -> Reply {
    let frames = [
        json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant",
            "model":"fake-model","content":[],"stop_reason":null,"stop_sequence":null,
            "usage":{"input_tokens":10,"output_tokens":1}}}),
        json!({"type":"content_block_start","index":0,
            "content_block":{"type":"redacted_thinking","data":"b3BhcXVl"}}),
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
async fn redacted_thinking_goes_back_to_the_model_that_wrote_it_and_to_no_other() {
    let (mut rig, other) = two_models(
        vec![redacted_thinking_reply(), text("again"), text("back")],
        vec![text("two")],
        Api::Anthropic,
        |_, _| {},
    )
    .await;
    rig.run("one").await;
    assert_eq!(of_type(&rig, EntryType::Message)[1]["content"][0]["redacted"], "b3BhcXVl", "the log keeps it");
    rig.run("two").await;
    let replayed = &rig.server.requests()[1]["messages"][1]["content"][0];
    assert_eq!(replayed, &json!({"type": "redacted_thinking", "data": "b3BhcXVl"}));
    rig.handle().set_model("second".into()).await.unwrap();
    rig.run("three").await;
    let body = other.requests()[0].to_string();
    assert!(body.contains("first") && !body.contains("b3BhcXVl") && !body.contains("redacted_thinking"), "{body}");
    // Back at the model that wrote it: the change in between has broken the block's binding (D24).
    rig.handle().set_model("local".into()).await.unwrap();
    rig.run("four").await;
    let body = rig.server.requests()[2].to_string();
    assert!(body.contains("first") && !body.contains("b3BhcXVl"), "{body}");
    let entries = rig.entries();
    for (index, entry) in entries.iter().enumerate().filter(|(_, entry)| entry.ty == EntryType::ModelRequest) {
        let logged = parse_hex(entry.data["body_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(Rebuilder.rebuild(&entries, index), Some(logged), "the request at {index}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_without_image_input_gets_placeholders_for_earlier_images() {
    let (mut rig, other) = two_models(vec![text("a picture")], vec![text("ok")], Api::Openai, |local, second| {
        local.images = true;
        second.images = false;
    })
    .await;
    rig.handle().prompt("what is this?".into(), vec![("image/png".into(), "aGVsbG8=".into())]);
    rig.until_run_end().await;
    assert!(rig.server.requests()[0].to_string().contains("aGVsbG8="));
    rig.handle().set_model("second".into()).await.unwrap();
    rig.run("and now?").await;
    let body = other.requests()[0].to_string();
    assert!(body.contains("[image/png, 5 bytes: this model does not accept images]"), "{body}");
    assert!(!body.contains("aGVsbG8="), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn request_hashes_after_a_model_change_rebuild_in_verify() {
    let (mut rig, _other) =
        two_models(vec![text("one"), text("three")], vec![text("two")], Api::Openai, |_, second| {
            second.sampling.insert("temperature".into(), json!(0.2));
        })
        .await;
    rig.run("first").await;
    rig.handle().set_model("second".into()).await.unwrap();
    rig.run("second").await;
    rig.handle().set_model("local".into()).await.unwrap();
    rig.run("third").await;
    let entries = rig.entries();
    let requests: Vec<usize> =
        entries.iter().enumerate().filter(|(_, entry)| entry.ty == EntryType::ModelRequest).map(|(at, _)| at).collect();
    assert_eq!(requests.len(), 3);
    for index in requests {
        let logged = parse_hex(entries[index].data["body_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(Rebuilder.rebuild(&entries, index), Some(logged), "the request at {index}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_rebuilds_every_request_after_two_compactions_across_a_model_change() {
    let long = |tag: &str| format!("{tag} {}", "abcdef ".repeat(650));
    let (mut rig, other) = two_models(
        vec![text("first answer"), text("second answer"), text("SUMMARY ONE"), text("fifth answer")],
        vec![text("third answer"), text("SUMMARY TWO"), text("fourth answer")],
        Api::Openai,
        |local, second| {
            // The recent part kept is 1228 tokens: each long prompt alone.
            local.context_window = 4096;
            second.context_window = 4096;
            second.sampling.insert("temperature".into(), json!(0.2));
        },
    )
    .await;
    rig.run("first question").await;
    rig.run(&long("second question")).await;
    rig.handle().compact().await.unwrap();
    rig.handle().set_model("second".into()).await.unwrap();
    rig.run(&long("third question")).await;
    rig.handle().compact().await.unwrap();
    rig.run("fourth question").await;
    rig.handle().set_model("local".into()).await.unwrap();
    rig.run("fifth question").await;
    let asked = other.requests()[1]["messages"][1]["content"].as_str().unwrap().to_string();
    assert!(asked.starts_with("Earlier summary:\nSUMMARY ONE\n\nUSER: second question"), "{}", &asked[..80]);
    let last = rig.server.requests()[3].to_string();
    assert!(last.contains("SUMMARY TWO") && !last.contains("SUMMARY ONE") && !last.contains("second question"));
    let requests = of_type(&rig, EntryType::ModelRequest);
    let sent: Vec<(&str, &str)> =
        requests.iter().map(|r| (r["model"].as_str().unwrap(), r["purpose"].as_str().unwrap())).collect();
    assert_eq!(
        sent,
        [
            ("local", "turn"),
            ("local", "turn"),
            ("local", "compaction"),
            ("second", "turn"),
            ("second", "compaction"),
            ("second", "turn"),
            ("local", "turn")
        ]
    );
    let (_dirs, session_dir) = rig.into_dirs().await;
    let entries = dfh_session::read_entries(&session_dir).unwrap();
    for (index, entry) in entries.iter().enumerate().filter(|(_, entry)| entry.ty == EntryType::ModelRequest) {
        let logged = parse_hex(entry.data["body_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(Rebuilder.rebuild(&entries, index), Some(logged), "the request at {index}");
    }
    let options = dfh_session::VerifyOptions { gpg: None, seal_dir: None, rebuilder: Some(&Rebuilder) };
    let report = dfh_session::verify(&session_dir, &options).unwrap();
    assert_eq!(report.exit_code(), 0, "{}", report.render(true));
    assert!(!report.render(true).contains("request_"), "{}", report.render(true));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_context_window_of_the_new_model_decides_about_compaction() {
    let long = |tag: &str, tokens: usize| format!("{tag} {}", "abcdef ".repeat(tokens / 2));
    let (mut rig, other) = two_models(
        vec![text("first answer"), text("second answer")],
        vec![text("SUMMARY"), text("third answer")],
        Api::Openai,
        |_, second| second.context_window = 4096,
    )
    .await;
    rig.run("first question").await;
    // More than a window of 4096 holds, and nothing to the first model's 65536.
    rig.run(&long("second question", 3100)).await;
    assert!(of_type(&rig, EntryType::Compaction).is_empty());
    rig.handle().set_model("second".into()).await.unwrap();
    assert_eq!(rig.handle().state().await.unwrap().context_window, 4096);
    let events = rig.run(&long("third question", 3100)).await;
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
    assert_eq!(of_type(&rig, EntryType::Compaction).len(), 1);
    assert_eq!(other.requests().len(), 2, "the summary and the turn went to the new model");
}

#[tokio::test(flavor = "multi_thread")]
async fn branching_to_before_a_model_change_records_the_model_in_use_on_the_new_branch() {
    let (mut rig, other) = two_models(vec![text("one")], vec![text("two")], Api::Openai, |_, _| {}).await;
    rig.run("first").await;
    let answer = rig.entries().remove(1).id;
    rig.handle().set_model("second".into()).await.unwrap();
    let changed = rig.entries().len();
    rig.handle().branch(answer.clone()).await.unwrap();
    assert_eq!(rig.entries().len(), changed + 1);
    let recorded = rig.entries().pop().unwrap();
    assert_eq!((recorded.ty, recorded.parent.as_deref()), (EntryType::ModelChange, Some(answer.as_str())));
    assert_eq!(recorded.data["model"]["name"], "second");
    // Back on the branch that has the change, and to an entry of the model in use: nothing more is written.
    let before = rig.entries().len();
    rig.handle().branch(recorded.id.clone()).await.unwrap();
    assert_eq!(rig.entries().len(), before);
    rig.run("second").await;
    assert_eq!(other.requests().len(), 1);
    let entries = rig.entries();
    let index = entries.iter().rposition(|entry| entry.ty == EntryType::ModelRequest).unwrap();
    let logged = parse_hex(entries[index].data["body_sha256"].as_str().unwrap()).unwrap();
    assert_eq!(Rebuilder.rebuild(&entries, index), Some(logged));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_change_that_waits_for_its_server_can_be_aborted() {
    // A server that accepts and never answers `GET /models`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let rig = Rig::with(vec![], |config: &mut AgentConfig, _| {
        let mut second = model(&url, Api::Openai);
        second.name = "second".into();
        config.models.insert("second".into(), second);
    })
    .await;
    let handle = rig.handle().clone();
    let change = tokio::spawn(async move { handle.set_model("second".into()).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rig.handle().state().await.unwrap().busy);
    rig.handle().abort().unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), change).await.expect("the change ends").unwrap();
    assert_eq!(error.unwrap_err().to_string(), "The model change was aborted.");
    assert!(of_type(&rig, EntryType::ModelChange).is_empty());
    let state = rig.handle().state().await.unwrap();
    assert_eq!((state.model.as_str(), state.busy), ("local", false));
    silent.abort();
}
