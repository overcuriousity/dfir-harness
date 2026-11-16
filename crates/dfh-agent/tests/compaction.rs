#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Compaction in the agent: before a request that would not fit, after an overflow answer, and on request.

mod common;

use std::time::Duration;

use common::{Rig, kinds, model};
use dfh_agent::{AgentConfig, Event, Rebuilder, RunOutcome, SUMMARY_SYSTEM};
use dfh_provider::Api;
use dfh_provider::testkit::Reply;
use dfh_session::merkle::parse_hex;
use dfh_session::{EntryType, RequestRebuilder};
use serde_json::{Value, json};

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

/// The answer of a server whose context window the request exceeds.
fn overflow() -> Reply {
    Reply::Raw {
        status: 400,
        headers: vec![("content-type".into(), "application/json".into())],
        body: json!({"error": {"message": "prompt is too long: 9000 tokens > 4096 maximum"}}).to_string(),
    }
}

fn failure() -> Reply {
    Reply::Raw { status: 500, headers: vec![("retry-after".into(), "0".into())], body: "broken".into() }
}

/// A window of 4096 tokens: the reserve is 1024, the recent part kept 1228.
fn small_window(config: &mut AgentConfig) {
    config.models.get_mut("local").unwrap().context_window = 4096;
}

/// A prompt of about `tokens` tokens that starts with `tag`.
fn long(tag: &str, tokens: usize) -> String {
    format!("{tag} {}", "abcdef ".repeat(tokens / 2))
}

fn of_type(rig: &Rig, ty: EntryType) -> Vec<Value> {
    rig.entries().into_iter().filter(|entry| entry.ty == ty).map(|entry| entry.data).collect()
}

fn outcome(events: &[Event]) -> RunOutcome {
    match events.last() {
        Some(Event::RunEnd { outcome }) => *outcome,
        other => panic!("the last event is not RunEnd: {other:?}"),
    }
}

/// The contents of the non-system messages of a Chat Completions body.
fn said(body: &Value) -> Vec<String> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] != "system")
        .map(|message| message["content"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Two runs: a short one, and one whose prompt alone is the recent part. A compaction then summarises the first.
async fn two_runs(script: Vec<Reply>, adjust: impl FnOnce(&mut AgentConfig)) -> Rig {
    let mut replies = vec![text("first answer"), text("second answer")];
    replies.extend(script);
    let mut rig = Rig::with(replies, |config, _| {
        small_window(config);
        adjust(config);
    })
    .await;
    rig.run("first question").await;
    rig.run(&long("second question", 1300)).await;
    rig
}

#[tokio::test(flavor = "multi_thread")]
async fn compaction_runs_before_a_request_that_would_exceed_the_budget() {
    let mut rig =
        Rig::with(vec![text("first answer"), text("SUMMARY"), text("answer")], |config, _| small_window(config)).await;
    rig.run("first question").await;
    let prompt = long("second question", 3100);
    let events = rig.run(&prompt).await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    let shown = kinds(&events);
    assert_eq!(
        shown[..5],
        ["run_start", "message_end", "turn_start", "compaction_start", "compaction_end"],
        "{shown:?}"
    );
    let compaction = rig.entries().into_iter().find(|entry| entry.ty == EntryType::Compaction).unwrap();
    let Some(Event::CompactionEnd { entry, tokens_before, tokens_after, error }) =
        events.iter().find(|event| matches!(event, Event::CompactionEnd { .. }))
    else {
        panic!()
    };
    assert_eq!((entry.as_ref(), error), (Some(&compaction.id), &None));
    assert!(tokens_before > tokens_after && *tokens_before > 3072, "{tokens_before} {tokens_after}");
    let kept = rig.entries().into_iter().find(|entry| entry.data.to_string().contains("second question")).unwrap();
    assert_eq!(compaction.data, json!({"summary": "SUMMARY", "first_kept": kept.id, "tokens_before": tokens_before}));
    let purposes: Vec<Value> = of_type(&rig, EntryType::ModelRequest).iter().map(|r| r["purpose"].clone()).collect();
    assert_eq!(purposes, ["turn", "compaction", "turn"]);
    let requests = rig.server.requests();
    // The request for the summary: no tools, the fixed system text, what is summarised.
    assert!(
        requests[1].get("tools").is_none_or(|tools| tools.as_array().is_some_and(Vec::is_empty)),
        "{}",
        requests[1]
    );
    assert_eq!(requests[1]["messages"][0]["content"], SUMMARY_SYSTEM);
    let asked = &said(&requests[1])[0];
    assert!(asked.starts_with("USER: first question\n\nASSISTANT: first answer\n\n"), "{asked}");
    assert!(!asked.contains("second question"));
    // The turn after it starts with the summary, then the kept part.
    assert_eq!(said(&requests[2]), ["Summary of the earlier conversation:\nSUMMARY".to_string(), prompt]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_overflow_error_compacts_once_and_retries_once() {
    let mut rig = two_runs(vec![overflow(), text("SUMMARY"), text("answer")], |_| {}).await;
    let events = rig.run("third question").await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    assert_eq!(of_type(&rig, EntryType::Compaction).len(), 1);
    let last = said(rig.server.requests().last().unwrap());
    assert_eq!(last[0], "Summary of the earlier conversation:\nSUMMARY");
    assert!(last[1].starts_with("second question") && last[3] == "third question", "{last:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_overflow_after_compaction_ends_the_run_with_a_clear_message() {
    let mut rig = two_runs(vec![overflow(), text("SUMMARY"), overflow()], |_| {}).await;
    let events = rig.run("third question").await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    let last = rig.entries().into_iter().rfind(|entry| entry.ty == EntryType::Message).unwrap().data;
    assert_eq!(last["stop"], "error");
    assert_eq!(last["error"], "The conversation does not fit the context window even after compaction.");
    assert_eq!(of_type(&rig, EntryType::Compaction).len(), 1);
    assert_eq!(rig.server.requests().len(), 5, "no third attempt");
}

#[tokio::test(flavor = "multi_thread")]
async fn overflow_with_nothing_to_cut_ends_the_run_without_a_summary_request() {
    let mut rig = Rig::new(vec![overflow()]).await;
    let events = rig.run("hi").await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    assert_eq!(rig.server.requests().len(), 1);
    let last = rig.entries().into_iter().rfind(|entry| entry.ty == EntryType::Message).unwrap().data;
    let error = last["error"].as_str().unwrap();
    assert!(
        error.starts_with("The conversation does not fit the context window of model `local`, and there is nothing")
            && error.contains("prompt is too long"),
        "{error}"
    );
    assert!(!kinds(&events).contains(&"compaction_start".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn compact_on_request_works_when_idle_and_is_refused_while_running() {
    let slow = Reply::Slow(vec!["a".into(), "b".into()], Duration::from_millis(300));
    let mut rig = two_runs(vec![text("SUMMARY"), slow], |_| {}).await;
    rig.handle().compact().await.unwrap();
    let state = rig.handle().state().await.unwrap();
    assert!(!state.busy);
    let compaction = of_type(&rig, EntryType::Compaction);
    assert_eq!(compaction[0]["summary"], "SUMMARY");
    let mut seen = Vec::new();
    while let Ok(event) = rig.events.try_recv() {
        seen.push(event);
    }
    let shown = kinds(&seen);
    assert!(shown.contains(&"compaction_start".to_string()) && shown.contains(&"compaction_end".to_string()));
    assert!(!shown.contains(&"run_start".to_string()), "{shown:?}");
    rig.handle().prompt("third question".into(), vec![]);
    let error = rig.handle().compact().await.unwrap_err();
    assert_eq!(error.to_string(), "Wait for the run to finish or abort it first.");
    rig.until_run_end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn compact_with_nothing_to_cut_is_an_error_that_says_so() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    rig.run("hi").await;
    let before = rig.entries().len();
    let error = rig.handle().compact().await.unwrap_err();
    assert_eq!(error.to_string(), "Nothing to compact yet.");
    assert_eq!(rig.entries().len(), before);
    assert_eq!(rig.server.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_summary_request_leaves_the_log_without_a_compaction_entry() {
    let rig = two_runs(vec![failure(), failure(), failure(), text("  ")], |_| {}).await;
    let error = rig.handle().compact().await.unwrap_err().to_string();
    assert!(error.starts_with("The conversation could not be compacted: ") && error.contains("500"), "{error}");
    let error = rig.handle().compact().await.unwrap_err().to_string();
    assert_eq!(error, "The conversation could not be compacted: the model returned no summary.");
    assert!(of_type(&rig, EntryType::Compaction).is_empty());
    let purposes: Vec<Value> = of_type(&rig, EntryType::ModelRequest).iter().map(|r| r["purpose"].clone()).collect();
    assert_eq!(purposes, ["turn", "turn", "compaction", "compaction"]);
    // The conversation is as it was.
    assert!(rig.handle().messages().await.unwrap().len() == 4);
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
        json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"thought-out answer"}}),
        json!({"type":"content_block_stop","index":1}),
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},
            "usage":{"output_tokens":5}}),
        json!({"type":"message_stop"}),
    ];
    Reply::Sse(frames.iter().map(Value::to_string).collect())
}

#[tokio::test(flavor = "multi_thread")]
async fn thinking_from_before_a_compaction_is_not_replayed() {
    let script = vec![text("first answer"), signed_thinking_reply(), text("SUMMARY"), text("third answer")];
    let mut rig = Rig::with(script, |config, _| {
        let url = config.models["local"].base_url.clone();
        config.models.insert("local".into(), model(&url, Api::Anthropic));
        small_window(config);
    })
    .await;
    rig.run("first question").await;
    rig.run(&long("second question", 1300)).await;
    rig.handle().compact().await.unwrap();
    rig.run("third question").await;
    // The reply with the thinking block is in the kept part, without its thinking.
    let body = rig.server.requests()[3].to_string();
    assert!(body.contains("thought-out answer") && body.contains("SUMMARY"), "{body}");
    assert!(!body.contains("c2lnbmVk") && !body.contains("let me see"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn compaction_request_hashes_rebuild_in_verify() {
    let mut rig = two_runs(
        vec![overflow(), text("SUMMARY"), text("answer"), text("fourth answer"), failure(), failure(), failure()],
        |_| {},
    )
    .await;
    rig.run(&long("third question", 1300)).await;
    rig.run(&long("fourth question", 1300)).await;
    // A compaction whose request failed is rebuilt as well.
    rig.handle().compact().await.unwrap_err();
    let entries = rig.entries();
    let requests: Vec<usize> =
        entries.iter().enumerate().filter(|(_, entry)| entry.ty == EntryType::ModelRequest).map(|(at, _)| at).collect();
    let purposes: Vec<&str> = requests.iter().map(|&at| entries[at].data["purpose"].as_str().unwrap()).collect();
    assert_eq!(purposes, ["turn", "turn", "turn", "compaction", "turn", "turn", "compaction"]);
    for index in requests {
        let logged = parse_hex(entries[index].data["body_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(Rebuilder.rebuild(&entries, index), Some(logged), "the request at {index}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_compaction_summarises_the_first_summary_too() {
    let mut rig =
        two_runs(vec![text("SUMMARY ONE"), text("third answer"), text("SUMMARY TWO"), text("fourth")], |_| {}).await;
    rig.handle().compact().await.unwrap();
    rig.run(&long("third question", 1300)).await;
    rig.handle().compact().await.unwrap();
    let requests = rig.server.requests();
    let asked = &said(&requests[4])[0];
    assert!(asked.starts_with("Earlier summary:\nSUMMARY ONE\n\nUSER: second question"), "{}", &asked[..80]);
    assert!(asked.contains("ASSISTANT: second answer") && !asked.contains("third question"));
    rig.run("fourth question").await;
    let last = said(rig.server.requests().last().unwrap());
    assert_eq!(last[0], "Summary of the earlier conversation:\nSUMMARY TWO");
    assert!(last[1].starts_with("third question") && !last.concat().contains("SUMMARY ONE"), "{last:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_overflow_with_nothing_to_summarise_does_not_claim_a_compaction() {
    // The first prompt alone is over the budget: nothing older exists, before the request or after its refusal.
    let mut rig = Rig::with(vec![overflow()], |config, _| small_window(config)).await;
    let events = rig.run(&long("only question", 3100)).await;
    assert_eq!(outcome(&events), RunOutcome::Error);
    let last = rig.entries().into_iter().rfind(|entry| entry.ty == EntryType::Message).unwrap().data;
    let error = last["error"].as_str().unwrap();
    assert!(error.contains("there is nothing older to summarise") && !error.contains("even after"), "{error}");
    assert_eq!(rig.server.requests().len(), 1);
}

fn drain(rig: &mut Rig) -> Vec<Event> {
    let mut seen = Vec::new();
    while let Ok(event) = rig.events.try_recv() {
        seen.push(event);
    }
    seen
}

async fn until(rig: &mut Rig, stop: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut events = Vec::new();
    loop {
        let event = rig.next().await;
        let done = stop(&event);
        events.push(event);
        if done {
            return events;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_compaction_ends_with_an_event_that_carries_the_error() {
    let mut rig = two_runs(vec![text("  ")], |_| {}).await;
    drain(&mut rig);
    rig.handle().compact().await.unwrap_err();
    let seen = drain(&mut rig);
    let Some(Event::CompactionEnd { entry, tokens_before, tokens_after, error }) =
        seen.iter().find(|event| matches!(event, Event::CompactionEnd { .. }))
    else {
        panic!("{seen:?}")
    };
    assert_eq!((entry, error.as_deref()), (&None, Some("the model returned no summary")));
    assert_eq!(tokens_before, tokens_after);
    let line = serde_json::to_value(seen.iter().find(|event| matches!(event, Event::CompactionEnd { .. })).unwrap());
    assert_eq!(line.unwrap()["entry"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_abort_during_a_compaction_before_a_request_ends_the_run_as_aborted() {
    let mut rig = Rig::with(vec![text("first answer"), Reply::Stall], |config, _| small_window(config)).await;
    rig.run("first question").await;
    rig.handle().prompt(long("second question", 3100), vec![]);
    until(&mut rig, |event| matches!(event, Event::CompactionStart)).await;
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    let shown = kinds(&events);
    assert!(shown.contains(&"compaction_end".to_string()), "{shown:?}");
    assert!(!shown.contains(&"warning".to_string()) && !shown.contains(&"message_start".to_string()), "{shown:?}");
    // No turn request is logged for a request that was never sent.
    let purposes: Vec<Value> = of_type(&rig, EntryType::ModelRequest).iter().map(|r| r["purpose"].clone()).collect();
    assert_eq!(purposes, ["turn", "compaction"]);
    assert_eq!(rig.handle().messages().await.unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_abort_during_a_compaction_after_an_overflow_ends_the_run_as_aborted() {
    let mut rig = two_runs(vec![overflow(), Reply::Stall], |_| {}).await;
    rig.handle().prompt("third question".into(), vec![]);
    until(&mut rig, |event| matches!(event, Event::CompactionStart)).await;
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    let Some(Event::MessageEnd { message: dfh_provider::Message::Assistant { stop, error, .. }, .. }) =
        events.iter().find(|event| matches!(event, Event::MessageEnd { .. }))
    else {
        panic!("{events:?}")
    };
    assert_eq!((*stop, error), (dfh_provider::StopReason::Aborted, &None));
}
