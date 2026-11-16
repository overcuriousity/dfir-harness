#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Abort (spec 10): the model stream is dropped, the worker's process tree killed, the queues cleared.

mod common;

use std::time::{Duration, Instant};

use common::{Rig, kinds, types};
use dfh_agent::{Answer, Event, RunOutcome};
use dfh_provider::testkit::Reply;
use dfh_session::EntryType;
use serde_json::{Value, json};

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

/// A reply whose second piece comes after ten seconds: only an abort ends it sooner.
fn stalling(first: &str) -> Reply {
    Reply::Slow(vec![first.into(), "lo".into()], Duration::from_secs(10))
}

fn calls(list: &[&str]) -> Reply {
    Reply::ToolCalls(list.iter().map(|args| ("exec".to_string(), args.to_string())).collect())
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

fn outcome(events: &[Event]) -> RunOutcome {
    match events.last() {
        Some(Event::RunEnd { outcome }) => *outcome,
        other => panic!("the last event is not RunEnd: {other:?}"),
    }
}

fn of_type(rig: &Rig, ty: EntryType) -> Vec<Value> {
    rig.entries().into_iter().filter(|entry| entry.ty == ty).map(|entry| entry.data).collect()
}

/// A sleep no other test starts, and the call that runs two of them under a shell.
fn sleepers() -> (String, String) {
    let marker = format!("300.{}", std::process::id());
    let script = format!("sleep {marker} & sleep {marker} & wait");
    (marker, json!({"argv": ["sh", "-c", script]}).to_string())
}

/// The processes whose command line names `marker`.
fn running(marker: &str) -> usize {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| std::fs::read(entry.ok()?.path().join("cmdline")).ok())
        .filter(|cmdline| String::from_utf8_lossy(cmdline).contains(marker))
        .count()
}

/// Starts a run whose first call sleeps, approves it and waits until it runs.
async fn sleeping_call(script: Vec<Reply>) -> (Rig, String) {
    let (marker, call) = sleepers();
    let mut replies = vec![calls(&[&call, r#"{"argv":["cat","note.txt"]}"#])];
    replies.extend(script);
    let mut rig = Rig::with(replies, |config, _| config.interactive_approvals = true).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    let asked = until(&mut rig, |event| matches!(event, Event::ApprovalRequest { .. })).await;
    let Some(Event::ApprovalRequest { question }) = asked.last() else { panic!() };
    rig.handle().answer(question.id.clone(), Answer::Once);
    until(&mut rig, |event| matches!(event, Event::ToolStart { .. })).await;
    let started = Instant::now();
    while running(&marker) < 2 {
        assert!(started.elapsed() < Duration::from_secs(20), "the sleeps did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (rig, marker)
}

#[tokio::test(flavor = "multi_thread")]
async fn aborting_a_streaming_reply_logs_the_partial_message_as_aborted() {
    let mut rig = Rig::new(vec![stalling("Hel")]).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    let started = Instant::now();
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    let message = of_type(&rig, EntryType::Message).pop().unwrap();
    assert_eq!(message["stop"], "aborted");
    assert_eq!(message["content"], json!([{"type": "text", "text": "Hel"}]));
}

#[tokio::test(flavor = "multi_thread")]
async fn aborting_a_running_tool_kills_its_process_tree() {
    let (mut rig, marker) = sleeping_call(vec![]).await;
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    let result = of_type(&rig, EntryType::ToolResult).pop().unwrap();
    assert_eq!((result["is_error"].as_bool(), result["text"].as_str()), (Some(true), Some("[t1 aborted]")));
    let started = Instant::now();
    while running(&marker) > 0 {
        assert!(started.elapsed() < Duration::from_secs(2), "{} processes survive the abort", running(&marker));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_remaining_tool_calls_of_the_message_do_not_run() {
    let (mut rig, _) = sleeping_call(vec![]).await;
    rig.handle().abort().unwrap();
    rig.until_run_end().await;
    let calls = of_type(&rig, EntryType::ToolCall);
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(rig.server.requests().len(), 1, "no request after the abort");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_request_answers_the_unrun_calls_as_aborted() {
    let (mut rig, _) = sleeping_call(vec![text("fine")]).await;
    rig.handle().abort().unwrap();
    rig.until_run_end().await;
    let events = rig.run("what happened?").await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    let messages = rig.server.requests()[1]["messages"].as_array().unwrap().clone();
    let results: Vec<&str> =
        messages.iter().filter(|m| m["role"] == "tool").map(|m| m["content"].as_str().unwrap()).collect();
    assert_eq!(results, ["[t1 aborted]", "Aborted before this call ran."]);
    assert_eq!(messages.last().unwrap()["content"], "what happened?");
}

#[tokio::test(flavor = "multi_thread")]
async fn aborting_during_a_retry_wait_ends_the_run_at_once() {
    let busy = Reply::Raw { status: 503, headers: vec![("retry-after".into(), "30".into())], body: "busy".into() };
    let mut rig = Rig::new(vec![busy]).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::Retry { .. })).await;
    let started = Instant::now();
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    assert_eq!(rig.server.requests().len(), 1);
    assert_eq!(of_type(&rig, EntryType::Message).pop().unwrap()["stop"], "aborted");
}

#[tokio::test(flavor = "multi_thread")]
async fn aborting_a_pending_approval_withdraws_the_question() {
    let script = vec![calls(&[r#"{"argv":["sh","-c","true"]}"#])];
    let mut rig = Rig::with(script, |config, _| config.interactive_approvals = true).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    let asked = until(&mut rig, |event| matches!(event, Event::ApprovalRequest { .. })).await;
    let Some(Event::ApprovalRequest { question }) = asked.last() else { panic!() };
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    let resolved = events.iter().find_map(|event| match event {
        Event::ApprovalResolved { id, answer } => Some((id.clone(), answer.clone())),
        _ => None,
    });
    assert_eq!(resolved, Some((question.id.clone(), "withdrawn".to_string())));
    assert_eq!(of_type(&rig, EntryType::Approval)[0]["answer"], "withdrawn");
    let result = of_type(&rig, EntryType::ToolResult)[0]["text"].as_str().unwrap().to_string();
    assert_eq!(result, "[t1 denied]\nThe question was withdrawn because the call was aborted.");
    assert_eq!(of_type(&rig, EntryType::ToolCall)[0]["policy"]["by"], "withdrawn");
}

#[tokio::test(flavor = "multi_thread")]
async fn abort_clears_both_queues() {
    let mut rig = Rig::new(vec![stalling("Hel"), text("never")]).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().steer("s".into()).unwrap();
    rig.handle().follow_up("f".into()).unwrap();
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(outcome(&events), RunOutcome::Aborted);
    let queues: Vec<&Event> = events.iter().filter(|event| matches!(event, Event::Queue { .. })).collect();
    assert_eq!(queues.last(), Some(&&Event::Queue { steering: 0, follow_ups: 0 }));
    let state = rig.handle().state().await.unwrap();
    assert_eq!((state.busy, state.steering, state.follow_ups), (false, 0, 0));
    assert_eq!(rig.server.requests().len(), 1, "neither queued message was sent");
    assert_eq!(types(&rig.entries())[1..], ["message", "model_request", "message"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn abort_while_idle_does_nothing_and_succeeds() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    rig.handle().abort().unwrap();
    assert_eq!(rig.entries().len(), 1);
    assert!(rig.events.try_recv().is_err(), "no event");
    assert_eq!(outcome(&rig.run("hi").await), RunOutcome::Done);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_prompt_after_an_abort_starts_a_normal_run() {
    let mut rig = Rig::new(vec![stalling("Hel"), text("hello again")]).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().abort().unwrap();
    rig.handle().prompt("again".into(), vec![]).unwrap();
    assert_eq!(outcome(&rig.until_run_end().await), RunOutcome::Aborted);
    let events = rig.until_run_end().await;
    assert_eq!(outcome(&events), RunOutcome::Done);
    assert_eq!(kinds(&events).iter().filter(|kind| *kind == "run_start").count(), 1);
    let last = of_type(&rig, EntryType::Message).pop().unwrap();
    assert_eq!(last["content"], json!([{"type": "text", "text": "hello again"}]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_aborted_run_is_still_sealed_when_idle() {
    let mut rig = Rig::new(vec![stalling("Hel")]).await;
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().abort().unwrap();
    let events = rig.until_run_end().await;
    let sealed = events.iter().find_map(|event| match event {
        Event::Sealed { tree_size, .. } => Some(*tree_size),
        _ => None,
    });
    assert_eq!(sealed, Some(rig.entries().len() as u64));
}
