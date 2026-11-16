#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Steering and follow-up messages (spec 10): what reaches a running agent, and when.

mod common;

use std::time::Duration;

use common::{Rig, kinds, types};
use dfh_agent::{Answer, Event, RunOutcome};
use dfh_provider::testkit::Reply;
use dfh_session::EntryType;
use serde_json::Value;

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

fn slow(t: &str) -> Reply {
    Reply::Slow(vec![t.into(), "!".into()], Duration::from_millis(400))
}

fn calls(list: &[&str]) -> Reply {
    Reply::ToolCalls(list.iter().map(|args| ("exec".to_string(), args.to_string())).collect())
}

/// The texts of the user messages in the log, in order.
fn user_messages(rig: &Rig) -> Vec<String> {
    rig.entries()
        .into_iter()
        .filter(|entry| entry.ty == EntryType::Message && entry.data["role"] == "user")
        .map(|entry| entry.data["content"][0]["text"].as_str().unwrap().to_string())
        .collect()
}

/// The contents of the user and assistant messages of a Chat Completions body.
fn said(body: &Value) -> Vec<String> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == "user" || message["role"] == "assistant")
        .map(|message| message["content"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Events up to and including the first that `stop` accepts.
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

fn queue_events(events: &[Event]) -> Vec<(usize, usize)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Queue { steering, follow_ups } => Some((*steering, *follow_ups)),
            _ => None,
        })
        .collect()
}

fn count(events: &[Event], kind: &str) -> usize {
    kinds(events).iter().filter(|shown| *shown == kind).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_steering_message_is_injected_after_the_current_tool_calls() {
    let script = vec![calls(&[r#"{"argv":["sh","-c","true"]}"#, r#"{"argv":["cat","note.txt"]}"#]), text("ok")];
    let mut rig = Rig::with(script, |config, _| config.interactive_approvals = true).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    // The first call waits for its approval: the run is in the middle of the message's calls.
    let asked = until(&mut rig, |event| matches!(event, Event::ApprovalRequest { .. })).await;
    let Some(Event::ApprovalRequest { question }) = asked.last() else { panic!() };
    rig.handle().steer("also check b".into()).unwrap();
    rig.handle().answer(question.id.clone(), Answer::Once);
    let events = rig.until_run_end().await;
    assert!(matches!(events.last(), Some(Event::RunEnd { outcome: RunOutcome::Done })));
    assert_eq!(
        types(&rig.entries())[1..],
        [
            "message",
            "model_request",
            "message",
            "approval",
            "tool_call",
            "tool_result",
            "tool_call",
            "tool_result",
            "message",
            "model_request",
            "message"
        ]
    );
    assert_eq!(user_messages(&rig), ["go", "also check b"]);
    let second = &rig.server.requests()[1]["messages"];
    assert_eq!(second.as_array().unwrap().last().unwrap()["content"], "also check b");
    assert_eq!(count(&events, "tool_end"), 2, "both calls ran");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_steering_message_during_a_final_answer_starts_another_turn() {
    let mut rig = Rig::new(vec![slow("first"), text("second")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().steer("and then?".into()).unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(count(&events, "run_end"), 1);
    assert_eq!(count(&events, "turn_start"), 1, "one more turn of the same run, after the one that was streaming");
    assert_eq!(
        types(&rig.entries())[1..],
        ["message", "model_request", "message", "message", "model_request", "message"]
    );
    assert_eq!(said(&rig.server.requests()[1]), ["go", "first!", "and then?"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn several_steering_messages_are_injected_together_in_order() {
    let mut rig = Rig::new(vec![slow("first"), text("second")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    for message in ["one", "two", "three"] {
        rig.handle().steer(message.into()).unwrap();
    }
    rig.until_run_end().await;
    assert_eq!(said(&rig.server.requests()[1]), ["go", "first!", "one", "two", "three"]);
    assert_eq!(rig.server.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn steering_while_idle_starts_a_run() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    rig.handle().steer("hi".into()).unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(kinds(&events)[0], "run_start");
    assert!(queue_events(&events).is_empty(), "a message that starts a run at once never waits");
    assert_eq!(user_messages(&rig), ["hi"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follow_up_runs_after_the_current_run_would_have_ended() {
    let mut rig = Rig::new(vec![slow("first"), text("second")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().follow_up("next".into()).unwrap();
    let events = rig.until_run_end().await;
    assert_eq!((count(&events, "run_end"), count(&events, "message_end")), (1, 3));
    assert_eq!(user_messages(&rig), ["go", "next"]);
    assert_eq!(said(&rig.server.requests()[1]), ["go", "first!", "next"]);
    assert_eq!(rig.handle().state().await.unwrap().follow_ups, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn follow_ups_are_taken_one_at_a_time_in_order() {
    let mut rig = Rig::new(vec![slow("first"), text("second"), text("third")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().follow_up("a".into()).unwrap();
    rig.handle().follow_up("b".into()).unwrap();
    assert_eq!(rig.handle().state().await.unwrap().follow_ups, 2);
    let events = rig.until_run_end().await;
    assert_eq!(queue_events(&events), [(0, 1), (0, 2), (0, 1), (0, 0)]);
    let requests = rig.server.requests();
    assert_eq!(said(&requests[1]), ["go", "first!", "a"]);
    assert_eq!(said(&requests[2]), ["go", "first!", "a", "second", "b"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prompt_while_busy_is_queued_as_a_follow_up() {
    let mut rig = Rig::new(vec![slow("first"), text("second")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().prompt("later".into(), vec![]).unwrap();
    let state = rig.handle().state().await.unwrap();
    assert_eq!((state.busy, state.steering, state.follow_ups), (true, 0, 1));
    let events = rig.until_run_end().await;
    assert_eq!(queue_events(&events), [(0, 1), (0, 0)]);
    assert_eq!(user_messages(&rig), ["go", "later"]);
    assert_eq!(count(&events, "run_end"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_queue_event_reports_both_counts_on_every_change() {
    let mut rig = Rig::new(vec![slow("first"), text("second"), text("third")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().steer("s".into()).unwrap();
    rig.handle().follow_up("f".into()).unwrap();
    let events = rig.until_run_end().await;
    assert_eq!(queue_events(&events), [(1, 0), (1, 1), (0, 1), (0, 0)]);
    // Steering goes first; the follow-up waits until the run would end.
    assert_eq!(user_messages(&rig), ["go", "s", "f"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_steering_message_sent_as_the_run_ends_is_not_lost() {
    const ROUNDS: usize = 200;
    let mut rig = Rig::with((0..=ROUNDS).map(|n| text(&format!("answer {n}"))).collect(), |config, _| {
        config.seal_on_idle = false;
    })
    .await;
    rig.handle().prompt("m0".into(), vec![]).unwrap();
    for round in 1..=ROUNDS {
        // The final answer of a turn: the run is about to end, or has just ended.
        until(&mut rig, |event| {
            matches!(event, Event::MessageEnd { message: dfh_provider::Message::Assistant { .. }, .. })
        })
        .await;
        rig.handle().steer(format!("m{round}")).unwrap();
    }
    until(&mut rig, |event| {
        matches!(event, Event::MessageEnd { message: dfh_provider::Message::Assistant { .. }, .. })
    })
    .await;
    until(&mut rig, |event| matches!(event, Event::RunEnd { .. })).await;
    let expected: Vec<String> = (0..=ROUNDS).map(|n| format!("m{n}")).collect();
    assert_eq!(user_messages(&rig), expected);
    assert_eq!(rig.server.requests().len(), ROUNDS + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_idle_seal_is_made_once_after_the_queues_are_empty() {
    let mut rig = Rig::new(vec![slow("first"), text("second"), text("third")]).await;
    rig.handle().prompt("go".into(), vec![]).unwrap();
    until(&mut rig, |event| matches!(event, Event::MessageDelta { .. })).await;
    rig.handle().steer("s".into()).unwrap();
    rig.handle().follow_up("f".into()).unwrap();
    let events = rig.until_run_end().await;
    let shown = kinds(&events);
    assert_eq!(count(&events, "sealed"), 1);
    assert_eq!(shown[shown.len() - 2..], ["sealed", "run_end"]);
    let Some(Event::Sealed { tree_size, .. }) = events.iter().find(|event| matches!(event, Event::Sealed { .. }))
    else {
        panic!()
    };
    assert_eq!(*tree_size, rig.entries().len() as u64);
}
