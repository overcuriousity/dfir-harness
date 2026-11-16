#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Branching, the tree and labels (spec 10): nothing is rewritten, the leaf moves.

mod common;

use common::Rig;
use dfh_agent::{Rebuilder, TreeNode};
use dfh_provider::testkit::Reply;
use dfh_session::merkle::parse_hex;
use dfh_session::{EntryType, VerifyOptions, verify};

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

fn exec_cat() -> Reply {
    Reply::ToolCalls(vec![("exec".into(), r#"{"argv":["cat","note.txt"]}"#.into())])
}

async fn tree(rig: &Rig) -> Vec<TreeNode> {
    rig.handle().tree().await.unwrap()
}

/// The id of the `n`th entry of type `ty`.
fn nth(rig: &Rig, ty: EntryType, n: usize) -> String {
    rig.entries().into_iter().filter(|entry| entry.ty == ty).nth(n).unwrap().id
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tree_lists_every_entry_with_its_parent_and_marks_the_current_branch() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    rig.run("hi").await;
    let nodes = tree(&rig).await;
    let entries = rig.entries();
    assert_eq!(nodes.len(), entries.len());
    for (node, entry) in nodes.iter().zip(&entries) {
        assert_eq!((&node.id, &node.parent, node.ty), (&entry.id, &entry.parent, entry.ty));
        assert!(node.on_branch && node.label.is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_summary_is_the_first_80_characters_of_what_the_entry_says() {
    let long = "x".repeat(200);
    let mut rig = Rig::new(vec![exec_cat(), text("it says\nhello")]).await;
    rig.run(&long).await;
    let summaries: Vec<String> = tree(&rig).await.into_iter().map(|node| node.summary).collect();
    assert_eq!(summaries[0], "session");
    assert_eq!(summaries[1], "x".repeat(80));
    assert_eq!(summaries[2], "model_request");
    assert_eq!(summaries[3], "→ exec cat note.txt");
    assert_eq!(summaries[4], "tool_call");
    assert!(summaries[5].starts_with("[t1 exit=0 ") && summaries[5].ends_with(']'), "{}", summaries[5]);
    assert_eq!(summaries[7], "it says hello");
}

#[tokio::test(flavor = "multi_thread")]
async fn branching_to_an_earlier_message_continues_from_there() {
    let mut rig = Rig::new(vec![text("answer A"), text("answer B"), text("answer C")]).await;
    rig.run("question A").await;
    rig.run("question B").await;
    let answer_a = nth(&rig, EntryType::Message, 1);
    rig.handle().branch(answer_a.clone()).await.unwrap();
    rig.run("question C").await;
    let entries = rig.entries();
    let question_c = entries.iter().find(|entry| entry.data.to_string().contains("question C")).unwrap();
    assert_eq!(question_c.parent.as_deref(), Some(answer_a.as_str()));
    let body = rig.server.requests()[2].to_string();
    assert!(body.contains("question A") && body.contains("answer A") && body.contains("question C"), "{body}");
    assert!(!body.contains("question B") && !body.contains("answer B"), "{body}");
    let position = |needle: &str| entries.iter().position(|entry| entry.data.to_string().contains(needle)).unwrap();
    assert!(position("answer B") < position("question C"), "the old branch stays in the log");
}

#[tokio::test(flavor = "multi_thread")]
async fn after_branching_the_old_branch_is_off_branch_in_the_tree() {
    let mut rig = Rig::new(vec![text("answer A"), text("answer B")]).await;
    rig.run("question A").await;
    rig.run("question B").await;
    rig.handle().branch(nth(&rig, EntryType::Message, 1)).await.unwrap();
    let on_branch: Vec<bool> = tree(&rig).await.iter().map(|node| node.on_branch).collect();
    // session, question A, request, answer A | question B, request, answer B
    assert_eq!(on_branch, [true, true, true, true, false, false, false]);
}

#[tokio::test(flavor = "multi_thread")]
async fn branching_back_to_the_old_leaf_restores_it() {
    let mut rig = Rig::new(vec![text("answer A"), text("answer B"), text("answer C")]).await;
    rig.run("question A").await;
    rig.run("question B").await;
    let old_leaf = rig.entries().last().unwrap().id.clone();
    rig.handle().branch(nth(&rig, EntryType::Message, 1)).await.unwrap();
    rig.handle().branch(old_leaf).await.unwrap();
    assert!(tree(&rig).await.iter().all(|node| node.on_branch));
    rig.run("question C").await;
    let body = rig.server.requests()[2].to_string();
    assert!(body.contains("answer B") && body.contains("question C"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn branching_is_refused_while_a_run_is_in_progress() {
    let mut rig =
        Rig::new(vec![Reply::Slow(vec!["a".into(), "b".into()], std::time::Duration::from_millis(300))]).await;
    let session = nth(&rig, EntryType::Session, 0);
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    let error = rig.handle().branch(session.clone()).await.unwrap_err();
    assert_eq!(error.to_string(), "Wait for the run to finish or abort it first.");
    rig.until_run_end().await;
    rig.handle().branch(session).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn branching_to_an_unknown_entry_is_refused() {
    let rig = Rig::new(vec![]).await;
    let error = rig.handle().branch("deadbeef".into()).await.unwrap_err();
    assert_eq!(error.to_string(), "No entry of this session has the id `deadbeef`.");
    let error = rig.handle().label("deadbeef".into(), Some("x".into())).await.unwrap_err();
    assert_eq!(error.to_string(), "No entry of this session has the id `deadbeef`.");
    assert_eq!(rig.entries().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_label_is_an_entry_and_shows_on_its_target() {
    let mut rig = Rig::new(vec![text("hello"), text("again")]).await;
    rig.run("hi").await;
    let target = nth(&rig, EntryType::Message, 1);
    rig.handle().label(target.clone(), Some("found it".into())).await.unwrap();
    let label = rig.entries().into_iter().rfind(|entry| entry.ty == EntryType::Label).unwrap();
    assert_eq!(label.data, serde_json::json!({"target": target, "label": "found it"}));
    let nodes = tree(&rig).await;
    let labelled: Vec<(&str, Option<&str>)> = nodes
        .iter()
        .filter(|node| node.label.is_some())
        .map(|node| (node.id.as_str(), node.label.as_deref()))
        .collect();
    assert_eq!(labelled, [(target.as_str(), Some("found it"))]);
    // The newest label of a target wins, and a label is no part of the conversation.
    rig.handle().label(target.clone(), Some("the key".into())).await.unwrap();
    assert_eq!(tree(&rig).await.iter().find(|node| node.id == target).unwrap().label.as_deref(), Some("the key"));
    rig.run("more").await;
    let body = rig.server.requests()[1].to_string();
    assert!(!body.contains("found it") && !body.contains("the key"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_null_label_removes_the_label() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    rig.run("hi").await;
    let target = nth(&rig, EntryType::Message, 0);
    rig.handle().label(target.clone(), Some("start".into())).await.unwrap();
    rig.handle().label(target.clone(), None).await.unwrap();
    assert!(tree(&rig).await.iter().all(|node| node.label.is_none()));
    let labels: Vec<_> = rig.entries().into_iter().filter(|entry| entry.ty == EntryType::Label).collect();
    assert_eq!(labels.len(), 2, "the removal is an entry too");
    assert_eq!(labels[1].data, serde_json::json!({"target": target, "label": null}));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_branched_session_verifies_and_its_request_hashes_rebuild() {
    let mut rig = Rig::new(vec![exec_cat(), text("answer A"), text("answer B"), exec_cat(), text("answer C")]).await;
    rig.run("question A").await;
    rig.run("question B").await;
    rig.handle().branch(nth(&rig, EntryType::Message, 2)).await.unwrap();
    rig.handle().label(nth(&rig, EntryType::Message, 0), Some("start".into())).await.unwrap();
    rig.run("question C").await;
    let (_dirs, session_dir) = rig.into_dirs().await;
    let entries = dfh_session::read_entries(&session_dir).unwrap();
    let requests: Vec<usize> =
        entries.iter().enumerate().filter(|(_, entry)| entry.ty == EntryType::ModelRequest).map(|(at, _)| at).collect();
    assert_eq!(requests.len(), 5);
    for index in requests {
        let logged = parse_hex(entries[index].data["body_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(common::rebuilt(&entries, index), Some(logged), "the request at {index}");
    }
    let report =
        verify(&session_dir, &VerifyOptions { gpg: None, seal_dir: None, rebuilder: Some(&Rebuilder) }).unwrap();
    assert_eq!(report.exit_code(), 0, "{}", report.render(true));
    assert!(!report.render(true).contains("request_"), "{}", report.render(true));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_counts_the_context_of_the_branch_the_leaf_is_on() {
    let mut rig = Rig::new(vec![text("answer A")]).await;
    rig.run("question A").await;
    let context_tokens = |rig: &Rig| {
        let handle = rig.handle().clone();
        async move { handle.state().await.unwrap().context_tokens }
    };
    // The fake server reports 100 tokens in and 20 out.
    assert_eq!((context_tokens(&rig).await, context_tokens(&rig).await), (120, 120));
    rig.handle().branch(nth(&rig, EntryType::Message, 0)).await.unwrap();
    assert_eq!(context_tokens(&rig).await, 3, "the question alone, estimated");
    rig.handle().label(nth(&rig, EntryType::Session, 0), Some("start".into())).await.unwrap();
    assert_eq!(context_tokens(&rig).await, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_label_written_during_a_run_is_kept_and_the_run_goes_on() {
    let slow = Reply::Slow(vec!["a".into(), "b".into()], std::time::Duration::from_millis(300));
    let mut rig = Rig::new(vec![slow, text("again")]).await;
    let session = nth(&rig, EntryType::Session, 0);
    rig.handle().prompt("hi".into(), vec![]).unwrap();
    while !matches!(rig.next().await, dfh_agent::Event::MessageStart { .. }) {}
    rig.handle().label(session.clone(), Some("start".into())).await.unwrap();
    let events = rig.until_run_end().await;
    assert!(matches!(events.last(), Some(dfh_agent::Event::RunEnd { outcome: dfh_agent::RunOutcome::Done })));
    assert_eq!(tree(&rig).await.iter().find(|node| node.id == session).unwrap().label.as_deref(), Some("start"));
    assert_eq!(rig.handle().messages().await.unwrap().len(), 2);
    rig.run("more").await;
    let body = rig.server.requests()[1].to_string();
    assert!(body.contains("ab") && !body.contains("start"), "{body}");
    let (_dirs, session_dir) = rig.into_dirs().await;
    let entries = dfh_session::read_entries(&session_dir).unwrap();
    for (index, entry) in entries.iter().enumerate().filter(|(_, entry)| entry.ty == EntryType::ModelRequest) {
        let logged = parse_hex(entry.data["body_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(common::rebuilt(&entries, index), Some(logged), "the request at {index}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_message_is_reported_once_its_entry_is_written() {
    let mut rig = Rig::new(vec![text("hello")]).await;
    let events = rig.run("hi").await;
    let user = dfh_provider::Message::User { content: vec![dfh_provider::Block::Text { text: "hi".into() }] };
    assert_eq!(events[0], dfh_agent::Event::RunStart);
    assert_eq!(events[1], dfh_agent::Event::MessageEnd { entry: nth(&rig, EntryType::Message, 0), message: user });
}

#[tokio::test(flavor = "multi_thread")]
async fn the_replay_of_a_branch_is_what_a_live_session_reported_of_it() {
    use dfh_agent::Event;
    let mut rig = Rig::new(vec![exec_cat(), text("answer A"), text("answer B"), text("answer C")]).await;
    let mut live = rig.run("question A").await;
    let kept = live.len();
    live.extend(rig.run("question B").await);
    let lasting =
        |event: &Event| matches!(event, Event::MessageEnd { .. } | Event::ToolStart { .. } | Event::ToolEnd { .. });
    let all: Vec<Event> = live.iter().filter(|event| lasting(event)).cloned().collect();
    assert_eq!(rig.handle().replay().await.unwrap(), all);
    assert!(all.iter().any(|event| matches!(event, Event::ToolEnd { .. })), "{all:?}");
    // After a branch the replay is the new branch's.
    rig.handle().branch(nth(&rig, EntryType::Message, 2)).await.unwrap();
    let first: Vec<Event> = live[..kept].iter().filter(|event| lasting(event)).cloned().collect();
    assert_eq!(rig.handle().replay().await.unwrap(), first);
}
