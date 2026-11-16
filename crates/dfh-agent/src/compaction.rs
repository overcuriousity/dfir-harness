//! Compaction (spec 10): the older part of the branch is replaced, in the context only, by a summary the model
//! writes. The log keeps everything; a `compaction` entry says where the kept part starts.
//!
//! What is summarised and the request that asks for the summary are functions of the branch and the context
//! window alone, so that `verify` rebuilds a compaction's request as it rebuilds a turn's. The two fixed texts
//! and the layout of the request are part of builder version `CONTEXT_BUILDER_VERSION`.

use dfh_provider::{Block, Message, Request, estimate_tokens};
use dfh_session::{Entry, EntryType};
use serde::{Deserialize, Serialize};

use crate::context::estimate;

pub const SUMMARY_SYSTEM: &str = "You summarise a working session so that it can continue with less context. \
You do not continue the session and you do not call tools.";
pub const SUMMARY_INSTRUCTION: &str = "Write the summary now. Keep: the user's goals and constraints; what was \
examined and where it is (full paths); every finding together with the tool result id it rests on, like [t12]; \
what failed and why; what is still open and the next step. Leave out pleasantries and anything already superseded. \
Answer with the summary only.";

/// A tool result is summarised from its start: the whole of it stays in the log under its id. Without a bound
/// the request for the summary could itself exceed the window it is meant to relieve.
const RESULT_CHARS: usize = 2000;
const EARLIER: &str = "Earlier summary:\n";
const MAX_RESERVE: u64 = 16384;
const MAX_KEEP_RECENT: u64 = 20000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub window: u64,
    pub reserve: u64,
    pub keep_recent: u64,
}

/// The `compaction` payload (I3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CompactionEntry {
    pub summary: String,
    /// The id of the first entry of the kept part.
    pub first_kept: String,
    /// No request depends on it, so an entry without it is read like any other.
    #[serde(default)]
    pub tokens_before: u64,
}

/// The newest compaction of a branch, as every reader of the branch takes it.
pub(crate) struct NewestCompaction {
    /// The index of the `compaction` entry.
    pub entry: usize,
    /// The index of the first entry of the kept part.
    pub start: usize,
    pub summary: String,
}

/// `None` without a compaction on `branch`, and when its newest one does not parse: the context is then the
/// whole branch.
pub(crate) fn newest_compaction(branch: &[&Entry]) -> Option<NewestCompaction> {
    let entry = branch.iter().rposition(|entry| entry.ty == EntryType::Compaction)?;
    let compaction = CompactionEntry::deserialize(&branch[entry].data).ok()?;
    let start = branch[..entry].iter().position(|kept| kept.id == compaction.first_kept).unwrap_or(entry + 1);
    Some(NewestCompaction { entry, start, summary: compaction.summary })
}

/// The reserve is the smaller of 16384 and a quarter of the window; the recent part kept is the smaller of 20000
/// and 30 percent of the window.
pub fn budget(context_window: u64) -> Budget {
    Budget {
        window: context_window,
        reserve: MAX_RESERVE.min(context_window / 4),
        keep_recent: MAX_KEEP_RECENT.min(context_window * 3 / 10),
    }
}

pub fn needs_compaction(tokens: u64, budget: &Budget) -> bool {
    tokens > budget.window - budget.reserve
}

/// The index on `branch` of the first entry to keep, or `None` when nothing can be cut: the newest entries whose
/// estimates add up to the recent budget are kept, and the cut lands on the `message` entry at or before that
/// point, so that no tool result is kept without the message that called for it.
pub fn cut_point(branch: &[&Entry], budget: &Budget) -> Option<usize> {
    let start = context_start(branch).0;
    let mut kept = 0;
    let mut cut = None;
    for index in (start..branch.len()).rev() {
        kept += cost(branch[index]);
        if kept >= budget.keep_recent {
            cut = Some(index);
            break;
        }
    }
    let cut = (start..=cut?).rev().find(|&index| branch[index].ty == EntryType::Message)?;
    // Without something said before the cut there is nothing to summarise.
    branch[start..cut].iter().any(|entry| cost(entry) > 0).then_some(cut)
}

/// The request that asks for the summary of `to_summarise`, entries of a branch in order.
pub fn summary_request(to_summarise: &[&Entry], previous_summary: Option<&str>) -> Request {
    let mut parts: Vec<String> = previous_summary.map(|summary| format!("{EARLIER}{summary}")).into_iter().collect();
    for entry in to_summarise {
        match entry.ty {
            EntryType::Message => {
                if let Ok(message) = Message::deserialize(&entry.data) {
                    parts.extend(said(&message));
                }
            }
            EntryType::ToolResult => {
                if let Some(text) = entry.data["text"].as_str() {
                    let (header, body) = text.split_once('\n').unwrap_or((text, ""));
                    let image = if entry.data["image"].is_object() { "\n[image]" } else { "" };
                    let body = clip(body, entry.data["call"].as_str().unwrap_or_default());
                    parts.push(format!("TOOL RESULT {header}: {body}{image}"));
                }
            }
            _ => {}
        }
    }
    parts.push(SUMMARY_INSTRUCTION.to_owned());
    Request {
        system: SUMMARY_SYSTEM.to_owned(),
        messages: vec![Message::User { content: vec![Block::Text { text: parts.join("\n\n") }] }],
        tools: Vec::new(),
    }
}

fn clip(body: &str, call: &str) -> String {
    let chars = body.chars().count();
    if chars <= RESULT_CHARS {
        return body.to_owned();
    }
    let kept: String = body.chars().take(RESULT_CHARS).collect();
    format!("{kept} [… {} more characters; the full result is [{call}]]", chars - RESULT_CHARS)
}

/// What a compaction of `branch` would do for a model with `context_window`: the request for the summary and the
/// index of the first entry kept; `None` when nothing can be cut.
pub(crate) fn plan(branch: &[&Entry], context_window: u64) -> Option<(Request, usize)> {
    let cut = cut_point(branch, &budget(context_window))?;
    let (start, previous) = context_start(branch);
    Some((summary_request(&branch[start..cut], previous.as_deref()), cut))
}

/// Where the context of `branch` starts, and the summary before it: the kept part of the newest compaction, or
/// the root.
fn context_start(branch: &[&Entry]) -> (usize, Option<String>) {
    newest_compaction(branch).map_or((0, None), |compacted| (compacted.start, Some(compacted.summary)))
}

/// The estimate of what an entry adds to the context.
fn cost(entry: &Entry) -> u64 {
    match entry.ty {
        EntryType::Message => Message::deserialize(&entry.data).map_or(0, |message| estimate(&message)),
        EntryType::ToolResult => {
            let chars = entry.data["text"].as_str().map_or(0, |text| text.chars().count());
            estimate_tokens(chars, usize::from(entry.data["image"].is_object()))
        }
        _ => 0,
    }
}

/// A message as lines of the summary request; thinking is left out and an image is named only.
fn said(message: &Message) -> Vec<String> {
    let (speaker, content) = match message {
        Message::User { content } => ("USER", content),
        Message::Assistant { content, .. } => ("ASSISTANT", content),
        Message::ToolResult { content, .. } => ("TOOL RESULT", content),
    };
    let mut text = Vec::new();
    let mut calls = Vec::new();
    for block in content {
        match block {
            Block::Text { text: said } => text.push(said.clone()),
            Block::Image { .. } => text.push("[image]".to_owned()),
            Block::ToolCall { name, arguments, .. } => calls.push(format!("TOOL CALL {name}: {arguments}")),
            Block::Thinking { .. } => {}
        }
    }
    let mut out = Vec::new();
    if !text.is_empty() {
        out.push(format!("{speaker}: {}", text.join("\n")));
    }
    out.extend(calls);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::context::tests::{Log, assistant, assistant_with, png, text_block, thinking, tool_call, user};
    use dfh_provider::{StopReason, Usage};
    use serde_json::json;

    /// About `tokens` tokens of text.
    fn words(tokens: usize) -> String {
        "abcdef ".repeat(tokens / 2)
    }

    fn kept_tokens(branch: &[&Entry], cut: usize) -> u64 {
        branch[cut..].iter().map(|entry| cost(entry)).sum()
    }

    #[test]
    fn the_budget_follows_the_spec() {
        assert_eq!(budget(65536), Budget { window: 65536, reserve: 16384, keep_recent: 19660 });
        assert_eq!(budget(200_000), Budget { window: 200_000, reserve: 16384, keep_recent: 20000 });
        assert_eq!(budget(8192), Budget { window: 8192, reserve: 2048, keep_recent: 2457 });
    }

    #[test]
    fn compaction_is_needed_above_the_window_minus_the_reserve() {
        let b = budget(65536);
        assert!(!needs_compaction(49152, &b));
        assert!(needs_compaction(49153, &b));
    }

    #[test]
    fn the_cut_keeps_about_the_recent_budget_and_lands_on_a_message() {
        let mut log = Log::new();
        for _ in 0..40 {
            log.message(user(&words(500)));
            log.message(assistant(vec![text_block(&words(500))]));
        }
        let branch = log.branch();
        let budget = budget(65536);
        let cut = cut_point(&branch, &budget).unwrap();
        assert_eq!(branch[cut].ty, EntryType::Message);
        let kept = kept_tokens(&branch, cut);
        assert!((19660..19660 + 1000).contains(&kept), "{kept}");
    }

    #[test]
    fn the_cut_never_separates_a_tool_result_from_its_call() {
        let mut log = Log::new();
        log.message(user(&words(3000)));
        log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()));
        log.call("t1", "c1", "read");
        // The boundary of the recent budget falls inside this result.
        log.result("t1", &format!("[t1 ok]\n{}", words(1500)), None);
        log.message(assistant(vec![text_block(&words(1500))]));
        let branch = log.branch();
        let cut = cut_point(&branch, &budget(8192)).unwrap();
        assert_eq!(cut, 2, "the assistant message that made the call");
        // The same when the boundary is the `tool_call` entry itself.
        let mut log = Log::new();
        log.message(user(&words(3000)));
        log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()));
        log.call("t1", "c1", "read");
        log.result("t1", &format!("[t1 ok]\n{}", words(2460)), None);
        assert_eq!(cut_point(&log.branch(), &budget(8192)), Some(2));
    }

    #[test]
    fn a_branch_that_is_all_recent_cannot_be_cut() {
        let mut log = Log::new();
        log.message(user(&words(500)));
        log.message(assistant(vec![text_block(&words(500))]));
        assert_eq!(cut_point(&log.branch(), &budget(65536)), None);
        // One entry that fills the budget by itself, with nothing before it.
        let mut log = Log::new();
        log.message(user(&words(30000)));
        assert_eq!(cut_point(&log.branch(), &budget(65536)), None);
    }

    #[test]
    fn the_cut_never_reaches_before_the_previous_compaction() {
        let mut log = Log::new();
        log.message(user(&words(30000)));
        log.message(assistant(vec![text_block(&words(30000))]));
        let kept = log.message(user(&words(100)));
        log.message(assistant(vec![text_block(&words(100))]));
        log.push(EntryType::Compaction, json!({"summary": "S", "first_kept": kept, "tokens_before": 1}));
        // All of the context is recent: the large entries before the kept part do not count.
        assert_eq!(cut_point(&log.branch(), &budget(8192)), None);
        log.message(user(&words(1500)));
        log.message(assistant(vec![text_block(&words(1500))]));
        let branch = log.branch();
        let cut = cut_point(&branch, &budget(8192)).unwrap();
        assert_eq!(cut, 6, "the user message after the compaction");
        let (request, planned) = plan(&branch, 8192).unwrap();
        assert_eq!(planned, cut);
        let Message::User { content } = &request.messages[0] else { panic!() };
        let Block::Text { text } = &content[0] else { panic!() };
        assert!(text.starts_with("Earlier summary:\nS\n\nUSER: abcdef "), "{}", &text[..60]);
        assert!(!text.contains(&words(30000)));
    }

    #[test]
    fn a_compaction_entry_means_the_same_to_the_next_turn_and_to_the_next_compaction() {
        let mut log = Log::new();
        log.message(user(&words(30000)));
        let kept = log.message(user(&words(100)));
        log.message(assistant(vec![text_block(&words(100))]));
        // Without `tokens_before`, which neither reader needs.
        log.push(EntryType::Compaction, json!({"summary": "S", "first_kept": kept}));
        log.message(user(&words(1500)));
        log.message(assistant(vec![text_block(&words(1500))]));
        let branch = log.branch();
        let model = crate::context::tests::model(dfh_provider::Api::Openai, true);
        let options = crate::context::BuildOptions {
            system_prompt: "S",
            profile: crate::policy::Profile::Analysis,
            model: &model,
            replay_thinking: true,
        };
        let turn = crate::context::build_request(&branch, &options);
        assert_eq!(turn.messages[..2], [user("Summary of the earlier conversation:\nS"), user(&words(100))]);
        let (request, cut) = plan(&branch, 8192).unwrap();
        assert_eq!(cut, 5);
        let Message::User { content } = &request.messages[0] else { panic!() };
        let Block::Text { text } = &content[0] else { panic!() };
        assert!(text.starts_with(&format!("Earlier summary:\nS\n\nUSER: {}", words(100))), "{}", &text[..60]);
    }

    #[test]
    fn the_summary_request_has_no_tools_and_one_user_message() {
        let mut log = Log::new();
        log.message(user("find the key"));
        log.message(assistant_with(
            vec![text_block("I will read it."), tool_call("c1")],
            StopReason::ToolUse,
            Usage::default(),
        ));
        log.call("t3", "c1", "read");
        log.result("t3", "[t3 exit=0 0.1s]\nthe key is 42\n", None);
        log.message(assistant(vec![text_block("It is 42.")]));
        let branch = log.branch();
        let request = summary_request(&branch, Some("They want a key."));
        assert_eq!(request.system, SUMMARY_SYSTEM);
        assert!(request.tools.is_empty());
        let expected = format!(
            "Earlier summary:\nThey want a key.\n\nUSER: find the key\n\nASSISTANT: I will read it.\n\n\
             TOOL CALL read: {{\"path\":\"a\"}}\n\nTOOL RESULT [t3 exit=0 0.1s]: the key is 42\n\n\n\
             ASSISTANT: It is 42.\n\n{SUMMARY_INSTRUCTION}"
        );
        assert_eq!(request.messages, [user(&expected)]);
        let Message::User { content } = &summary_request(&branch, None).messages[0] else { panic!() };
        assert!(matches!(&content[0], Block::Text { text } if text.starts_with("USER: find the key")));
    }

    #[test]
    fn a_long_tool_result_is_clipped_in_the_summary_request() {
        let mut log = Log::new();
        log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()));
        log.call("t1", "c1", "read");
        log.result("t1", &format!("[t1 ok]\n{}END", "é".repeat(5000)), None);
        let request = summary_request(&log.branch(), None);
        let Message::User { content } = &request.messages[0] else { panic!() };
        let Block::Text { text } = &content[0] else { panic!() };
        let expected =
            format!("TOOL RESULT [t1 ok]: {} [… 3003 more characters; the full result is [t1]]\n\n", "é".repeat(2000));
        assert!(text.contains(&expected), "{}", &text[..200]);
        assert!(!text.contains("END"));
    }

    #[test]
    fn images_and_thinking_are_left_out_of_the_summary_request() {
        let mut log = Log::new();
        let data = png(100);
        log.message(Message::User {
            content: vec![text_block("what is this?"), Block::Image { mime: "image/png".into(), data: data.clone() }],
        });
        log.message(assistant_with(
            vec![thinking("secret thought"), tool_call("c1")],
            StopReason::ToolUse,
            Usage::default(),
        ));
        log.call("t1", "c1", "read");
        log.result("t1", "[t1 ok]\nAn image.", Some(("image/png", &data)));
        let request = summary_request(&log.branch(), None);
        let Message::User { content } = &request.messages[0] else { panic!() };
        let Block::Text { text } = &content[0] else { panic!() };
        assert!(text.starts_with("USER: what is this?\n[image]\n\nTOOL CALL read: "), "{text}");
        assert!(text.contains("TOOL RESULT [t1 ok]: An image.\n[image]\n\n"), "{text}");
        assert!(!text.contains("secret thought") && !text.contains(&data), "{text}");
        assert_eq!(content.len(), 1);
    }
}
