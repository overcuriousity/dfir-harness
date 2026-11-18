//! The context builder (spec 10): the request for the next model call, from the entries on the branch alone.
//!
//! `build_request` reads nothing but its arguments (no clock, no environment, no files), so that `verify` can
//! rebuild every logged request body from the log (D17). The texts it adds are part of builder version
//! [`CONTEXT_BUILDER_VERSION`]; changing any of them, or what is kept and dropped, means raising it.

use std::collections::{BTreeMap, BTreeSet};

use dfh_provider::{Api, Block, Message, ModelConfig, Request, StopReason, estimate_tokens};
use dfh_session::{Entry, EntryType};
use serde::Deserialize;

use crate::compaction::newest_compaction;
use crate::entries::ImageEntry;
use crate::policy::Profile;
use crate::tools::tool_defs;

pub const CONTEXT_BUILDER_VERSION: u32 = 1;

const SUMMARY_HEADING: &str = "Summary of the earlier conversation:\n";
const ABORTED: &str = "Aborted before this call ran.";

pub struct BuildOptions<'a> {
    pub system_prompt: &'a str,
    pub profile: Profile,
    pub model: &'a ModelConfig,
    /// False for the one retry after the server refused a replayed thinking block (D24).
    pub replay_thinking: bool,
}

/// The request for the model after `branch` (root first).
pub fn build_request(branch: &[&Entry], options: &BuildOptions) -> Request {
    Context::read(branch).into_request(options)
}

/// The tokens the context after `branch` takes: the last reported usage, plus an estimate of what follows it.
pub fn context_tokens(branch: &[&Entry]) -> u64 {
    Context::read(branch).tokens()
}

/// The context of a branch, parsed once for whoever needs both its size and its request.
pub(crate) struct Context {
    messages: Vec<(usize, Message)>,
    /// The index of the newest `compaction` entry.
    compaction: Option<usize>,
    /// The index of the newest `compaction`, `resume` or `model_change` entry.
    fence: Option<usize>,
}

impl Context {
    pub(crate) fn read(branch: &[&Entry]) -> Context {
        Context {
            messages: context(branch),
            compaction: branch.iter().rposition(|entry| entry.ty == EntryType::Compaction),
            fence: branch.iter().rposition(|entry| {
                matches!(entry.ty, EntryType::Compaction | EntryType::Resume | EntryType::ModelChange)
            }),
        }
    }

    pub(crate) fn into_request(self, options: &BuildOptions) -> Request {
        // D24: thinking goes back only over an Anthropic wire format, to the model that wrote it, and only from
        // replies after the newest entry that changed what came before them.
        let fence = self.fence;
        let replay = options.replay_thinking && matches!(options.model.api, Api::Anthropic | Api::AnthropicOauth);
        let messages = self
            .messages
            .into_iter()
            .map(|(index, message)| match message {
                Message::Assistant { content, model, served, usage, stop, error } => {
                    let keep = replay && model == options.model.model && fence.is_none_or(|fence| index > fence);
                    let content = if keep {
                        content
                    } else {
                        content.into_iter().filter(|block| !matches!(block, Block::Thinking { .. })).collect()
                    };
                    Message::Assistant { content, model, served, usage, stop, error }
                }
                Message::ToolResult { call_id, tool, content, is_error } if !options.model.images => {
                    Message::ToolResult { call_id, tool, content: image_placeholders(content), is_error }
                }
                Message::User { content } if !options.model.images => {
                    let content = content
                        .into_iter()
                        .map(|block| match block {
                            Block::Image { mime, data } => Block::Text { text: placeholder(&mime, &data) },
                            other => other,
                        })
                        .collect();
                    Message::User { content }
                }
                other => other,
            })
            .collect();
        Request { system: options.system_prompt.to_owned(), messages, tools: tool_defs(options.profile) }
    }

    pub(crate) fn tokens(&self) -> u64 {
        let compaction = self.compaction;
        // A reply's usage counts only when the server reported it and it describes this context: not from before
        // the newest compaction, and not from a reply that failed or was aborted.
        let last = self.messages.iter().enumerate().rev().find_map(|(position, (index, message))| match message {
            Message::Assistant { usage, stop, .. }
                if usage.reported
                    && total(usage) > 0
                    && !matches!(stop, StopReason::Error | StopReason::Aborted)
                    && compaction.is_none_or(|compaction| *index > compaction) =>
            {
                Some((position, total(usage)))
            }
            _ => None,
        });
        let (used, rest) = match last {
            Some((position, used)) => (used, &self.messages[position + 1..]),
            None => (0, &self.messages[..]),
        };
        used + rest.iter().map(|(_, message)| estimate(message)).sum::<u64>()
    }
}

fn total(usage: &dfh_provider::Usage) -> u64 {
    usage.input + usage.output + usage.cache_read + usage.cache_write
}

pub(crate) fn estimate(message: &Message) -> u64 {
    let content = match message {
        Message::User { content } | Message::Assistant { content, .. } | Message::ToolResult { content, .. } => content,
    };
    let (mut chars, mut images) = (0, 0);
    for block in content {
        match block {
            Block::Text { text } | Block::Thinking { text, .. } => chars += text.chars().count(),
            Block::Image { .. } => images += 1,
            Block::ToolCall { name, arguments, .. } => {
                chars += name.chars().count() + arguments.to_string().chars().count();
            }
        }
    }
    estimate_tokens(chars, images)
}

#[derive(Deserialize)]
struct CallData {
    call: String,
    tool: String,
    provider_id: Option<String>,
}

#[derive(Deserialize)]
struct ResultData {
    call: String,
    is_error: bool,
    text: String,
    image: Option<ImageEntry>,
}

/// A tool call of the newest assistant message that has no result yet.
struct Open {
    /// The id the model gave it, which its `tool_call` entry records as `provider_id`.
    id: String,
    /// The id in the request: `id`, or `id~2`, `id~3` … for a repeat within the message.
    sent: String,
    name: String,
}

/// The messages of the context, each with the index on `branch` of the entry it comes from, before any
/// change that depends on the model.
fn context(branch: &[&Entry]) -> Vec<(usize, Message)> {
    let mut out = Vec::new();
    let mut start = 0;
    if let Some(compacted) = newest_compaction(branch) {
        let summary = format!("{SUMMARY_HEADING}{}", compacted.summary);
        out.push((compacted.entry, Message::User { content: vec![Block::Text { text: summary }] }));
        start = compacted.start;
    }
    // An entry that does not parse is left out here and below. That is safe: `verify` compares the hash of the
    // body rebuilt from the log with the logged one, so any difference from what was sent shows there.
    let calls = recorded_calls(branch, start);
    // The index of the newest assistant message, and its calls without a result.
    let mut open: (usize, Vec<Open>) = (0, Vec::new());
    for (index, entry) in branch.iter().enumerate().skip(start) {
        match entry.ty {
            EntryType::Message => {
                let Ok(mut message) = Message::deserialize(&entry.data) else { continue };
                close(&mut open, &mut out);
                if let Message::Assistant { content, .. } = &mut message {
                    open = (index, open_calls(content));
                }
                out.push((index, message));
            }
            EntryType::ToolResult => {
                let Ok(result) = ResultData::deserialize(&entry.data) else { continue };
                // The model's id of the call, through the `tool_call` entry; a call no model made (run-tool)
                // or one the newest assistant message does not hold has nothing to answer.
                let Some(call) = calls.get(&result.call) else { continue };
                let Some(provider_id) = &call.provider_id else { continue };
                let Some(position) = open.1.iter().position(|open| &open.id == provider_id) else { continue };
                let answered = open.1.remove(position);
                let mut content = vec![Block::Text { text: result.text }];
                if let Some(image) = result.image {
                    content.push(Block::Image { mime: image.mime, data: image.data });
                }
                let message = Message::ToolResult {
                    call_id: answered.sent,
                    tool: call.tool.clone(),
                    content,
                    is_error: result.is_error,
                };
                out.push((index, message));
            }
            _ => {}
        }
    }
    close(&mut open, &mut out);
    out
}

/// The `tool_call` entry of each call that a result from `start` on names: the newest on the branch that parses.
/// Read from the leaf, and only as far as those results need, so that a context does not cost the reading of
/// every call that was compacted away before it.
fn recorded_calls(branch: &[&Entry], start: usize) -> BTreeMap<String, CallData> {
    let mut wanted: BTreeSet<&str> = branch
        .iter()
        .skip(start)
        .filter(|entry| entry.ty == EntryType::ToolResult)
        .filter_map(|entry| entry.data["call"].as_str())
        .collect();
    let mut calls = BTreeMap::new();
    for entry in branch.iter().rev().filter(|entry| entry.ty == EntryType::ToolCall) {
        if wanted.is_empty() {
            break;
        }
        let named = entry.data["call"].as_str().filter(|call| wanted.contains(call));
        if let Some(call) = named
            && let Ok(recorded) = CallData::deserialize(&entry.data)
        {
            wanted.remove(call);
            calls.insert(recorded.call.clone(), recorded);
        }
    }
    calls
}

/// The calls of an assistant message. A repeated id is renamed in the request (the log keeps it), so that no
/// endpoint sees two calls with one id: the `n`th use of `id` becomes `id~n`, or the next number whose name no
/// call of the message has, since a model may itself have named a call `id~n`.
fn open_calls(content: &mut [Block]) -> Vec<Open> {
    let mut taken: BTreeSet<String> = content
        .iter()
        .filter_map(|block| match block {
            Block::ToolCall { id, .. } => Some(id.clone()),
            _ => None,
        })
        .collect();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut calls = Vec::new();
    for block in content {
        if let Block::ToolCall { id, name, .. } = block {
            let original = id.clone();
            let count = seen.entry(original.clone()).or_insert(0);
            *count += 1;
            if *count > 1 {
                let free = (*count..).map(|number| format!("{original}~{number}")).find(|name| !taken.contains(name));
                if let Some(free) = free {
                    taken.insert(free.clone());
                    *id = free;
                }
            }
            calls.push(Open { id: original, sent: id.clone(), name: name.clone() });
        }
    }
    calls
}

/// A synthetic result for each call of the newest assistant message that has none (an abort, a crash, a reply
/// that ended in an error), so that every call is answered.
fn close(open: &mut (usize, Vec<Open>), out: &mut Vec<(usize, Message)>) {
    let index = open.0;
    for call in open.1.drain(..) {
        let message = Message::ToolResult {
            call_id: call.sent,
            tool: call.name,
            content: vec![Block::Text { text: ABORTED.to_owned() }],
            is_error: true,
        };
        out.push((index, message));
    }
}

/// For a model without image input, each image becomes a line of the text before it.
fn image_placeholders(content: Vec<Block>) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::with_capacity(content.len());
    for block in content {
        let Block::Image { mime, data } = block else {
            out.push(block);
            continue;
        };
        let line = placeholder(&mime, &data);
        match out.last_mut() {
            Some(Block::Text { text }) => {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&line);
            }
            _ => out.push(Block::Text { text: line }),
        }
    }
    out
}

fn placeholder(mime: &str, data: &str) -> String {
    format!("[{mime}, {} bytes: this model does not accept images]", decoded_len(data))
}

/// The number of bytes base64 `data` decodes to.
fn decoded_len(data: &str) -> usize {
    let symbols = data.bytes().filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=').count();
    symbols * 3 / 4
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine;
    use dfh_provider::Usage;
    use serde_json::{Value, json};

    pub(crate) const MODEL: &str = "claude-x";

    pub(crate) fn model(api: Api, images: bool) -> ModelConfig {
        ModelConfig {
            name: "m".into(),
            api,
            base_url: "http://127.0.0.1:1".into(),
            model: MODEL.into(),
            context_window: 200_000,
            max_tokens: 8192,
            images,
            api_key: None,
            idle_timeout_s: 30,
            proxy: None,
            sampling: serde_json::Map::new(),
        }
    }

    fn build(log: &Log, model: &ModelConfig, replay_thinking: bool) -> Request {
        let options = BuildOptions { system_prompt: "S", profile: Profile::Analysis, model, replay_thinking };
        build_request(&log.branch(), &options)
    }

    /// Entries in one line, each the child of the one before.
    #[derive(Default)]
    pub(crate) struct Log(pub(crate) Vec<Entry>);

    impl Log {
        pub(crate) fn new() -> Log {
            let mut log = Log::default();
            log.push(EntryType::Session, json!({"system_prompt": "S", "builder": 1}));
            log
        }

        pub(crate) fn push(&mut self, ty: EntryType, data: Value) -> String {
            let seq = self.0.len() as u64;
            let id = format!("e{seq}");
            self.0.push(Entry {
                v: 1,
                seq,
                id: id.clone(),
                parent: self.0.last().map(|entry| entry.id.clone()),
                t: "2026-11-12T10:00:00.000Z".into(),
                mono_ms: seq,
                ty,
                data,
            });
            id
        }

        pub(crate) fn message(&mut self, message: Message) -> String {
            self.push(EntryType::Message, serde_json::to_value(message).unwrap())
        }

        pub(crate) fn call(&mut self, call: &str, provider_id: &str, tool: &str) {
            self.push(
                EntryType::ToolCall,
                json!({"call": call, "tool": tool, "arguments": {"path": "a"}, "provider_id": provider_id,
                       "program": null, "network": false, "sandbox": null,
                       "limits": {"memory_mb": 4096, "pids": 256, "timeout_s": 600},
                       "policy": {"outcome": "allow", "by": "default", "reason": null}}),
            );
        }

        pub(crate) fn result(&mut self, call: &str, text: &str, image: Option<(&str, &str)>) {
            self.push(
                EntryType::ToolResult,
                json!({"call": call, "exit": null, "signal": null, "timed_out": false, "duration_ms": 3,
                       "output": null, "output_capped": false, "truncated": false, "applied": null,
                       "is_error": false, "text": text,
                       "image": image.map(|(mime, data)| json!({"mime": mime, "data": data}))}),
            );
        }

        pub(crate) fn branch(&self) -> Vec<&Entry> {
            self.0.iter().collect()
        }
    }

    pub(crate) fn user(text: &str) -> Message {
        Message::User { content: vec![text_block(text)] }
    }

    pub(crate) fn text_block(text: &str) -> Block {
        Block::Text { text: text.into() }
    }

    pub(crate) fn tool_call(id: &str) -> Block {
        Block::ToolCall { id: id.into(), name: "read".into(), arguments: json!({"path": "a"}), recovered: false }
    }

    pub(crate) fn thinking(text: &str) -> Block {
        Block::Thinking { text: text.into(), signature: Some(format!("sig-{text}")), redacted: None }
    }

    pub(crate) fn assistant(content: Vec<Block>) -> Message {
        assistant_with(content, StopReason::Stop, Usage::default())
    }

    pub(crate) fn assistant_with(content: Vec<Block>, stop: StopReason, usage: Usage) -> Message {
        Message::Assistant { content, model: MODEL.into(), served: None, usage, stop, error: None }
    }

    fn result_message(call_id: &str, content: Vec<Block>, is_error: bool) -> Message {
        Message::ToolResult { call_id: call_id.into(), tool: "read".into(), content, is_error }
    }

    #[test]
    fn messages_follow_the_branch_from_root_to_leaf() {
        let mut log = Log::new();
        log.message(user("q"));
        log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()));
        log.call("t1", "c1", "read");
        log.result("t1", "[t1 ok]\nthe key is 42\n", None);
        log.message(assistant(vec![text_block("done")]));
        let request = build(&log, &model(Api::Openai, true), true);
        assert_eq!(request.system, "S");
        assert_eq!(request.tools, tool_defs(Profile::Analysis));
        assert_eq!(
            request.messages,
            [
                user("q"),
                assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()),
                result_message("c1", vec![text_block("[t1 ok]\nthe key is 42\n")], false),
                assistant(vec![text_block("done")]),
            ]
        );
    }

    #[test]
    fn entries_off_the_branch_are_not_in_the_context() {
        // A real session: the first answer is abandoned and the question asked again from the session entry.
        let root = tempfile::tempdir().unwrap();
        let workdir = tempfile::tempdir().unwrap();
        let mut session =
            dfh_session::Session::create(root.path(), workdir.path(), json!({"system_prompt": "S"})).unwrap();
        let start = session.leaf().unwrap().to_owned();
        let message = |m: Message| serde_json::to_value(m).unwrap();
        session.append(EntryType::Message, message(user("first question"))).unwrap();
        session.append(EntryType::Message, message(assistant(vec![text_block("first answer")]))).unwrap();
        session.set_leaf(&start).unwrap();
        session.append(EntryType::Message, message(user("second question"))).unwrap();
        session.append(EntryType::Message, message(assistant(vec![text_block("second answer")]))).unwrap();
        let options = BuildOptions {
            system_prompt: "S",
            profile: Profile::Analysis,
            model: &model(Api::Openai, true),
            replay_thinking: true,
        };
        let request = build_request(&session.branch(), &options);
        assert_eq!(request.messages, [user("second question"), assistant(vec![text_block("second answer")])]);
    }

    pub(crate) fn png(bytes: usize) -> String {
        base64::engine::general_purpose::STANDARD.encode(vec![7u8; bytes])
    }

    /// The text the runner writes for an image `read` (runner.rs, `builtin_text`).
    const IMAGE_TEXT: &str = "[t1 ok]\nAn image, image/png, 48213 bytes.";

    fn image_log() -> (Log, String) {
        let data = png(48213);
        let mut log = Log::new();
        log.message(user("look at a.png"));
        log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()));
        log.call("t1", "c1", "read");
        log.result("t1", IMAGE_TEXT, Some(("image/png", &data)));
        (log, data)
    }

    #[test]
    fn an_image_result_is_passed_to_a_model_with_image_input() {
        let (log, data) = image_log();
        let request = build(&log, &model(Api::Anthropic, true), true);
        assert_eq!(
            request.messages[2],
            result_message("c1", vec![text_block(IMAGE_TEXT), Block::Image { mime: "image/png".into(), data }], false)
        );
    }

    #[test]
    fn for_a_model_without_image_input_an_image_becomes_a_one_line_placeholder() {
        let (log, _) = image_log();
        let request = build(&log, &model(Api::Openai, false), true);
        let text = format!("{IMAGE_TEXT}\n[image/png, 48213 bytes: this model does not accept images]");
        assert_eq!(request.messages[2], result_message("c1", vec![text_block(&text)], false));
        for bytes in [0, 1, 2, 3, 4, 5] {
            assert_eq!(decoded_len(&png(bytes)), bytes);
        }
    }

    #[test]
    fn a_tool_call_without_a_result_gets_a_synthetic_aborted_result() {
        let mut log = Log::new();
        log.message(user("q"));
        let calls = assistant_with(vec![tool_call("c1"), tool_call("c2")], StopReason::ToolUse, Usage::default());
        log.message(calls.clone());
        log.call("t1", "c1", "read");
        log.result("t1", "[t1 ok]\nx", None);
        log.message(user("next"));
        let request = build(&log, &model(Api::Openai, true), true);
        assert_eq!(
            request.messages,
            [
                user("q"),
                calls,
                result_message("c1", vec![text_block("[t1 ok]\nx")], false),
                result_message("c2", vec![text_block("Aborted before this call ran.")], true),
                user("next"),
            ]
        );
    }

    #[test]
    fn a_complete_call_in_a_reply_that_ended_in_an_error_is_answered_as_aborted() {
        let mut log = Log::new();
        log.message(user("q"));
        let failed = assistant_with(vec![tool_call("c1")], StopReason::Error, Usage::default());
        log.message(failed.clone());
        let request = build(&log, &model(Api::Anthropic, true), true);
        assert_eq!(
            request.messages,
            [user("q"), failed, result_message("c1", vec![text_block("Aborted before this call ran.")], true)]
        );
    }

    #[test]
    fn the_context_starts_after_the_newest_compaction() {
        let mut log = Log::new();
        log.message(user("old question"));
        log.message(assistant(vec![text_block("old answer")]));
        let kept = log.message(user("kept question"));
        log.message(assistant(vec![text_block("kept answer")]));
        log.push(EntryType::Compaction, json!({"summary": "S0", "first_kept": "e1", "tokens_before": 10}));
        log.message(user("between"));
        log.push(EntryType::Compaction, json!({"summary": "S", "first_kept": kept, "tokens_before": 100}));
        log.message(user("after"));
        let request = build(&log, &model(Api::Openai, true), true);
        assert_eq!(
            request.messages,
            [
                user("Summary of the earlier conversation:\nS"),
                user("kept question"),
                assistant(vec![text_block("kept answer")]),
                user("between"),
                user("after"),
            ]
        );
    }

    #[test]
    fn thinking_is_kept_only_after_the_newest_compaction_resume_or_model_change() {
        for fence in [EntryType::Resume, EntryType::ModelChange, EntryType::Compaction] {
            let mut log = Log::new();
            let first = log.message(user("q1"));
            log.message(assistant(vec![thinking("a1"), text_block("A1")]));
            let data = match fence {
                EntryType::Compaction => json!({"summary": "S", "first_kept": first, "tokens_before": 1}),
                _ => json!({}),
            };
            log.push(fence, data);
            log.message(user("q2"));
            log.message(assistant(vec![thinking("a2"), text_block("A2")]));
            let request = build(&log, &model(Api::Anthropic, true), true);
            let assistants: Vec<&Message> =
                request.messages.iter().filter(|m| matches!(m, Message::Assistant { .. })).collect();
            assert_eq!(
                assistants,
                [&assistant(vec![text_block("A1")]), &assistant(vec![thinking("a2"), text_block("A2")])],
                "{fence:?}"
            );
        }
        // Thinking of another model is never replayed.
        let mut log = Log::new();
        log.message(user("q"));
        let other = Message::Assistant {
            content: vec![thinking("o"), text_block("O")],
            model: "other".into(),
            served: None,
            usage: Usage::default(),
            stop: StopReason::Stop,
            error: None,
        };
        log.message(other);
        let request = build(&log, &model(Api::Anthropic, true), true);
        assert!(matches!(&request.messages[1], Message::Assistant { content, .. } if content == &[text_block("O")]));
    }

    #[test]
    fn redacted_thinking_of_another_model_is_not_in_the_request_or_its_body() {
        let redacted =
            |data: &str| Block::Thinking { text: String::new(), signature: None, redacted: Some(data.into()) };
        let by = |model: &str, content: Vec<Block>| Message::Assistant {
            content,
            model: model.into(),
            served: None,
            usage: Usage::default(),
            stop: StopReason::Stop,
            error: None,
        };
        let mut log = Log::new();
        log.message(user("q1"));
        log.message(by("other", vec![redacted("opaque-foreign"), text_block("O")]));
        log.message(user("q2"));
        log.message(by(MODEL, vec![redacted("opaque-own"), text_block("A")]));
        let model = model(Api::Anthropic, true);
        let request = build(&log, &model, true);
        assert_eq!(
            request.messages,
            [
                user("q1"),
                by("other", vec![text_block("O")]),
                user("q2"),
                by(MODEL, vec![redacted("opaque-own"), text_block("A")])
            ]
        );
        let body = dfh_provider::request_body(&model, &request).to_string();
        assert!(body.contains("opaque-own") && !body.contains("opaque-foreign"), "{body}");
    }

    fn thinking_log() -> Log {
        let mut log = Log::new();
        log.message(user("q"));
        log.message(assistant(vec![thinking("a"), text_block("A")]));
        log
    }

    #[test]
    fn thinking_is_removed_everywhere_when_replay_is_off() {
        for api in [Api::Anthropic, Api::AnthropicOauth] {
            let request = build(&thinking_log(), &model(api, true), false);
            assert_eq!(request.messages, [user("q"), assistant(vec![text_block("A")])]);
            let replayed = build(&thinking_log(), &model(api, true), true);
            assert_eq!(replayed.messages, [user("q"), assistant(vec![thinking("a"), text_block("A")])]);
        }
    }

    #[test]
    fn thinking_is_removed_for_a_chat_completions_model() {
        let request = build(&thinking_log(), &model(Api::Openai, true), true);
        assert_eq!(request.messages, [user("q"), assistant(vec![text_block("A")])]);
    }

    #[test]
    fn the_builder_is_deterministic() {
        let (mut log, _) = image_log();
        log.message(assistant(vec![thinking("t"), tool_call("c2")]));
        log.push(EntryType::Resume, json!({}));
        log.message(user("again"));
        for (api, images) in [(Api::Anthropic, true), (Api::Openai, false)] {
            let model = model(api, images);
            assert_eq!(build(&log, &model, true), build(&log, &model, true));
        }
    }

    #[test]
    fn context_tokens_are_the_last_usage_plus_an_estimate_of_what_follows() {
        let mut log = Log::new();
        log.message(user("q"));
        let usage = Usage { input: 1000, output: 200, cache_read: 0, cache_write: 0, reported: true };
        log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, usage));
        log.call("t1", "c1", "read");
        let text = format!("[t1 ok]\n{}", "x".repeat(700 - 8));
        assert_eq!(text.chars().count(), 700);
        log.result("t1", &text, Some(("image/png", &png(10))));
        assert_eq!(context_tokens(&log.branch()), 1200 + 200 + 1200);
        // Without any usage, everything is estimated.
        let mut fresh = Log::new();
        fresh.message(user(&"y".repeat(35)));
        assert_eq!(context_tokens(&fresh.branch()), 10);
    }

    #[test]
    fn without_a_reported_usage_the_whole_context_is_estimated() {
        let mut log = Log::new();
        log.message(user(&"y".repeat(35)));
        // A Chat Completions server that reports no usage: the client fills in an estimate of the output only.
        let unreported = Usage { input: 0, output: 5, cache_read: 0, cache_write: 0, reported: false };
        log.message(assistant_with(vec![text_block("abcdefg")], StopReason::Stop, unreported));
        assert_eq!(context_tokens(&log.branch()), 10 + 2);
    }

    #[test]
    fn a_call_id_repeated_in_one_message_is_renamed_in_the_request() {
        let mut log = Log::new();
        log.message(user("q"));
        let read = |path: &str| Block::ToolCall {
            id: "c1".into(),
            name: "read".into(),
            arguments: json!({"path": path}),
            recovered: false,
        };
        let logged = assistant_with(vec![read("a"), read("b"), read("c")], StopReason::ToolUse, Usage::default());
        log.message(logged.clone());
        log.call("t1", "c1", "read");
        log.result("t1", "[t1 ok]\na", None);
        log.call("t2", "c1", "read");
        log.result("t2", "[t2 error]\nThe call id c1 was already answered.", None);
        let request = build(&log, &model(Api::Anthropic, true), true);
        let renamed = |id: &str, path: &str| Block::ToolCall {
            id: id.into(),
            name: "read".into(),
            arguments: json!({"path": path}),
            recovered: false,
        };
        assert_eq!(
            request.messages,
            [
                user("q"),
                assistant_with(
                    vec![renamed("c1", "a"), renamed("c1~2", "b"), renamed("c1~3", "c")],
                    StopReason::ToolUse,
                    Usage::default()
                ),
                result_message("c1", vec![text_block("[t1 ok]\na")], false),
                result_message("c1~2", vec![text_block("[t2 error]\nThe call id c1 was already answered.")], false),
                result_message("c1~3", vec![text_block("Aborted before this call ran.")], true),
            ]
        );
        assert_eq!(Message::deserialize(&log.0[2].data).unwrap(), logged);
    }

    /// The ids of the calls and of the results in the request for one assistant message with the call `ids`.
    fn sent_ids(ids: &[&str]) -> (Vec<String>, Vec<String>) {
        let mut log = Log::new();
        log.message(user("q"));
        log.message(assistant_with(
            ids.iter().map(|id| tool_call(id)).collect(),
            StopReason::ToolUse,
            Usage::default(),
        ));
        for (number, id) in ids.iter().enumerate() {
            log.call(&format!("t{number}"), id, "read");
            log.result(&format!("t{number}"), "[ok]", None);
        }
        let request = build(&log, &model(Api::Openai, true), true);
        let Message::Assistant { content, .. } = &request.messages[1] else { panic!() };
        let calls = content
            .iter()
            .filter_map(|block| match block {
                Block::ToolCall { id, .. } => Some(id.clone()),
                _ => None,
            })
            .collect();
        let results = request.messages[2..]
            .iter()
            .filter_map(|message| match message {
                Message::ToolResult { call_id, .. } => Some(call_id.clone()),
                _ => None,
            })
            .collect();
        (calls, results)
    }

    #[test]
    fn a_renamed_call_id_never_equals_another_id_of_the_message() {
        for (ids, sent) in [
            (vec!["c1", "c1", "c1~2"], vec!["c1", "c1~3", "c1~2"]),
            (vec!["c1~2", "c1", "c1"], vec!["c1~2", "c1", "c1~3"]),
            (vec!["c1", "c1", "c1", "c1~2"], vec!["c1", "c1~3", "c1~4", "c1~2"]),
            (vec!["c1", "c1", "c1~2", "c1~2"], vec!["c1", "c1~3", "c1~2", "c1~2~2"]),
            // Without a collision the names are what they always were.
            (vec!["c1", "c1", "c1", "c2", "c2"], vec!["c1", "c1~2", "c1~3", "c2", "c2~2"]),
        ] {
            let (calls, results) = sent_ids(&ids);
            assert_eq!(calls, sent, "{ids:?}");
            assert_eq!(results, sent, "the results of {ids:?}");
        }
    }

    #[test]
    fn a_result_is_answered_through_the_newest_entry_that_records_its_call() {
        let mut log = Log::new();
        log.message(user("old"));
        let kept = log.message(user("q"));
        log.push(EntryType::Compaction, json!({"summary": "S", "first_kept": kept, "tokens_before": 1}));
        log.message(assistant_with(vec![tool_call("c1"), tool_call("c2")], StopReason::ToolUse, Usage::default()));
        log.call("t1", "c9", "write");
        log.call("t1", "c1", "read");
        // An entry that names the call and does not parse is passed over.
        log.push(EntryType::ToolCall, json!({"call": "t1", "provider_id": "c2"}));
        log.result("t1", "[t1 ok]", None);
        let request = build(&log, &model(Api::Openai, true), true);
        assert_eq!(
            request.messages[3..],
            [
                result_message("c1", vec![text_block("[t1 ok]")], false),
                result_message("c2", vec![text_block("Aborted before this call ran.")], true)
            ]
        );
    }

    #[test]
    fn for_a_model_without_image_input_an_image_in_a_user_message_becomes_a_placeholder() {
        let data = png(48213);
        let mut log = Log::new();
        let content = vec![text_block("what is this?"), Block::Image { mime: "image/png".into(), data }];
        log.message(Message::User { content: content.clone() });
        let request = build(&log, &model(Api::Openai, false), true);
        assert_eq!(
            request.messages,
            [Message::User {
                content: vec![
                    text_block("what is this?"),
                    text_block("[image/png, 48213 bytes: this model does not accept images]")
                ]
            }]
        );
        let request = build(&log, &model(Api::Openai, true), true);
        assert_eq!(request.messages, [Message::User { content }]);
    }

    #[test]
    fn a_header_only_result_gets_the_placeholder_on_the_next_line() {
        for text in ["[t1 ok]\n", "[t1 ok]"] {
            let mut log = Log::new();
            log.message(user("look at a.png"));
            log.message(assistant_with(vec![tool_call("c1")], StopReason::ToolUse, Usage::default()));
            log.call("t1", "c1", "read");
            log.result("t1", text, Some(("image/png", &png(48213))));
            let request = build(&log, &model(Api::Openai, false), true);
            let expected = "[t1 ok]\n[image/png, 48213 bytes: this model does not accept images]";
            assert_eq!(request.messages[2], result_message("c1", vec![text_block(expected)], false), "{text:?}");
        }
    }
}
