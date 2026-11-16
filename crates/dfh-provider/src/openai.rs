//! The Chat Completions wire format: the request body and the reading of the event stream.

use serde_json::{Map, Value, json};

use crate::client::Ended;
use crate::error::{ProviderError, Result};
use crate::overflow::is_overflow;
use crate::redact::server_text;
use crate::sse::SseEvent;
use crate::toolcall::{repair_json, text_tool_calls};
use crate::types::{
    Block, Message, ModelConfig, Request, StopReason, StreamEvent, Usage, estimate_tokens, missing_stop,
};

/// The longest stretch of server text kept in an error.
pub(crate) const ERROR_TEXT_MAX: usize = 2000;
/// The longest stretch of a stream event that is not JSON, or of a stop reason, kept in an error.
pub(crate) const EVENT_TEXT_MAX: usize = 200;

/// The request body. `sampling` is merged into the top level after `max_tokens` and `stream_options`
/// (so it can override them) and before `messages`, `model`, `stream` and `tools` (so it cannot).
pub(crate) fn request_body(model: &ModelConfig, request: &Request) -> Value {
    let mut body = Map::new();
    body.insert("max_tokens".into(), json!(model.max_tokens));
    body.insert("stream_options".into(), json!({"include_usage": true}));
    for (key, value) in &model.sampling {
        body.insert(key.clone(), value.clone());
    }
    body.insert("messages".into(), Value::Array(messages(request)));
    body.insert("model".into(), json!(model.model));
    body.insert("stream".into(), json!(true));
    body.remove("tools");
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|tool| {
            json!({"type": "function",
                   "function": {"name": tool.name, "description": tool.description, "parameters": tool.parameters}})
        });
        body.insert("tools".into(), Value::Array(tools.collect()));
    }
    Value::Object(body)
}

fn data_url(mime: &str, data: &str) -> Value {
    json!({"type": "image_url", "image_url": {"url": format!("data:{mime};base64,{data}")}})
}

fn text_of(blocks: &[Block]) -> Vec<&str> {
    blocks
        .iter()
        .filter_map(|block| match block {
            Block::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn user_content(blocks: &[Block]) -> Value {
    if blocks.iter().all(|block| matches!(block, Block::Text { .. })) {
        return Value::String(text_of(blocks).join("\n"));
    }
    let parts = blocks.iter().filter_map(|block| match block {
        Block::Text { text } => Some(json!({"type": "text", "text": text})),
        Block::Image { mime, data } => Some(data_url(mime, data)),
        _ => None,
    });
    Value::Array(parts.collect())
}

fn messages(request: &Request) -> Vec<Value> {
    let mut out = vec![json!({"role": "system", "content": request.system})];
    // Image messages of the tool results in a run; they follow the run's last tool message, so no user
    // message comes between an assistant's calls and their results.
    let mut pending: Vec<Value> = Vec::new();
    for message in &request.messages {
        if !matches!(message, Message::ToolResult { .. }) {
            out.append(&mut pending);
        }
        match message {
            Message::User { content } => out.push(json!({"role": "user", "content": user_content(content)})),
            Message::Assistant { content, .. } => {
                if let Some(assistant) = assistant(content) {
                    out.push(assistant);
                }
            }
            Message::ToolResult { call_id, content, .. } => {
                let text = text_of(content).join("\n");
                let images: Vec<Value> = content
                    .iter()
                    .filter_map(|block| match block {
                        Block::Image { mime, data } => Some(data_url(mime, data)),
                        _ => None,
                    })
                    .collect();
                let text = match (text.trim().is_empty(), images.is_empty()) {
                    (false, _) => text,
                    (true, false) => "(see attached image)".to_string(),
                    (true, true) => "(no tool output)".to_string(),
                };
                out.push(json!({"role": "tool", "tool_call_id": call_id, "content": text}));
                if !images.is_empty() {
                    // Tool messages carry text only: the images follow as a user message.
                    let mut parts = vec![json!({"type": "text", "text": format!("Image returned by call {call_id}:")})];
                    parts.extend(images);
                    pending.push(json!({"role": "user", "content": parts}));
                }
            }
        }
    }
    out.append(&mut pending);
    out
}

/// The assistant message without its thinking, or `None` when nothing is left (an aborted reply).
fn assistant(content: &[Block]) -> Option<Value> {
    let text: String = text_of(content).concat();
    let calls: Vec<Value> = content
        .iter()
        .filter_map(|block| match block {
            Block::ToolCall { id, name, arguments, .. } => {
                let arguments = match arguments {
                    // Arguments that could not be repaired are sent back as the model wrote them.
                    Value::String(raw) => raw.clone(),
                    other => other.to_string(),
                };
                Some(json!({"id": id, "type": "function", "function": {"name": name, "arguments": arguments}}))
            }
            _ => None,
        })
        .collect();
    if text.is_empty() && calls.is_empty() {
        return None;
    }
    let mut message = Map::new();
    message.insert("role".into(), json!("assistant"));
    message.insert("content".into(), if text.is_empty() { Value::Null } else { Value::String(text) });
    if !calls.is_empty() {
        message.insert("tool_calls".into(), Value::Array(calls));
    }
    Some(Value::Object(message))
}

enum Part {
    Text(String),
    Thinking(String),
    Call(usize),
}

#[derive(Default)]
struct CallFragments {
    index: u64,
    id: String,
    name: String,
    arguments: String,
}

/// The reply as it builds up from the chunks.
pub(crate) struct Stream {
    model: String,
    served: Option<String>,
    key: Option<String>,
    parts: Vec<Part>,
    calls: Vec<CallFragments>,
    finish: Option<String>,
    usage: Option<Usage>,
    done: bool,
}

impl Stream {
    pub fn new(model: &ModelConfig) -> Stream {
        Stream {
            model: model.model.clone(),
            served: None,
            key: model.api_key.clone(),
            parts: Vec::new(),
            calls: Vec::new(),
            finish: None,
            usage: None,
            done: false,
        }
    }

    /// Takes one event. Returns whether the stream is over (`[DONE]`).
    pub fn push(&mut self, event: &SseEvent, on_event: &mut (dyn FnMut(StreamEvent) + Send)) -> Result<bool> {
        let data = event.data.trim();
        // An empty `data:` line is a keep-alive.
        if data.is_empty() {
            return Ok(false);
        }
        if data == "[DONE]" {
            self.done = true;
            return Ok(true);
        }
        let Ok(chunk) = serde_json::from_str::<Value>(data) else {
            let shown = server_text(data, self.key.as_deref(), EVENT_TEXT_MAX);
            return Err(ProviderError::Protocol(format!("a stream event is not JSON: {shown}")));
        };
        if let Some(error) = chunk.get("error").filter(|e| !e.is_null()) {
            let text = error.to_string();
            let code = error["code"].as_u64().or(error["status"].as_u64()).and_then(|c| u16::try_from(c).ok());
            return Err(ProviderError::Status {
                code: code.unwrap_or_else(|| stream_error_code(&text)),
                body: server_text(&text, self.key.as_deref(), ERROR_TEXT_MAX),
            });
        }
        if self.served.is_none() {
            self.served = chunk["model"].as_str().filter(|name| !name.is_empty()).map(str::to_string);
        }
        if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
            self.usage = Some(read_usage(usage));
        }
        let choice = &chunk["choices"][0];
        let delta = &choice["delta"];
        if let Some(text) = delta["content"].as_str().filter(|t| !t.is_empty()) {
            self.text(text, on_event);
        }
        let thinking = delta["reasoning_content"].as_str().or(delta["reasoning"].as_str());
        if let Some(text) = thinking.filter(|t| !t.is_empty()) {
            self.thinking(text, on_event);
        }
        if let Some(fragments) = delta["tool_calls"].as_array() {
            for fragment in fragments {
                self.call(fragment, on_event);
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish = Some(reason.to_string());
        }
        Ok(false)
    }

    fn text(&mut self, text: &str, on_event: &mut (dyn FnMut(StreamEvent) + Send)) {
        match self.parts.last_mut() {
            Some(Part::Text(existing)) => existing.push_str(text),
            _ => self.parts.push(Part::Text(text.to_string())),
        }
        on_event(StreamEvent::Text(text.to_string()));
    }

    fn thinking(&mut self, text: &str, on_event: &mut (dyn FnMut(StreamEvent) + Send)) {
        match self.parts.last_mut() {
            Some(Part::Thinking(existing)) => existing.push_str(text),
            _ => self.parts.push(Part::Thinking(text.to_string())),
        }
        on_event(StreamEvent::Thinking(text.to_string()));
    }

    /// Fragments belong to the call with their `index`; a fragment with a different non-empty `id` than the
    /// call at that index starts a new call (some servers number every call 0).
    fn call(&mut self, fragment: &Value, on_event: &mut (dyn FnMut(StreamEvent) + Send)) {
        let index = fragment["index"].as_u64().unwrap_or(0);
        let id = fragment["id"].as_str().unwrap_or("");
        let position = self
            .calls
            .iter()
            .rposition(|call| call.index == index && (id.is_empty() || call.id.is_empty() || call.id == id));
        let position = position.unwrap_or_else(|| {
            self.calls.push(CallFragments { index, ..CallFragments::default() });
            self.parts.push(Part::Call(self.calls.len() - 1));
            self.calls.len() - 1
        });
        let call = &mut self.calls[position];
        if call.id.is_empty() {
            call.id = id.to_string();
        }
        let function = &fragment["function"];
        // Some servers repeat the name in every fragment: it is set once.
        if let Some(name) = function["name"].as_str().filter(|n| !n.is_empty()).filter(|_| call.name.is_empty()) {
            call.name = name.to_string();
            on_event(StreamEvent::ToolCallStarted { name: call.name.clone() });
        }
        if let Some(arguments) = function["arguments"].as_str() {
            call.arguments.push_str(arguments);
        }
    }

    /// Whether `[DONE]` or a finish reason has arrived.
    pub fn stopped(&self) -> bool {
        self.done || self.finish.is_some()
    }

    /// The assistant message, once the stream has ended as `ended` says.
    pub fn finish(self, ended: Ended) -> Result<Message> {
        if ended == Ended::Aborted {
            return Ok(self.message(StopReason::Aborted, false));
        }
        if !self.stopped() {
            return Err(ProviderError::Protocol("the stream ended before the reply was complete".into()));
        }
        // `tool_calls` without a call is a plain stop; `message` makes any reply with calls `ToolUse`.
        let stop = match self.finish.as_deref() {
            None => missing_stop(!self.calls.is_empty()),
            Some("stop" | "end" | "tool_calls" | "function_call") => StopReason::Stop,
            Some("length") => StopReason::Length,
            Some(other) => {
                let shown = server_text(other, self.key.as_deref(), EVENT_TEXT_MAX);
                return Err(ProviderError::Protocol(format!("the server ended the reply with `{shown}`")));
            }
        };
        Ok(self.message(stop, true))
    }

    /// `complete: false` (an abort) drops tool calls: their arguments may be cut off.
    fn message(self, stop: StopReason, complete: bool) -> Message {
        let mut content = Vec::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => content.push(Block::Text { text: text.clone() }),
                Part::Thinking(text) => {
                    content.push(Block::Thinking { text: text.clone(), signature: None, redacted: None })
                }
                Part::Call(i) if complete => {
                    let call = &self.calls[*i];
                    let arguments =
                        repair_json(&call.arguments).unwrap_or_else(|_| Value::String(call.arguments.clone()));
                    let id = if call.id.is_empty() { format!("call_{}", i + 1) } else { call.id.clone() };
                    content.push(Block::ToolCall { id, name: call.name.clone(), arguments, recovered: false });
                }
                Part::Call(_) => {}
            }
        }
        let structured = content.iter().any(|b| matches!(b, Block::ToolCall { .. }));
        let mut stop = stop;
        if structured && stop != StopReason::Length && complete {
            stop = StopReason::ToolUse;
        }
        if !structured && complete && stop != StopReason::Length && recover_calls(&mut content) {
            stop = StopReason::ToolUse;
        }
        let usage = self.usage.unwrap_or_else(|| {
            let chars: usize = self
                .parts
                .iter()
                .map(|part| match part {
                    Part::Text(t) | Part::Thinking(t) => t.chars().count(),
                    Part::Call(i) => self.calls[*i].arguments.chars().count(),
                })
                .sum();
            Usage { output: estimate_tokens(chars, 0), ..Usage::default() }
        });
        Message::Assistant { content, model: self.model, served: self.served, usage, stop, error: None }
    }
}

/// With no structured call: `<tool_call>` tags in a text block become calls (appended in order, ids
/// `recovered_1`, …) and leave the block.
fn recover_calls(content: &mut Vec<Block>) -> bool {
    let mut recovered = Vec::new();
    let mut kept = Vec::new();
    for block in content.drain(..) {
        match block {
            Block::Text { text } => match text_tool_calls(&text) {
                Some((rest, calls)) => {
                    recovered.extend(calls);
                    if !rest.is_empty() {
                        kept.push(Block::Text { text: rest });
                    }
                }
                None => kept.push(Block::Text { text }),
            },
            other => kept.push(other),
        }
    }
    let any = !recovered.is_empty();
    for (i, (name, arguments)) in recovered.into_iter().enumerate() {
        kept.push(Block::ToolCall { id: format!("recovered_{}", i + 1), name, arguments, recovered: true });
    }
    *content = kept;
    any
}

/// The status for an in-stream error without a numeric code, so retry and overflow detection treat it as
/// they would the same error as a status: 400 for an overflow, 429 for a rate limit, else 500.
fn stream_error_code(text: &str) -> u16 {
    let lower = text.to_lowercase();
    if is_overflow(400, text) {
        400
    } else if ["rate_limit", "rate limit", "too many requests"].iter().any(|p| lower.contains(p)) {
        429
    } else {
        500
    }
}

fn read_usage(usage: &Value) -> Usage {
    let prompt = usage["prompt_tokens"].as_u64().unwrap_or(0);
    let cached = usage["prompt_tokens_details"]["cached_tokens"].as_u64().unwrap_or(0);
    Usage {
        input: prompt.saturating_sub(cached),
        output: usage["completion_tokens"].as_u64().unwrap_or(0),
        cache_read: cached,
        cache_write: 0,
        reported: true,
    }
}
