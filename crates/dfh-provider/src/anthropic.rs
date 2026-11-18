//! The Anthropic Messages wire format: the request body and the reading of the event stream.

use serde_json::{Map, Value, json};

use crate::client::Ended;
use crate::error::{ProviderError, Result};
use crate::openai::{ERROR_TEXT_MAX, EVENT_TEXT_MAX};
use crate::redact::server_text;
use crate::sse::SseEvent;
use crate::toolcall::repair_json;
use crate::types::{
    Block, Message, ModelConfig, Request, StopReason, StreamEvent, Usage, estimate_tokens, is_claude_oauth,
    missing_stop,
};

fn wire_tool_name(name: &str, oauth: bool) -> &str {
    if !oauth {
        return name;
    }
    match name {
        "read" => "Read",
        "write" => "Write",
        "edit" => "Edit",
        other => other,
    }
}

fn internal_tool_name(name: &str, oauth: bool) -> &str {
    if !oauth {
        return name;
    }
    if name.eq_ignore_ascii_case("read") {
        "read"
    } else if name.eq_ignore_ascii_case("write") {
        "write"
    } else if name.eq_ignore_ascii_case("edit") {
        "edit"
    } else {
        name
    }
}

/// The request body. `sampling` is merged into the top level after `max_tokens` (so it can override it)
/// and before `messages`, `model`, `stream`, `system` and `tools` (so it cannot).
pub(crate) fn request_body(model: &ModelConfig, request: &Request) -> Value {
    let oauth = is_claude_oauth(model);
    let mut body = Map::new();
    body.insert("max_tokens".into(), json!(model.max_tokens));
    for (key, value) in &model.sampling {
        body.insert(key.clone(), value.clone());
    }
    body.insert("messages".into(), Value::Array(messages(model, request)));
    body.insert("model".into(), json!(model.model));
    body.insert("stream".into(), json!(true));
    let system = if oauth {
        json!([
            {"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."},
            {"type": "text", "text": request.system},
        ])
    } else {
        json!(request.system)
    };
    body.insert("system".into(), system);
    body.remove("tools");
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|tool| {
            json!({"name": wire_tool_name(&tool.name, oauth), "description": tool.description, "input_schema": tool.parameters})
        });
        body.insert("tools".into(), Value::Array(tools.collect()));
    }
    Value::Object(body)
}

/// Text and image blocks as content blocks; empty text is left out (the API rejects it).
fn content_blocks(blocks: &[Block]) -> Vec<Value> {
    blocks
        .iter()
        .filter_map(|block| match block {
            Block::Text { text } if !text.is_empty() => Some(json!({"type": "text", "text": text})),
            Block::Image { mime, data } => {
                Some(json!({"type": "image", "source": {"type": "base64", "media_type": mime, "data": data}}))
            }
            _ => None,
        })
        .collect()
}

fn messages(model: &ModelConfig, request: &Request) -> Vec<Value> {
    let oauth = is_claude_oauth(model);
    let mut out: Vec<Value> = Vec::new();
    // Whether the last message is a user message made of tool results: results and a following user
    // message share it, because the API wants the roles to alternate.
    let mut open_user = false;
    for message in &request.messages {
        match message {
            Message::User { content } => {
                let blocks = content_blocks(content);
                if blocks.is_empty() {
                    continue;
                }
                match out.last_mut().filter(|_| open_user) {
                    Some(last) => append(last, blocks),
                    None => out.push(json!({"role": "user", "content": blocks})),
                }
                open_user = false;
            }
            Message::Assistant { content, model: written_by, .. } => {
                open_user = false;
                let blocks = assistant_blocks(content, written_by == &model.model, oauth);
                if !blocks.is_empty() {
                    out.push(json!({"role": "assistant", "content": blocks}));
                }
            }
            Message::ToolResult { call_id, content, is_error, .. } => {
                let mut inner = content_blocks(content);
                if inner.is_empty() {
                    inner.push(json!({"type": "text", "text": "(no tool output)"}));
                }
                let block =
                    json!({"type": "tool_result", "tool_use_id": call_id, "content": inner, "is_error": is_error});
                match out.last_mut().filter(|_| open_user) {
                    Some(last) => append(last, vec![block]),
                    None => out.push(json!({"role": "user", "content": [block]})),
                }
                open_user = true;
            }
        }
    }
    out
}

fn append(message: &mut Value, blocks: Vec<Value>) {
    if let Some(content) = message["content"].as_array_mut() {
        content.extend(blocks);
    }
}

/// The blocks of an assistant message. A thinking block is replayed when it carries a signature or a
/// redacted payload and `same_model` (D24: the caller removed the ones that must not go back).
fn assistant_blocks(content: &[Block], same_model: bool, oauth: bool) -> Vec<Value> {
    content
        .iter()
        .filter_map(|block| match block {
            Block::Text { text } if !text.is_empty() => Some(json!({"type": "text", "text": text})),
            Block::Thinking { text, signature, redacted } if same_model => match (redacted, signature) {
                (Some(data), _) => Some(json!({"type": "redacted_thinking", "data": data})),
                (None, Some(signature)) if !signature.is_empty() => {
                    Some(json!({"type": "thinking", "thinking": text, "signature": signature}))
                }
                (None, _) => None,
            },
            Block::ToolCall { id, name, arguments, .. } => {
                // Arguments that could not be repaired are text; the API wants an object.
                let input = match arguments {
                    Value::String(raw) => serde_json::from_str(raw).unwrap_or(Value::Null),
                    other => other.clone(),
                };
                let input = if input.is_object() { input } else { json!({}) };
                Some(json!({"type": "tool_use", "id": id, "name": wire_tool_name(name, oauth), "input": input}))
            }
            _ => None,
        })
        .collect()
}

enum Part {
    Text(String),
    Thinking {
        text: String,
        signature: Option<String>,
        redacted: Option<String>,
        /// Whether its `content_block_stop` arrived: an aborted reply keeps only closed thinking blocks,
        /// since a cut-off one with a signature would be refused when replayed.
        closed: bool,
    },
    Call {
        id: String,
        name: String,
        json: String,
    },
    /// A block type this client does not know; its deltas are ignored.
    Other,
}

/// The reply as it builds up from the events.
pub(crate) struct Stream {
    model: String,
    served: Option<String>,
    key: Option<String>,
    oauth: bool,
    parts: Vec<Part>,
    /// The stream's block index of each entry of `parts`.
    indexes: Vec<u64>,
    stop: Option<String>,
    refusal: Option<String>,
    usage: Option<Usage>,
    done: bool,
}

impl Stream {
    pub fn new(model: &ModelConfig) -> Stream {
        Stream {
            model: model.model.clone(),
            served: None,
            key: model.api_key.clone(),
            oauth: is_claude_oauth(model),
            parts: Vec::new(),
            indexes: Vec::new(),
            stop: None,
            refusal: None,
            usage: None,
            done: false,
        }
    }

    /// Takes one event, dispatching on the `type` of its data. Returns whether the stream is over.
    pub fn push(&mut self, event: &SseEvent, on_event: &mut (dyn FnMut(StreamEvent) + Send)) -> Result<bool> {
        let data = event.data.trim();
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            let shown = server_text(data, self.key.as_deref(), EVENT_TEXT_MAX);
            return Err(ProviderError::Protocol(format!("a stream event is not JSON: {shown}")));
        };
        match value["type"].as_str().unwrap_or("") {
            "message_start" => {
                let served = value["message"]["model"].as_str().filter(|name| !name.is_empty());
                self.served = served.map(str::to_string);
                let usage = &value["message"]["usage"];
                self.usage = Some(Usage {
                    input: usage["input_tokens"].as_u64().unwrap_or(0),
                    output: usage["output_tokens"].as_u64().unwrap_or(0),
                    cache_read: usage["cache_read_input_tokens"].as_u64().unwrap_or(0),
                    cache_write: usage["cache_creation_input_tokens"].as_u64().unwrap_or(0),
                    reported: true,
                });
            }
            "content_block_start" => self.start(&value, on_event),
            "content_block_delta" => self.delta(&value, on_event),
            "content_block_stop" => {
                let index = value["index"].as_u64().unwrap_or(0);
                if let Some(position) = self.indexes.iter().rposition(|i| *i == index)
                    && let Part::Thinking { closed, .. } = &mut self.parts[position]
                {
                    *closed = true;
                }
            }
            "message_delta" => {
                if let Some(reason) = value["delta"]["stop_reason"].as_str() {
                    self.stop = Some(reason.to_string());
                    self.refusal = refusal_text(&value["delta"]["stop_details"], self.key.as_deref());
                }
                if let Some(output) = value["usage"]["output_tokens"].as_u64() {
                    let usage = self.usage.get_or_insert_with(Usage::default);
                    usage.output = output;
                    usage.reported = true;
                }
            }
            "message_stop" => {
                self.done = true;
                return Ok(true);
            }
            "error" => {
                let error = &value["error"];
                return Err(ProviderError::Status {
                    code: error_code(error["type"].as_str().unwrap_or("")),
                    body: server_text(&error.to_string(), self.key.as_deref(), ERROR_TEXT_MAX),
                });
            }
            // `ping` and event types this client does not know are ignored.
            _ => {}
        }
        Ok(false)
    }

    fn start(&mut self, event: &Value, on_event: &mut (dyn FnMut(StreamEvent) + Send)) {
        let block = &event["content_block"];
        let part = match block["type"].as_str().unwrap_or("") {
            "text" => {
                let text = block["text"].as_str().unwrap_or("");
                if !text.is_empty() {
                    on_event(StreamEvent::Text(text.to_string()));
                }
                Part::Text(text.to_string())
            }
            "thinking" => {
                let text = block["thinking"].as_str().unwrap_or("");
                if !text.is_empty() {
                    on_event(StreamEvent::Thinking(text.to_string()));
                }
                Part::Thinking {
                    text: text.to_string(),
                    signature: block["signature"].as_str().map(str::to_string),
                    redacted: None,
                    closed: false,
                }
            }
            "redacted_thinking" => Part::Thinking {
                text: String::new(),
                signature: None,
                redacted: Some(block["data"].as_str().unwrap_or("").to_string()),
                closed: false,
            },
            "tool_use" => {
                let name = internal_tool_name(block["name"].as_str().unwrap_or(""), self.oauth).to_string();
                on_event(StreamEvent::ToolCallStarted { name: name.clone() });
                Part::Call { id: block["id"].as_str().unwrap_or("").to_string(), name, json: String::new() }
            }
            _ => Part::Other,
        };
        self.parts.push(part);
        self.indexes.push(event["index"].as_u64().unwrap_or(0));
    }

    fn delta(&mut self, event: &Value, on_event: &mut (dyn FnMut(StreamEvent) + Send)) {
        let index = event["index"].as_u64().unwrap_or(0);
        let Some(position) = self.indexes.iter().rposition(|i| *i == index) else {
            return;
        };
        let delta = &event["delta"];
        match (&mut self.parts[position], delta["type"].as_str().unwrap_or("")) {
            (Part::Text(text), "text_delta") => {
                let piece = delta["text"].as_str().unwrap_or("");
                text.push_str(piece);
                if !piece.is_empty() {
                    on_event(StreamEvent::Text(piece.to_string()));
                }
            }
            (Part::Thinking { text, .. }, "thinking_delta") => {
                let piece = delta["thinking"].as_str().unwrap_or("");
                text.push_str(piece);
                if !piece.is_empty() {
                    on_event(StreamEvent::Thinking(piece.to_string()));
                }
            }
            (Part::Thinking { signature, .. }, "signature_delta") => {
                signature.get_or_insert_with(String::new).push_str(delta["signature"].as_str().unwrap_or(""));
            }
            (Part::Call { json, .. }, "input_json_delta") => {
                json.push_str(delta["partial_json"].as_str().unwrap_or(""))
            }
            _ => {}
        }
    }

    /// Whether `message_stop` or a stop reason has arrived.
    pub fn stopped(&self) -> bool {
        self.done || self.stop.is_some()
    }

    /// The assistant message, once the stream has ended as `ended` says.
    pub fn finish(self, ended: Ended) -> Result<Message> {
        if ended == Ended::Aborted {
            return Ok(self.message(StopReason::Aborted, None, false));
        }
        if !self.stopped() {
            return Err(ProviderError::Protocol("the stream ended before the reply was complete".into()));
        }
        let has_calls = self.parts.iter().any(|part| matches!(part, Part::Call { .. }));
        let (stop, error) = match self.stop.as_deref() {
            None => (missing_stop(has_calls), None),
            Some("end_turn" | "stop_sequence") => (StopReason::Stop, None),
            Some("max_tokens") => (StopReason::Length, None),
            Some("tool_use") => (StopReason::ToolUse, None),
            Some("refusal") => (StopReason::Error, Some(self.refusal.clone().unwrap_or_else(refusal_default))),
            Some(other) => {
                let shown = server_text(other, self.key.as_deref(), EVENT_TEXT_MAX);
                (StopReason::Error, Some(format!("The model ended the reply with `{shown}`.")))
            }
        };
        Ok(self.message(stop, error, true))
    }

    /// `complete: false` (an abort) drops tool calls, whose input may be cut off, and thinking blocks that
    /// were not closed.
    fn message(self, stop: StopReason, error: Option<String>, complete: bool) -> Message {
        let mut content = Vec::new();
        let mut chars = 0;
        for (i, part) in self.parts.iter().enumerate() {
            match part {
                Part::Text(text) => {
                    chars += text.chars().count();
                    if !text.is_empty() {
                        content.push(Block::Text { text: text.clone() });
                    }
                }
                Part::Thinking { text, signature, redacted, closed } => {
                    chars += text.chars().count();
                    if !complete && !closed {
                        continue;
                    }
                    content.push(Block::Thinking {
                        text: text.clone(),
                        signature: signature.clone(),
                        redacted: redacted.clone(),
                    });
                }
                Part::Call { id, name, json } => {
                    chars += json.chars().count();
                    if complete {
                        let source = if json.trim().is_empty() { "{}" } else { json.as_str() };
                        let arguments = repair_json(source).unwrap_or_else(|_| Value::String(json.clone()));
                        let id = if id.is_empty() { format!("call_{}", i + 1) } else { id.clone() };
                        content.push(Block::ToolCall { id, name: name.clone(), arguments, recovered: false });
                    }
                }
                Part::Other => {}
            }
        }
        let usage = self.usage.unwrap_or_else(|| Usage { output: estimate_tokens(chars, 0), ..Usage::default() });
        Message::Assistant { content, model: self.model, served: self.served, usage, stop, error }
    }
}

fn refusal_default() -> String {
    "The model declined the request.".to_string()
}

/// The error text of a refusal; `stop_details` and its `category` can be null or missing.
fn refusal_text(details: &Value, key: Option<&str>) -> Option<String> {
    let category = details["category"].as_str().filter(|c| !c.is_empty());
    Some(match category {
        Some(category) => {
            format!("The model declined the request ({}).", server_text(category, key, EVENT_TEXT_MAX))
        }
        None => refusal_default(),
    })
}

/// The HTTP status that goes with an error type of the API, so the retry rules treat a stream error as
/// they would the same error as a status.
fn error_code(kind: &str) -> u16 {
    match kind {
        "invalid_request_error" => 400,
        "authentication_error" => 401,
        "billing_error" => 402,
        "permission_error" => 403,
        "not_found_error" => 404,
        "request_too_large" => 413,
        "rate_limit_error" => 429,
        "overloaded_error" => 529,
        _ => 500,
    }
}
