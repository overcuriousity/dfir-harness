//! Message and request types shared by both wire formats.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

fn is_false(value: &bool) -> bool {
    !*value
}

/// One piece of a message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    Text {
        text: String,
    },
    Thinking {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// A `redacted_thinking` payload.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redacted: Option<String>,
    },
    /// Base64 data.
    Image {
        mime: String,
        data: String,
    },
    ToolCall {
        id: String,
        name: String,
        arguments: Value,
        #[serde(default, skip_serializing_if = "is_false")]
        recovered: bool,
    },
}

/// One message of the conversation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Message {
    User {
        content: Vec<Block>,
    },
    Assistant {
        content: Vec<Block>,
        /// The configured model id, as the request named it.
        model: String,
        /// The model name the server reported in its reply; logs written before the field existed lack it.
        #[serde(default)]
        served: Option<String>,
        usage: Usage,
        stop: StopReason,
        error: Option<String>,
    },
    ToolResult {
        call_id: String,
        tool: String,
        content: Vec<Block>,
        is_error: bool,
    },
}

/// Token counts of one reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    /// Whether the server reported these numbers (false: they are zero because it said nothing).
    pub reported: bool,
}

/// Why a reply ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopReason {
    #[serde(rename = "stop")]
    Stop,
    #[serde(rename = "length")]
    Length,
    #[serde(rename = "toolUse")]
    ToolUse,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "aborted")]
    Aborted,
}

/// The wire format of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Api {
    Openai,
    Anthropic,
    AnthropicOauth,
}

/// Whether `base_url` is native Anthropic and, if so, whether it uses HTTPS.
pub fn native_anthropic_https(base_url: &str) -> Option<bool> {
    let url = reqwest::Url::parse(base_url).ok()?;
    (url.host_str() == Some("api.anthropic.com")).then(|| url.scheme() == "https")
}

/// One configured model.
#[derive(Clone)]
pub struct ModelConfig {
    pub name: String,
    pub api: Api,
    pub base_url: String,
    pub model: String,
    pub context_window: u64,
    pub max_tokens: u64,
    pub images: bool,
    pub api_key: Option<String>,
    pub idle_timeout_s: u64,
    pub proxy: Option<String>,
    pub sampling: serde_json::Map<String, Value>,
}

pub(crate) fn is_claude_oauth(model: &ModelConfig) -> bool {
    model.api == Api::AnthropicOauth
}

impl fmt::Debug for ModelConfig {
    /// The API key is never printed, only whether there is one; the URLs without user name and password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelConfig")
            .field("name", &self.name)
            .field("api", &self.api)
            .field("base_url", &without_userinfo(&self.base_url))
            .field("model", &self.model)
            .field("context_window", &self.context_window)
            .field("max_tokens", &self.max_tokens)
            .field("images", &self.images)
            .field("api_key", &self.api_key.as_ref().map(|_| "<set>"))
            .field("idle_timeout_s", &self.idle_timeout_s)
            .field("proxy", &self.proxy.as_deref().map(without_userinfo))
            .field("sampling", &self.sampling)
            .finish()
    }
}

/// `url` with the user name and password of its authority removed, everything else as given: what logs, entries
/// and messages show of a configured URL.
pub fn without_userinfo(url: &str) -> String {
    let Some(scheme) = url.find("://") else { return url.to_owned() };
    let start = scheme + 3;
    let rest = &url[start..];
    let authority = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority].rfind('@') {
        Some(at) => format!("{}{}", &url[..start], &rest[at + 1..]),
        None => url.to_owned(),
    }
}

/// A tool as the model is told about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// What is sent to the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDef>,
}

/// Progress of a reply while it streams.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    Text(String),
    Thinking(String),
    ToolCallStarted { name: String },
    Retry { attempt: u32, delay_ms: u64, reason: String },
}

/// The stop reason of a complete reply that named none: both formats call it `ToolUse` when it carries
/// structured tool calls.
pub(crate) fn missing_stop(has_calls: bool) -> StopReason {
    if has_calls { StopReason::ToolUse } else { StopReason::Stop }
}

/// Characters / 3.5 rounded up, plus 1200 per image.
pub fn estimate_tokens(text_chars: usize, images: usize) -> u64 {
    let chars = text_chars as u64;
    (chars * 2).div_ceil(7) + 1200 * images as u64
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testkit::canonical;
    use serde_json::json;

    #[test]
    fn an_assistant_message_has_its_pinned_form() {
        let m = Message::Assistant {
            content: vec![
                Block::Thinking { text: "hm".into(), signature: Some("sig".into()), redacted: None },
                Block::Text { text: "hi".into() },
                Block::ToolCall {
                    id: "call_1".into(),
                    name: "read".into(),
                    arguments: json!({"path": "a"}),
                    recovered: false,
                },
            ],
            model: "qwen3-coder".into(),
            served: Some("qwen3-coder-30b-q8".into()),
            usage: Usage { input: 10, output: 5, cache_read: 0, cache_write: 0, reported: true },
            stop: StopReason::ToolUse,
            error: None,
        };
        assert_eq!(
            canonical(&m),
            r#"{"content":[{"signature":"sig","text":"hm","type":"thinking"},{"text":"hi","type":"text"},{"arguments":{"path":"a"},"id":"call_1","name":"read","type":"tool_call"}],"error":null,"model":"qwen3-coder","role":"assistant","served":"qwen3-coder-30b-q8","stop":"toolUse","usage":{"cache_read":0,"cache_write":0,"input":10,"output":5,"reported":true}}"#
        );
        assert_eq!(serde_json::from_str::<Message>(&canonical(&m)).unwrap(), m);
    }

    #[test]
    fn an_assistant_message_without_a_served_model_writes_null_and_reads_a_log_that_lacks_the_key() {
        let m = Message::Assistant {
            content: vec![],
            model: "m".into(),
            served: None,
            usage: Usage::default(),
            stop: StopReason::Stop,
            error: None,
        };
        let usage = r#"{"cache_read":0,"cache_write":0,"input":0,"output":0,"reported":false}"#;
        assert_eq!(
            canonical(&m),
            format!(
                r#"{{"content":[],"error":null,"model":"m","role":"assistant","served":null,"stop":"stop","usage":{usage}}}"#
            )
        );
        let older =
            format!(r#"{{"content":[],"error":null,"model":"m","role":"assistant","stop":"stop","usage":{usage}}}"#);
        assert_eq!(serde_json::from_str::<Message>(&older).unwrap(), m);
    }

    #[test]
    fn a_user_message_and_a_tool_result_have_their_pinned_forms() {
        let user = Message::User {
            content: vec![
                Block::Text { text: "q".into() },
                Block::Image { mime: "image/png".into(), data: "AAAA".into() },
            ],
        };
        assert_eq!(
            canonical(&user),
            r#"{"content":[{"text":"q","type":"text"},{"data":"AAAA","mime":"image/png","type":"image"}],"role":"user"}"#
        );
        assert_eq!(serde_json::from_str::<Message>(&canonical(&user)).unwrap(), user);
        let result = Message::ToolResult {
            call_id: "call_1".into(),
            tool: "read".into(),
            content: vec![Block::Text { text: "[t1 ok]".into() }],
            is_error: false,
        };
        assert_eq!(
            canonical(&result),
            r#"{"call_id":"call_1","content":[{"text":"[t1 ok]","type":"text"}],"is_error":false,"role":"tool_result","tool":"read"}"#
        );
        assert_eq!(serde_json::from_str::<Message>(&canonical(&result)).unwrap(), result);
    }

    #[test]
    fn the_stop_reasons_are_spelled_as_in_the_spec() {
        let all = [
            (StopReason::Stop, "\"stop\""),
            (StopReason::Length, "\"length\""),
            (StopReason::ToolUse, "\"toolUse\""),
            (StopReason::Error, "\"error\""),
            (StopReason::Aborted, "\"aborted\""),
        ];
        for (reason, text) in all {
            assert_eq!(serde_json::to_string(&reason).unwrap(), text);
            assert_eq!(serde_json::from_str::<StopReason>(text).unwrap(), reason);
        }
        assert_eq!(serde_json::to_string(&Api::Openai).unwrap(), "\"openai\"");
        assert_eq!(serde_json::to_string(&Api::Anthropic).unwrap(), "\"anthropic\"");
    }

    #[test]
    fn optional_block_fields_are_left_out_when_empty() {
        let thinking = Block::Thinking { text: "t".into(), signature: None, redacted: None };
        assert_eq!(canonical(&thinking), r#"{"text":"t","type":"thinking"}"#);
        let call = |recovered| Block::ToolCall { id: "c".into(), name: "n".into(), arguments: json!({}), recovered };
        assert_eq!(canonical(&call(false)), r#"{"arguments":{},"id":"c","name":"n","type":"tool_call"}"#);
        assert_eq!(
            canonical(&call(true)),
            r#"{"arguments":{},"id":"c","name":"n","recovered":true,"type":"tool_call"}"#
        );
        let back: Block = serde_json::from_str(&canonical(&call(false))).unwrap();
        assert_eq!(back, call(false));
    }

    #[test]
    fn tokens_are_estimated_as_characters_over_3_5_plus_1200_per_image() {
        assert_eq!(estimate_tokens(7, 0), 2);
        assert_eq!(estimate_tokens(8, 0), 3);
        assert_eq!(estimate_tokens(0, 2), 2400);
    }

    #[test]
    fn a_model_configs_debug_output_never_shows_the_api_key() {
        let config = ModelConfig {
            name: "m".into(),
            api: Api::Openai,
            base_url: "http://x".into(),
            model: "q".into(),
            context_window: 1,
            max_tokens: 1,
            images: false,
            api_key: Some("sk-secret".into()),
            idle_timeout_s: 1,
            proxy: None,
            sampling: serde_json::Map::new(),
        };
        let shown = format!("{config:?}");
        assert!(!shown.contains("sk-secret"));
        assert!(shown.contains("<set>"));
    }

    #[test]
    fn a_url_loses_only_its_user_name_and_password() {
        assert_eq!(without_userinfo("http://user:pw@127.0.0.1:8080/v1"), "http://127.0.0.1:8080/v1");
        assert_eq!(without_userinfo("https://token@host"), "https://host");
        assert_eq!(without_userinfo("http://a:b@c@host/x?y=1"), "http://host/x?y=1");
        for kept in ["http://host", "http://host/v1/", "http://host/a@b", "http://host?u=a@b", "not a url", ""] {
            assert_eq!(without_userinfo(kept), kept);
        }
    }

    #[test]
    fn a_model_configs_debug_output_shows_its_urls_without_user_name_or_password() {
        let config = ModelConfig {
            name: "m".into(),
            api: Api::Openai,
            base_url: "http://user:hunter2@127.0.0.1:8080/v1".into(),
            model: "q".into(),
            context_window: 1,
            max_tokens: 1,
            images: false,
            api_key: None,
            idle_timeout_s: 1,
            proxy: Some("http://squid:proxypass@10.0.0.1:3128".into()),
            sampling: serde_json::Map::new(),
        };
        let shown = format!("{config:?}");
        assert!(!shown.contains("hunter2") && !shown.contains("proxypass"), "{shown}");
        assert!(!shown.contains("user") && !shown.contains("squid"), "{shown}");
        assert!(shown.contains("\"http://127.0.0.1:8080/v1\""), "{shown}");
        assert!(shown.contains("\"http://10.0.0.1:3128\""), "{shown}");
    }

    #[test]
    fn api_serialization_preserves_anthropic_and_records_the_oauth_discriminator() {
        assert_eq!(serde_json::to_string(&Api::AnthropicOauth).unwrap(), "\"anthropic_oauth\"");
        assert_eq!(serde_json::from_str::<Api>("\"anthropic_oauth\"").unwrap(), Api::AnthropicOauth);
        assert_eq!(serde_json::from_str::<Api>("\"anthropic\"").unwrap(), Api::Anthropic);
        assert_eq!(serde_json::to_string(&Api::Anthropic).unwrap(), "\"anthropic\"");
    }

    #[test]
    fn native_anthropic_https_distinguishes_secure_insecure_and_gateway_urls() {
        for base_url in [
            "https://api.anthropic.com/v1",
            "https://api.anthropic.com:8443/v1",
            "https://user:pw@api.anthropic.com/v1",
        ] {
            assert_eq!(native_anthropic_https(base_url), Some(true), "{base_url}");
        }
        for base_url in ["http://api.anthropic.com/v1", "ftp://api.anthropic.com/v1"] {
            assert_eq!(native_anthropic_https(base_url), Some(false), "{base_url}");
        }
        for base_url in [
            "https://api.anthropic.com.evil.test/v1",
            "https://sub.api.anthropic.com/v1",
            "https://api.anthropic.com@evil.test/v1",
            "https://gateway.test/anthropic",
            "not a URL",
        ] {
            assert_eq!(native_anthropic_https(base_url), None, "{base_url}");
        }
    }
}
