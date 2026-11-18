//! Model provider clients.

mod anthropic;
mod client;
mod error;
mod openai;
mod overflow;
mod redact;
mod retry;
mod sse;
mod toolcall;
mod types;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use client::{Client, body_bytes, request_body};
pub use error::{ProviderError, Result};
pub use overflow::{is_overflow, is_thinking_binding_error};
pub use toolcall::{repair_json, validate};
pub use types::{
    Api, Block, Message, ModelConfig, Request, StopReason, StreamEvent, ToolDef, Usage, estimate_tokens,
    native_anthropic_https, without_userinfo,
};
