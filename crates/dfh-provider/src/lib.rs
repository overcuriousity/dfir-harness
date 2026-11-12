//! Model provider clients.

mod error;
mod toolcall;
mod types;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use error::{ProviderError, Result};
pub use toolcall::{repair_json, validate};
pub use types::{Api, Block, Message, ModelConfig, Request, StopReason, StreamEvent, ToolDef, Usage, estimate_tokens};
