//! Tolerance for what models do to tool calls: broken argument JSON, arguments of the wrong
//! type, and calls written as text.

mod repair;
mod text;
mod validate;

pub use repair::repair_json;
#[allow(unused_imports)] // used by the streaming clients (tasks 5 and 6)
pub(crate) use text::text_tool_calls;
pub use validate::validate;
