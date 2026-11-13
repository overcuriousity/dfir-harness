//! Tolerance for what models do to tool calls: broken argument JSON, arguments of the wrong
//! type, and calls written as text.

mod repair;
mod text;
mod validate;

pub use repair::repair_json;
pub(crate) use text::text_tool_calls;
pub use validate::validate;
