use crate::canonical::canonical_json;
use crate::{Result, SessionError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    Session,
    Resume,
    Message,
    ModelRequest,
    ToolCall,
    ToolResult,
    Approval,
    Net,
    Inputs,
    Compaction,
    ModelChange,
    Label,
    Recovered,
    Close,
}

pub const ALL_TYPES: [EntryType; 14] = [
    EntryType::Session,
    EntryType::Resume,
    EntryType::Message,
    EntryType::ModelRequest,
    EntryType::ToolCall,
    EntryType::ToolResult,
    EntryType::Approval,
    EntryType::Net,
    EntryType::Inputs,
    EntryType::Compaction,
    EntryType::ModelChange,
    EntryType::Label,
    EntryType::Recovered,
    EntryType::Close,
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub v: u32,
    pub seq: u64,
    pub id: String,
    pub parent: Option<String>,
    pub t: String,
    pub mono_ms: u64,
    #[serde(rename = "type")]
    pub ty: EntryType,
    pub data: Value,
}

impl Entry {
    /// The stored form: canonical JSON without the trailing newline.
    pub fn to_line(&self) -> String {
        // serialising plain fields and a Value cannot fail; Null would only appear if it did
        canonical_json(&serde_json::to_value(self).unwrap_or(Value::Null))
    }

    pub fn from_line(line: &str) -> Result<Entry> {
        serde_json::from_str(line).map_err(|error| SessionError::Malformed(error.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeHead {
    pub size: u64,
    pub root: crate::Hash,
}
