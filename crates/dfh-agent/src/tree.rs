//! The session as a tree (spec 10): every entry with its parent, whether it lies on the current branch, its label
//! and a one-line summary.

use std::collections::{HashMap, HashSet};

use dfh_provider::{Block, Message};
use dfh_session::{Entry, EntryType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const SUMMARY_CHARS: usize = 80;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TreeNode {
    pub id: String,
    pub parent: Option<String>,
    #[serde(rename = "type")]
    pub ty: EntryType,
    pub summary: String,
    pub label: Option<String>,
    pub on_branch: bool,
}

/// The `label` payload (I3): `label` null removes the target's label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LabelEntry {
    pub target: String,
    pub label: Option<String>,
}

/// One node per entry, in log order; `branch` is the current branch.
pub(crate) fn tree(entries: &[Entry], branch: &[&Entry]) -> Vec<TreeNode> {
    let on_branch: HashSet<&str> = branch.iter().map(|entry| entry.id.as_str()).collect();
    // The newest label of a target wins, wherever in the tree it was written.
    let mut labels: HashMap<String, Option<String>> = HashMap::new();
    for entry in entries.iter().filter(|entry| entry.ty == EntryType::Label) {
        if let Ok(label) = LabelEntry::deserialize(&entry.data) {
            labels.insert(label.target, label.label);
        }
    }
    entries
        .iter()
        .map(|entry| TreeNode {
            id: entry.id.clone(),
            parent: entry.parent.clone(),
            ty: entry.ty,
            summary: summary(entry),
            label: labels.get(&entry.id).cloned().flatten(),
            on_branch: on_branch.contains(entry.id.as_str()),
        })
        .collect()
}

/// What the entry says, on one line, at most 80 characters; the type's name where it says nothing short.
fn summary(entry: &Entry) -> String {
    let said = match entry.ty {
        EntryType::Message => Message::deserialize(&entry.data).ok().and_then(|message| message_summary(&message)),
        EntryType::ToolResult => entry.data["text"].as_str().and_then(|text| text.lines().next()).map(str::to_owned),
        EntryType::Compaction => entry.data["summary"].as_str().map(|summary| format!("compaction: {summary}")),
        _ => None,
    };
    let said = said.unwrap_or_else(|| type_name(entry.ty));
    let line = said.split_whitespace().collect::<Vec<_>>().join(" ");
    line.chars().take(SUMMARY_CHARS).collect()
}

fn message_summary(message: &Message) -> Option<String> {
    let content = match message {
        Message::User { content } | Message::Assistant { content, .. } | Message::ToolResult { content, .. } => content,
    };
    let text = content.iter().find_map(|block| match block {
        Block::Text { text } if !text.trim().is_empty() => Some(text.clone()),
        _ => None,
    });
    text.or_else(|| {
        content.iter().find_map(|block| match block {
            Block::ToolCall { name, arguments, .. } => Some(format!("→ {name} {}", call_subject(arguments))),
            _ => None,
        })
    })
}

/// The argument list of an `exec`, the path of the other tools.
fn call_subject(arguments: &Value) -> String {
    match arguments.get("argv").and_then(Value::as_array) {
        Some(argv) => argv.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
        None => arguments.get("path").and_then(Value::as_str).unwrap_or_default().to_owned(),
    }
}

fn type_name(ty: EntryType) -> String {
    serde_json::to_value(ty).ok().and_then(|name| name.as_str().map(str::to_owned)).unwrap_or_default()
}
