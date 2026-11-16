//! What the agent tells the modes while it works (I7). Each event is emitted after the entry it reports is
//! durable.

use serde::Serialize;

use crate::approval::Question;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    RunStart,
    RunEnd {
        outcome: RunOutcome,
    },
    TurnStart,
    TurnEnd,
    MessageStart {
        role: String,
    },
    MessageDelta {
        kind: DeltaKind,
        text: String,
    },
    MessageEnd {
        /// The id of the `message` entry.
        entry: String,
        message: dfh_provider::Message,
    },
    ToolStart {
        call: String,
        tool: String,
        /// The arguments as the model gave them.
        arguments: serde_json::Value,
        network: bool,
    },
    ToolOutput {
        call: String,
        text: String,
    },
    ToolEnd {
        call: String,
        is_error: bool,
        exit: Option<i32>,
        duration_ms: u64,
        truncated: bool,
        text: String,
    },
    Queue {
        steering: usize,
        follow_ups: usize,
    },
    ApprovalRequest {
        question: Question,
    },
    ApprovalResolved {
        id: String,
        answer: String,
    },
    CompactionStart,
    /// Every `CompactionStart` is followed by one.
    CompactionEnd {
        /// The id of the `compaction` entry; `None` when the compaction failed.
        entry: Option<String>,
        tokens_before: u64,
        tokens_after: u64,
        /// Why no summary was written, as the end of a sentence.
        error: Option<String>,
    },
    Retry {
        attempt: u32,
        delay_ms: u64,
        reason: String,
    },
    Sealed {
        tree_size: u64,
        signed: bool,
        file: String,
    },
    ModelChanged {
        model: String,
    },
    Warning {
        message: String,
    },
}

/// How a run ended; print mode exits 0 for `Done` and 1 for the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Done,
    Error,
    Aborted,
    Length,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaKind {
    Text,
    Thinking,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn events_serialise_with_a_snake_case_type_tag() {
        let value = |event: Event| serde_json::to_value(event).unwrap();
        assert_eq!(value(Event::RunStart), json!({"type": "run_start"}));
        assert_eq!(
            value(Event::RunEnd { outcome: RunOutcome::Length }),
            json!({"type": "run_end", "outcome": "length"})
        );
        assert_eq!(
            value(Event::MessageDelta { kind: DeltaKind::Thinking, text: "hm".into() }),
            json!({"type": "message_delta", "kind": "thinking", "text": "hm"})
        );
        assert_eq!(
            value(Event::ApprovalResolved { id: "a1".into(), answer: "once".into() }),
            json!({"type": "approval_resolved", "id": "a1", "answer": "once"})
        );
    }
}
