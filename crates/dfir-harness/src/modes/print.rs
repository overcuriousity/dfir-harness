//! Print mode: the final assistant text on stdout, and one sentence on stderr when the run did not end `Done`.

use dfh_agent::{Event, RunOutcome};
use dfh_provider::{Block, Message, StopReason};

use crate::commands::print;
use crate::error::Result;

#[derive(Default)]
pub struct Print {
    /// The configured name of the session's model.
    model: String,
    base_url: String,
    /// The text blocks of the newest assistant message.
    text: Vec<String>,
    /// The error of the newest assistant message, when it ended in one.
    error: Option<String>,
}

impl Print {
    pub fn new(model: &str, base_url: &str) -> Print {
        Print { model: model.to_string(), base_url: base_url.to_string(), ..Print::default() }
    }

    pub fn observe(&mut self, event: &Event) {
        if let Event::MessageEnd { message: Message::Assistant { content, stop, error, .. }, .. } = event {
            self.text = content
                .iter()
                .filter_map(|block| match block {
                    Block::Text { text } => Some(text.clone()),
                    _ => None,
                })
                .collect();
            self.error = if *stop == StopReason::Error { error.clone() } else { None };
        }
    }

    /// The text of a reply that ended normally or at the output limit; then the sentence for any end but `Done`.
    pub fn finish(&self, outcome: RunOutcome) -> Result<()> {
        if matches!(outcome, RunOutcome::Done | RunOutcome::Length) {
            print(&format!("{}\n", self.text.join("\n")))?;
        }
        if let Some(sentence) = self.sentence(outcome) {
            eprintln!("{sentence}");
        }
        Ok(())
    }

    fn sentence(&self, outcome: RunOutcome) -> Option<String> {
        match outcome {
            RunOutcome::Done => None,
            RunOutcome::Error => Some(match &self.error {
                Some(error) => format!(
                    "The request to model `{}` at {} failed: {}.",
                    self.model,
                    self.base_url,
                    error.trim().trim_end_matches('.').replace('\n', " ")
                ),
                None => "The run ended in an error; the warning above says why.".into(),
            }),
            RunOutcome::Aborted => Some("The run was aborted.".into()),
            RunOutcome::Length => Some(format!(
                "The reply reached the output limit of model `{0}`; raise models.{0}.max_tokens for longer replies.",
                self.model
            )),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dfh_provider::Usage;

    fn assistant(content: Vec<Block>, stop: StopReason, error: Option<&str>) -> Event {
        let message = Message::Assistant {
            content,
            model: "m".into(),
            usage: Usage::default(),
            stop,
            error: error.map(Into::into),
        };
        Event::MessageEnd { entry: "e".into(), message }
    }

    #[test]
    fn only_the_text_blocks_of_the_newest_assistant_message_are_kept() {
        let mut print = Print::default();
        print.observe(&assistant(vec![Block::Text { text: "first".into() }], StopReason::ToolUse, None));
        let thinking = Block::Thinking { text: "hm".into(), signature: None, redacted: None };
        print.observe(&assistant(
            vec![thinking, Block::Text { text: "a".into() }, Block::Text { text: "b".into() }],
            StopReason::Stop,
            None,
        ));
        assert_eq!(print.text, ["a", "b"]);
        assert_eq!(print.sentence(RunOutcome::Done), None);
    }

    #[test]
    fn an_error_is_named_by_the_error_of_the_newest_assistant_message() {
        let mut print = Print::new("local", "http://127.0.0.1:8080/v1");
        print.observe(&assistant(vec![], StopReason::Error, Some("the server answered 500: one\ntwo.\n")));
        assert_eq!(
            print.sentence(RunOutcome::Error).as_deref(),
            Some("The request to model `local` at http://127.0.0.1:8080/v1 failed: the server answered 500: one two.")
        );
        print.observe(&assistant(vec![], StopReason::ToolUse, None));
        assert_eq!(
            print.sentence(RunOutcome::Error).as_deref(),
            Some("The run ended in an error; the warning above says why.")
        );
        assert_eq!(print.sentence(RunOutcome::Aborted).as_deref(), Some("The run was aborted."));
    }
}
