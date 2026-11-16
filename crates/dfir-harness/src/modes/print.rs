//! Print mode: the final assistant text on stdout, and one sentence on stderr when the run did not end `Done`.

use std::io::{self, IsTerminal};

use dfh_agent::{Event, RunOutcome};
use dfh_provider::{Block, Message, StopReason, without_userinfo};

use crate::commands::print;
use crate::error::Result;
use crate::term;

#[derive(Default)]
pub struct Print {
    /// The configured name of the session's model.
    model: String,
    /// Without user name and password, as the client's errors show it.
    base_url: String,
    /// The text blocks of the newest assistant message.
    text: Vec<String>,
    /// The error of the newest assistant message, when it ended in one.
    error: Option<String>,
}

impl Print {
    pub fn new(model: &str, base_url: &str) -> Print {
        Print { model: model.to_string(), base_url: without_userinfo(base_url), ..Print::default() }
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
    /// The sentence is printed whatever became of the text.
    pub fn finish(&self, outcome: RunOutcome) -> Result<()> {
        let printed = match outcome {
            RunOutcome::Done | RunOutcome::Length => print(&self.answer(io::stdout().is_terminal())).map(drop),
            RunOutcome::Error | RunOutcome::Aborted => Ok(()),
        };
        if let Some(sentence) = self.sentence(outcome) {
            eprintln!("{}", term::line(&sentence));
        }
        printed
    }

    /// The answer as stdout gets it. On a terminal its control characters are shown, not sent: what the model
    /// says can be steered by the evidence it reads. A pipe gets the text as it is.
    fn answer(&self, terminal: bool) -> String {
        let text = format!("{}\n", self.text.join("\n"));
        if terminal { term::block(&text) } else { text }
    }

    fn sentence(&self, outcome: RunOutcome) -> Option<String> {
        match outcome {
            RunOutcome::Done => None,
            RunOutcome::Error => Some(match &self.error {
                // A connection error names the URL itself.
                Some(error) if !self.base_url.is_empty() && error.contains(&self.base_url) => {
                    format!("The request to model `{}` failed: {}.", self.model, tail(error))
                }
                Some(error) => {
                    format!("The request to model `{}` at {} failed: {}.", self.model, self.base_url, tail(error))
                }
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

/// An inner message as the end of a sentence: one line, no period of its own.
fn tail(text: &str) -> String {
    text.trim().trim_end_matches('.').replace('\n', " ")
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
            served: None,
            usage: Usage::default(),
            stop,
            error: error.map(Into::into),
        };
        Event::MessageEnd { entry: "e".into(), message }
    }

    #[test]
    fn the_answer_is_escaped_for_a_terminal_and_raw_for_a_pipe() {
        let mut print = Print::default();
        print.observe(&assistant(
            vec![Block::Text { text: "a\u{1b}]52;c;eA==\u{7}\tb\nc".into() }],
            StopReason::Stop,
            None,
        ));
        assert_eq!(print.answer(true), "a\\x1b]52;c;eA==\\x07\tb\nc\n");
        assert_eq!(print.answer(false), "a\u{1b}]52;c;eA==\u{7}\tb\nc\n");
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
        let refused = "connection failed: http://127.0.0.1:8080/v1/chat/completions: refused";
        print.observe(&assistant(vec![], StopReason::Error, Some(refused)));
        assert_eq!(
            print.sentence(RunOutcome::Error).as_deref(),
            Some(
                "The request to model `local` failed: connection failed: http://127.0.0.1:8080/v1/chat/completions: \
                 refused."
            )
        );
        print.observe(&assistant(vec![], StopReason::ToolUse, None));
        assert_eq!(
            print.sentence(RunOutcome::Error).as_deref(),
            Some("The run ended in an error; the warning above says why.")
        );
        assert_eq!(print.sentence(RunOutcome::Aborted).as_deref(), Some("The run was aborted."));
    }

    #[test]
    fn the_error_sentence_shows_the_base_url_without_user_name_or_password() {
        let mut print = Print::new("local", "http://user:hunter2@127.0.0.1:8080/v1");
        print.observe(&assistant(vec![], StopReason::Error, Some("the server answered 500: broken")));
        assert_eq!(
            print.sentence(RunOutcome::Error).as_deref(),
            Some("The request to model `local` at http://127.0.0.1:8080/v1 failed: the server answered 500: broken.")
        );
        // The client's error names the URL as the redacted form; it is recognised as naming it.
        let refused = "connection failed: http://127.0.0.1:8080/v1/chat/completions: refused";
        print.observe(&assistant(vec![], StopReason::Error, Some(refused)));
        let sentence = print.sentence(RunOutcome::Error).unwrap();
        assert!(sentence.starts_with("The request to model `local` failed: "), "{sentence}");
    }
}
