//! The slash commands.

use super::keys::Action;
use super::picker::PickerKind;
use super::state::App;
use super::theme::Status;

/// Name and what it does, in the order they are listed.
pub const COMMANDS: [(&str, &str); 7] = [
    ("/model", "use another model"),
    ("/compact", "summarise the older conversation"),
    ("/seal", "seal the log now"),
    ("/tree", "continue from an earlier entry"),
    ("/resume", "open another session"),
    ("/new", "start a new session"),
    ("/quit", "close the session and leave"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Model(Option<String>),
    Compact,
    Seal,
    Tree,
    Resume,
    New,
    Quit,
}

pub fn parse_command(text: &str) -> Result<Command, String> {
    let mut words = text.split_whitespace();
    let name = words.next().unwrap_or("");
    let argument = words.next();
    let command = match name {
        "/model" => return Ok(Command::Model(argument.map(str::to_owned))),
        "/compact" => Command::Compact,
        "/seal" => Command::Seal,
        "/tree" => Command::Tree,
        "/resume" => Command::Resume,
        "/new" => Command::New,
        "/quit" => Command::Quit,
        _ => {
            let known: Vec<&str> = COMMANDS.iter().map(|(name, _)| *name).collect();
            return Err(format!("Unknown command {name}. Commands: {}", known.join(" ")));
        }
    };
    match argument {
        Some(_) => Err(format!("{name} takes no argument.")),
        None => Ok(command),
    }
}

/// The commands a text that is being typed could still become; none once it holds a space or is no command.
pub fn candidates(typed: &str) -> Vec<(&'static str, &'static str)> {
    if !typed.starts_with('/') || typed.starts_with("//") || typed.contains(char::is_whitespace) {
        return Vec::new();
    }
    COMMANDS.iter().filter(|(name, _)| name.starts_with(typed)).copied().collect()
}

impl App {
    /// Runs a command line. It never reaches the model.
    pub(super) fn command(&mut self, text: &str) -> Vec<Action> {
        let command = match parse_command(text) {
            Ok(command) => command,
            Err(message) => {
                self.notice(Status::Attention, &message);
                return Vec::new();
            }
        };
        match command {
            Command::Model(Some(name)) => vec![Action::SetModel(name)],
            Command::Model(None) => {
                self.open_picker(PickerKind::Model(self.models.clone()));
                Vec::new()
            }
            Command::Compact if self.is_busy() => {
                self.notice(Status::Attention, "Wait for the run to finish or abort it first.");
                Vec::new()
            }
            Command::Compact => vec![Action::Compact],
            Command::Seal => vec![Action::Seal],
            Command::Tree => vec![Action::OpenTree],
            Command::Resume => vec![Action::OpenResume],
            Command::New => vec![Action::NewSession],
            Command::Quit => vec![Action::Quit],
        }
    }

    /// Tab: the one command the input can still become.
    pub(super) fn complete(&mut self) {
        if let [(name, _)] = candidates(&self.input.text())[..] {
            self.input.set(&format!("{name} "));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crossterm::event::KeyCode;
    use dfh_agent::Event;
    use insta::assert_snapshot;

    use super::*;
    use crate::tui::state::Item;
    use crate::tui::testing::*;
    use crate::tui::transcript::screen;

    #[test]
    fn the_seven_commands_parse() {
        let parsed: Vec<Command> = COMMANDS.iter().map(|(name, _)| parse_command(name).unwrap()).collect();
        assert_eq!(
            parsed,
            [
                Command::Model(None),
                Command::Compact,
                Command::Seal,
                Command::Tree,
                Command::Resume,
                Command::New,
                Command::Quit
            ]
        );
        assert_eq!(parse_command("/model  local ").unwrap(), Command::Model(Some("local".into())));
        assert_eq!(parse_command("/seal now").unwrap_err(), "/seal takes no argument.");
    }

    #[test]
    fn an_unknown_command_names_the_known_ones() {
        assert_eq!(
            parse_command("/modle").unwrap_err(),
            "Unknown command /modle. Commands: /model /compact /seal /tree /resume /new /quit"
        );
        let mut app = app();
        assert!(enter(&mut app, "/modle x").is_empty());
        assert!(matches!(&app.items()[0], Item::Notice { text, .. } if text.starts_with("Unknown command /modle.")));
    }

    #[test]
    fn typing_a_slash_lists_the_commands_and_filters_as_you_type() {
        let mut app = app();
        typed(&mut app, "/");
        assert_snapshot!("slash", screen(&app, 60, 12));
        typed(&mut app, "re");
        assert_snapshot!("slash_re", screen(&app, 60, 12));
        press(&mut app, [key(KeyCode::Tab)]);
        assert_eq!(app.input.text(), "/resume ");
        assert!(!screen(&app, 60, 12).contains("open another session"), "a finished name lists nothing");
        assert!(candidates("//etc").is_empty() && candidates("hello").is_empty());
    }

    #[test]
    fn model_with_a_name_changes_the_model_and_without_one_opens_the_picker() {
        let mut app = app().with_models(vec!["local".into(), "second".into()]);
        assert_eq!(enter(&mut app, "/model second"), [Action::SetModel("second".into())]);
        assert!(enter(&mut app, "/model").is_empty());
        assert_snapshot!("model_picker", screen(&app, 60, 12));
        let chosen = press(&mut app, [key(KeyCode::Down), key(KeyCode::Enter)]);
        assert_eq!(chosen, [Action::SetModel("second".into())]);
    }

    #[test]
    fn compact_seal_and_quit_emit_their_actions() {
        let mut app = app();
        assert_eq!(enter(&mut app, "/compact"), [Action::Compact]);
        assert_eq!(enter(&mut app, "/seal"), [Action::Seal]);
        assert_eq!(enter(&mut app, "/quit"), [Action::Quit]);
        assert_eq!(enter(&mut app, "/tree"), [Action::OpenTree]);
        assert_eq!(enter(&mut app, "/resume"), [Action::OpenResume]);
    }

    #[test]
    fn compact_while_busy_is_refused_in_a_notice() {
        let mut app = app();
        feed(&mut app, [Event::RunStart]);
        assert!(enter(&mut app, "/compact").is_empty());
        let refused = "Wait for the run to finish or abort it first.";
        assert_eq!(app.items(), [Item::Notice { status: Status::Attention, text: refused.into() }]);
    }

    #[test]
    fn new_starts_a_new_session() {
        assert_eq!(enter(&mut app(), "/new"), [Action::NewSession]);
    }

    #[test]
    fn a_command_is_never_sent_to_the_model() {
        let mut app = app();
        feed(&mut app, [Event::RunStart]);
        assert_eq!(enter(&mut app, "/seal"), [Action::Seal]);
        assert_eq!(enter(&mut app, "/nonsense"), []);
        typed(&mut app, "/seal");
        assert_eq!(press(&mut app, [with(KeyCode::Enter, crossterm::event::KeyModifiers::ALT)]), [Action::Seal]);
        assert!(app.items().iter().all(|item| !matches!(item, Item::User { .. })));
    }

    #[test]
    fn a_text_that_starts_with_two_slashes_is_a_prompt() {
        let mut app = app();
        assert_eq!(enter(&mut app, "//etc/passwd is odd"), [Action::Prompt("/etc/passwd is odd".into())]);
        assert_eq!(app.items(), [Item::User { text: "/etc/passwd is odd".into(), queued: None }]);
    }
}
