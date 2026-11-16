//! Keys: what each does to the interface, and what it asks of the agent.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use dfh_agent::Answer;

use super::commands::{Command, parse_command};
#[cfg(test)]
use super::input::Input;
use super::state::{App, Queued};
use super::text::sanitise;
use super::theme::Status;

/// How long a first Ctrl+C waits for the second.
const QUIT_WINDOW: Duration = Duration::from_secs(2);
/// What is said to input that waits while another session starts.
pub(super) const OPENING: &str = "Another session is being opened; wait for it, or press Esc to give it up.";

/// What a key asks of the agent or of the run loop.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Prompt(String),
    Steer(String),
    FollowUp(String),
    Abort,
    Answer {
        id: String,
        answer: Answer,
    },
    Compact,
    Seal,
    SetModel(String),
    Branch(String),
    Resume(PathBuf),
    NewSession,
    /// The loop fetches the tree and opens its picker.
    OpenTree,
    /// The loop lists the sessions and opens their picker.
    OpenResume,
    Quit,
}

impl App {
    pub fn on_key(&mut self, key: KeyEvent, now: Instant) -> Vec<Action> {
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }
        let (ctrl, alt, shift) = (
            key.modifiers.contains(KeyModifiers::CONTROL),
            key.modifiers.contains(KeyModifiers::ALT),
            key.modifiers.contains(KeyModifiers::SHIFT),
        );
        self.clock = now;
        if let Some(actions) = self.overlay_key(key, now) {
            return actions;
        }
        if !(ctrl && key.code == KeyCode::Char('c')) {
            self.quit_armed = None;
        }
        match key.code {
            KeyCode::Enter if shift => self.input.newline(),
            KeyCode::Char('j') if ctrl => self.input.newline(),
            KeyCode::Enter if alt => return self.submit(true),
            KeyCode::Enter => return self.submit(false),
            KeyCode::Esc if self.can_abort() => return vec![Action::Abort],
            KeyCode::Esc => {}
            KeyCode::Char('c') if ctrl => return self.interrupt(now),
            KeyCode::Char('d') if ctrl && self.input.is_empty() => {
                if !self.is_busy() {
                    return vec![Action::Quit];
                }
            }
            KeyCode::Char('d') if ctrl => self.input.delete(),
            KeyCode::Char('a') if ctrl => self.input.home(),
            KeyCode::Char('e') if ctrl => self.input.end(),
            KeyCode::Char('w') if ctrl => self.input.kill_word(),
            KeyCode::Char('u') if ctrl => self.input.kill_to_start(),
            KeyCode::Char('k') if ctrl => self.input.kill_to_end(),
            KeyCode::Char('o') if ctrl => self.expand_tools = !self.expand_tools,
            KeyCode::Char('t') if ctrl => self.expand_thinking = !self.expand_thinking,
            KeyCode::PageUp => self.scroll(-self.page()),
            KeyCode::PageDown => self.scroll(self.page()),
            KeyCode::Up if shift => self.scroll(-1),
            KeyCode::Down if shift => self.scroll(1),
            KeyCode::Up if self.input.is_multi_line() => self.input.vertical(false),
            KeyCode::Down if self.input.is_multi_line() => self.input.vertical(true),
            KeyCode::Up => self.recall(false),
            KeyCode::Down => self.recall(true),
            KeyCode::Left if alt || ctrl => self.input.word_left(),
            KeyCode::Right if alt || ctrl => self.input.word_right(),
            KeyCode::Left => self.input.left(),
            KeyCode::Right => self.input.right(),
            KeyCode::Home => self.input.home(),
            KeyCode::End => {
                self.input.end();
                self.scroll_top = None;
            }
            KeyCode::Backspace if alt => self.input.kill_word(),
            KeyCode::Backspace => self.input.backspace(),
            KeyCode::Delete => self.input.delete(),
            KeyCode::Tab => self.complete(),
            KeyCode::Char(character) if !ctrl && !alt => {
                self.input.insert(character.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        }
        Vec::new()
    }

    /// Pasted text goes into the input as text: its line ends become newlines and nothing in it acts as a key.
    pub fn on_paste(&mut self, text: String) {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        self.input.insert(&sanitise(&text));
    }

    /// Sends the input: a command runs, anything else goes to the agent.
    fn submit(&mut self, follow_up: bool) -> Vec<Action> {
        let text = self.input.text();
        if text.trim().is_empty() {
            return Vec::new();
        }
        if self.opening && parse_command(&text) != Ok(Command::Quit) {
            // kept in the input, to be sent once the other session is open
            self.notice(Status::Attention, OPENING);
            return Vec::new();
        }
        self.input.clear();
        self.history.push(text.clone());
        self.history_at = None;
        self.scroll_top = None;
        // `//path` is a prompt that starts with a slash.
        let text = match text.strip_prefix('/') {
            Some(rest) if rest.starts_with('/') => rest.to_owned(),
            Some(_) => return self.command(&text),
            None => text,
        };
        let busy = self.is_busy();
        if follow_up {
            self.show_sent(&text, busy.then_some(Queued::FollowUp));
            vec![Action::FollowUp(text)]
        } else if busy {
            self.show_sent(&text, Some(Queued::Steering));
            vec![Action::Steer(text)]
        } else {
            self.show_sent(&text, None);
            vec![Action::Prompt(text)]
        }
    }

    /// Ctrl+C: clears the input; with nothing to clear it stops the agent, or asks once before it quits.
    fn interrupt(&mut self, now: Instant) -> Vec<Action> {
        if !self.input.is_empty() {
            self.input.clear();
            return Vec::new();
        }
        if self.can_abort() {
            return vec![Action::Abort];
        }
        if self.quit_armed.is_some_and(|armed| now.duration_since(armed) <= QUIT_WINDOW) {
            return vec![Action::Quit];
        }
        self.quit_armed = Some(now);
        self.notice(Status::Neutral, "Press Ctrl+C again to quit.");
        Vec::new()
    }

    /// Walks the prompts of this session; below the newest lies the draft.
    fn recall(&mut self, newer: bool) {
        let at = match (self.history_at, newer) {
            (None, true) => return,
            (None, false) if self.history.is_empty() => return,
            (None, false) => {
                self.draft = self.input.text();
                self.history.len() - 1
            }
            (Some(at), false) => at.saturating_sub(1),
            (Some(at), true) if at + 1 == self.history.len() => {
                self.history_at = None;
                let draft = std::mem::take(&mut self.draft);
                self.input.set(&draft);
                return;
            }
            (Some(at), true) => at + 1,
        };
        self.history_at = Some(at);
        let recalled = self.history[at].clone();
        self.input.set(&recalled);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::{Duration, Instant};

    use crossterm::event::{KeyCode, KeyModifiers};
    use dfh_agent::Event;
    use insta::assert_snapshot;

    use super::*;
    use crate::tui::state::{Item, Queued};
    use crate::tui::testing::*;
    use crate::tui::transcript::screen;

    fn busy() -> crate::tui::state::App {
        let mut app = app();
        feed(&mut app, [Event::RunStart]);
        app
    }

    #[test]
    fn enter_submits_a_prompt_when_idle_and_steers_when_busy() {
        let mut app = app();
        assert_eq!(enter(&mut app, "hi"), [Action::Prompt("hi".into())]);
        assert_eq!(app.input.text(), "");
        let mut app = busy();
        assert_eq!(enter(&mut app, "wait"), [Action::Steer("wait".into())]);
    }

    #[test]
    fn an_empty_input_submits_nothing() {
        let mut app = app();
        assert!(enter(&mut app, "  ").is_empty());
        assert!(press(&mut app, [with(KeyCode::Enter, KeyModifiers::ALT)]).is_empty());
        assert!(app.items().is_empty());
    }

    #[test]
    fn alt_enter_queues_a_follow_up() {
        let alt_enter = with(KeyCode::Enter, KeyModifiers::ALT);
        let mut running = busy();
        typed(&mut running, "then this");
        assert_eq!(press(&mut running, [alt_enter]), [Action::FollowUp("then this".into())]);
        assert_eq!(running.items(), [Item::User { text: "then this".into(), queued: Some(Queued::FollowUp) }]);
        let mut app = app();
        typed(&mut app, "start");
        assert_eq!(press(&mut app, [alt_enter]), [Action::FollowUp("start".into())]);
        assert_eq!(app.items(), [Item::User { text: "start".into(), queued: None }]);
    }

    #[test]
    fn shift_enter_and_ctrl_j_insert_a_newline() {
        let mut app = app();
        typed(&mut app, "a");
        assert!(press(&mut app, [with(KeyCode::Enter, KeyModifiers::SHIFT)]).is_empty());
        typed(&mut app, "b");
        assert!(press(&mut app, [ctrl('j')]).is_empty());
        typed(&mut app, "c");
        assert_eq!(app.input.text(), "a\nb\nc");
        assert_eq!(press(&mut app, [key(KeyCode::Enter)]), [Action::Prompt("a\nb\nc".into())]);
    }

    #[test]
    fn esc_aborts_only_while_busy() {
        assert!(press(&mut app(), [key(KeyCode::Esc)]).is_empty());
        assert_eq!(press(&mut busy(), [key(KeyCode::Esc)]), [Action::Abort]);
    }

    #[test]
    fn esc_and_ctrl_c_abort_a_model_change_that_waits() {
        let mut app = app();
        app.set_changing_model(true);
        assert_eq!(press(&mut app, [key(KeyCode::Esc)]), [Action::Abort]);
        assert_eq!(press(&mut app, [ctrl('c')]), [Action::Abort]);
        app.set_changing_model(false);
        assert!(press(&mut app, [key(KeyCode::Esc)]).is_empty());
    }

    #[test]
    fn while_another_session_opens_esc_gives_it_up_and_input_waits() {
        let mut app = app();
        app.set_opening(true);
        assert_eq!(press(&mut app, [key(KeyCode::Esc)]), [Action::Abort]);
        typed(&mut app, "later");
        assert!(press(&mut app, [key(KeyCode::Enter)]).is_empty());
        assert_eq!(app.input.text(), "later");
        app.input.clear();
        typed(&mut app, "/quit");
        assert_eq!(press(&mut app, [key(KeyCode::Enter)]), [Action::Quit]);
    }

    #[test]
    fn ctrl_c_clears_then_warns_then_quits() {
        let mut app = app();
        let start = Instant::now();
        typed(&mut app, "draft");
        assert!(press_at(&mut app, [ctrl('c')], start).is_empty());
        assert_eq!((app.input.text(), app.items().len()), (String::new(), 0));
        assert!(press_at(&mut app, [ctrl('c')], start).is_empty());
        let warning = Item::Notice { status: Status::Neutral, text: "Press Ctrl+C again to quit.".into() };
        assert_eq!(app.items(), [warning]);
        // Too late: it warns again.
        assert!(press_at(&mut app, [ctrl('c')], start + Duration::from_secs(3)).is_empty());
        assert_eq!(app.items().len(), 2);
        assert_eq!(press_at(&mut app, [ctrl('c')], start + Duration::from_secs(4)), [Action::Quit]);
    }

    #[test]
    fn ctrl_c_with_an_empty_input_aborts_a_running_agent() {
        let mut app = busy();
        typed(&mut app, "x");
        assert!(press(&mut app, [ctrl('c')]).is_empty());
        assert_eq!(press(&mut app, [ctrl('c')]), [Action::Abort]);
        assert!(app.items().is_empty());
    }

    #[test]
    fn ctrl_d_quits_only_when_idle_with_an_empty_input() {
        assert_eq!(press(&mut app(), [ctrl('d')]), [Action::Quit]);
        assert!(press(&mut busy(), [ctrl('d')]).is_empty());
        let mut app = app();
        typed(&mut app, "ab");
        press(&mut app, [key(KeyCode::Home)]);
        assert!(press(&mut app, [ctrl('d')]).is_empty());
        assert_eq!(app.input.text(), "b", "with text it deletes forward");
    }

    #[test]
    fn a_paste_with_newlines_is_inserted_and_not_submitted() {
        let mut app = app();
        app.on_paste("a\nb\r\nc\rd\x1b[31m\te".into());
        assert_eq!(app.input.text(), "a\nb\nc\nd␛[31m    e");
        assert!(app.items().is_empty());
    }

    #[test]
    fn the_input_grows_to_eight_rows_and_then_scrolls() {
        let mut app = app();
        app.on_paste("one\ntwo\nthree".into());
        assert_snapshot!("input_three_lines", screen(&app, 40, 12));
        app.on_paste("\n4\n5\n6\n7\n8\n9\n10\n11\ntwelve".into());
        assert_snapshot!("input_twelve_lines", screen(&app, 40, 12));
    }

    #[test]
    fn a_long_line_wraps_inside_the_input() {
        let mut app = app();
        typed(&mut app, "abcdefghij");
        assert_eq!(app.input.rows(4).0, ["abcd", "efgh", "ij"]);
        assert_eq!(app.input.cursor_position(4), (2, 2));
        assert_eq!(app.input_rows(6), 3);
    }

    #[test]
    fn the_cursor_column_counts_display_width() {
        let mut input = Input::default();
        input.insert("日本");
        assert_eq!(input.cursor_position(40), (4, 0));
        let mut input = Input::default();
        input.insert("e\u{301}");
        assert_eq!(input.cursor_position(40), (1, 0));
        input.insert("\nab");
        assert_eq!(input.cursor_position(40), (2, 1));
    }

    #[test]
    fn backspace_removes_a_whole_grapheme() {
        let mut input = Input::default();
        input.insert("ae\u{301}");
        input.backspace();
        assert_eq!(input.text(), "a");
        input.insert("👨‍👩‍👧");
        input.left();
        input.delete();
        assert_eq!(input.text(), "a");
    }

    #[test]
    fn word_and_line_editing_keys_work() {
        let mut app = app();
        typed(&mut app, "one two  three");
        press(&mut app, [ctrl('w')]);
        assert_eq!(app.input.text(), "one two  ");
        press(&mut app, [ctrl('a')]);
        typed(&mut app, ">");
        press(&mut app, [ctrl('e')]);
        typed(&mut app, "<");
        assert_eq!(app.input.text(), ">one two  <");
        press(&mut app, [with(KeyCode::Left, KeyModifiers::ALT), with(KeyCode::Left, KeyModifiers::ALT), ctrl('k')]);
        assert_eq!(app.input.text(), ">one ");
        press(&mut app, [with(KeyCode::Left, KeyModifiers::ALT), with(KeyCode::Right, KeyModifiers::ALT)]);
        typed(&mut app, "!");
        assert_eq!(app.input.text(), ">one! ");
        press(&mut app, [key(KeyCode::Left), key(KeyCode::Left), ctrl('u')]);
        assert_eq!(app.input.text(), "e! ");
        press(&mut app, [key(KeyCode::Delete), key(KeyCode::Right), key(KeyCode::Backspace)]);
        assert_eq!(app.input.text(), " ");
    }

    #[test]
    fn up_walks_the_prompt_history_and_down_returns_to_the_draft() {
        let mut app = app();
        enter(&mut app, "first");
        enter(&mut app, "second");
        typed(&mut app, "draft");
        let (up, down) = (key(KeyCode::Up), key(KeyCode::Down));
        press(&mut app, [up]);
        assert_eq!(app.input.text(), "second");
        press(&mut app, [up, up]);
        assert_eq!(app.input.text(), "first");
        press(&mut app, [down]);
        assert_eq!(app.input.text(), "second");
        press(&mut app, [down, down]);
        assert_eq!(app.input.text(), "draft");
    }

    #[test]
    fn up_and_down_move_inside_a_multi_line_input() {
        let mut app = app();
        enter(&mut app, "earlier");
        app.on_paste("abc\nde".into());
        press(&mut app, [key(KeyCode::Up)]);
        typed(&mut app, "X");
        assert_eq!(app.input.text(), "abXc\nde");
        press(&mut app, [key(KeyCode::Down)]);
        typed(&mut app, "Y");
        assert_eq!(app.input.text(), "abXc\ndeY");
    }

    #[test]
    fn the_submitted_text_is_shown_at_once_as_a_user_item() {
        let mut app = app();
        enter(&mut app, "hi");
        assert_eq!(app.items(), [Item::User { text: "hi".into(), queued: None }]);
        feed(&mut app, [Event::RunStart, user("hi")]);
        assert_eq!(app.items().len(), 1, "its entry does not show it twice");
        enter(&mut app, "more");
        assert_eq!(app.items()[1], Item::User { text: "more".into(), queued: Some(Queued::Steering) });
    }

    #[test]
    fn the_keys_that_expand_and_scroll_do_so() {
        let mut app = app();
        for n in 0..30 {
            feed(&mut app, [user(&format!("message {n}"))]);
        }
        screen(&app, 40, 10);
        press(&mut app, [ctrl('o'), ctrl('t')]);
        assert!(app.expand_tools && app.expand_thinking);
        press(&mut app, [key(KeyCode::PageUp), with(KeyCode::Up, KeyModifiers::SHIFT)]);
        assert!(screen(&app, 40, 10).contains("↓ 8 lines"), "{}", screen(&app, 40, 10));
        press(&mut app, [with(KeyCode::Down, KeyModifiers::SHIFT)]);
        assert!(screen(&app, 40, 10).contains("↓ 7 lines"));
        press(&mut app, [key(KeyCode::End)]);
        assert!(!screen(&app, 40, 10).contains('↓'));
        press(&mut app, [key(KeyCode::PageUp), key(KeyCode::PageDown)]);
        assert!(!screen(&app, 40, 10).contains('↓'));
    }

    #[test]
    fn a_key_release_does_nothing() {
        let mut app = app();
        let mut release = key(KeyCode::Char('x'));
        release.kind = crossterm::event::KeyEventKind::Release;
        press(&mut app, [release]);
        assert_eq!(app.input.text(), "");
    }

    #[test]
    fn at_the_end_of_a_full_row_the_cursor_is_on_the_next() {
        let mut input = Input::default();
        input.insert("abcd");
        assert_eq!(input.cursor_position(4), (0, 1));
        assert_eq!(input.rows(4).0, ["abcd", ""]);
        input.left();
        assert_eq!((input.cursor_position(4), input.rows(4).0.len()), ((3, 0), 1));
        input.insert("日本");
        input.end();
        assert_eq!(input.rows(4).0, ["abc", "日本", "d"], "a wide character that does not fit moves down whole");
    }
}
