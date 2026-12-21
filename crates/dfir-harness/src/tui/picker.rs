//! A list to choose from: typing filters it, Up and Down move, Enter chooses, Esc closes.

use chrono::{DateTime, Local};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use dfh_agent::TreeNode;
use dfh_session::{EntryType, SessionInfo};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Clear;

use super::commands::candidates;
use super::keys::Action;
use super::state::App;
use super::text::{cut, one_line, width};
use super::theme::Status;

/// What a picker is opened with; the run loop supplies the tree and the sessions.
#[derive(Debug, Clone)]
pub enum PickerKind {
    Model(Vec<String>),
    Tree(Vec<TreeNode>),
    Resume(Vec<SessionInfo>),
}

pub struct Picker<T> {
    title: &'static str,
    /// A row without a value is shown but cannot be chosen.
    rows: Vec<(String, Option<T>)>,
    filter: String,
    /// An index among the rows the filter leaves.
    selected: usize,
}

impl<T> Picker<T> {
    pub fn new(title: &'static str, rows: Vec<(String, T)>, selected: usize) -> Picker<T> {
        Picker::with_unchoosable(title, rows.into_iter().map(|(label, value)| (label, Some(value))).collect(), selected)
    }

    pub fn with_unchoosable(title: &'static str, rows: Vec<(String, Option<T>)>, selected: usize) -> Picker<T> {
        Picker { title, rows, filter: String::new(), selected }
    }

    /// The rows whose text holds the filter, whatever the case.
    pub fn visible(&self) -> Vec<&(String, Option<T>)> {
        let wanted = self.filter.to_lowercase();
        self.rows.iter().filter(|(label, _)| label.to_lowercase().contains(&wanted)).collect()
    }

    pub fn filter_by(&mut self, filter: String) {
        self.filter = filter;
        self.selected = 0;
    }

    pub fn step(&mut self, down: bool) {
        let last = self.visible().len().saturating_sub(1);
        self.selected = if down { (self.selected + 1).min(last) } else { self.selected.saturating_sub(1) };
    }

    pub fn chosen(&self) -> Option<&T> {
        self.visible().get(self.selected).and_then(|(_, value)| value.as_ref())
    }
}

impl App {
    pub fn open_picker(&mut self, kind: PickerKind) {
        let on_branch = Status::Good.symbol();
        self.picker = Some(match kind {
            PickerKind::Model(models) => {
                let current = models.iter().position(|name| *name == self.state.model).unwrap_or(0);
                let rows = models
                    .into_iter()
                    .map(|name| {
                        let mark = if name == self.state.model { on_branch } else { " " };
                        (format!("{mark} {}", one_line(&name)), Action::SetModel(name))
                    })
                    .collect();
                Picker::new("Use a model", rows, current)
            }
            PickerKind::Tree(nodes) => {
                let (rows, leaf) = tree_rows(&nodes, on_branch);
                Picker::new("Continue from", rows, leaf)
            }
            PickerKind::Resume(sessions) => {
                let rows = sessions
                    .into_iter()
                    .map(|session| {
                        let created = DateTime::parse_from_rfc3339(&session.created_utc)
                            .map(|time| time.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
                            .unwrap_or_else(|_| one_line(&session.created_utc));
                        match &session.unreadable {
                            Some(why) => {
                                (format!("{created}  {:>4} entries  unreadable: {}", "?", one_line(why)), None)
                            }
                            None => {
                                let prompt = one_line(session.first_prompt.as_deref().unwrap_or(""));
                                let label = format!("{created}  {:>4} entries  {prompt}", session.entries);
                                (label, Some(Action::Resume(session.dir)))
                            }
                        }
                    })
                    .collect();
                Picker::with_unchoosable("Resume a session", rows, 0)
            }
        });
    }

    /// A key while a picker is open; `None` when none is.
    pub(super) fn picker_key(&mut self, key: KeyEvent) -> Option<Vec<Action>> {
        let picker = self.picker.as_mut()?;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => self.picker = None,
            KeyCode::Char('c') if ctrl => {
                self.picker = None;
                // Before any session the picker is all there is: Ctrl+C leaves, where Esc opens a new session.
                if !self.session_open {
                    return Some(vec![Action::Quit]);
                }
            }
            KeyCode::Enter => {
                let unchoosable = picker.visible().get(picker.selected).is_some_and(|(_, value)| value.is_none());
                if unchoosable {
                    return Some(Vec::new());
                }
                let chosen = picker.chosen().cloned();
                self.picker = None;
                return Some(chosen.into_iter().collect());
            }
            KeyCode::Up => picker.step(false),
            KeyCode::Down => picker.step(true),
            KeyCode::Backspace => {
                let mut filter = picker.filter.clone();
                filter.pop();
                picker.filter_by(filter);
            }
            KeyCode::Char(character) if !ctrl && !key.modifiers.contains(KeyModifiers::ALT) => {
                picker.filter_by(format!("{}{character}", picker.filter));
            }
            _ => {}
        }
        Some(Vec::new())
    }

    /// Draws the open picker, or the commands the input could become, over the lower rows of `area`.
    pub(super) fn draw_list(&self, frame: &mut Frame, area: Rect) {
        if area.height < 3 || area.width < 4 || !self.dialogs.is_empty() {
            return;
        }
        let theme = &self.theme;
        let inner = usize::from(area.width.saturating_sub(2));
        let room = usize::from(area.height) - 2;
        let (head, rows, cursor) = match &self.picker {
            Some(picker) => {
                let visible = picker.visible();
                // The selected row is always among the rows shown.
                let top = picker.selected.saturating_sub(room.saturating_sub(1));
                let mut rows: Vec<Line> = visible
                    .iter()
                    .enumerate()
                    .skip(top)
                    .take(room)
                    .map(|(at, (label, value))| {
                        let (mark, style) = match (at == picker.selected, value) {
                            (true, _) => ("› ", theme.selection),
                            (false, None) => ("  ", theme.dim),
                            (false, Some(_)) => ("  ", theme.plain),
                        };
                        Line::from(vec![Span::styled(mark, theme.accent), Span::styled(cut(label, inner), style)])
                    })
                    .collect();
                if rows.is_empty() {
                    rows.push(Line::styled("  No match.", theme.dim));
                }
                let lead = format!("{}  filter: ", picker.title);
                let column = width(&lead) + width(&picker.filter);
                let head = Line::from(vec![
                    Span::styled(picker.title, theme.user),
                    Span::styled("  filter: ", theme.dim),
                    Span::styled(one_line(&picker.filter), theme.plain),
                ]);
                (head, rows, Some(column))
            }
            None => {
                let listed = candidates(&self.input.text());
                if listed.is_empty() {
                    return;
                }
                let rows = listed
                    .into_iter()
                    .take(room)
                    .map(|(name, does)| {
                        Line::from(vec![
                            Span::styled(format!("  {name:<10}"), theme.plain),
                            Span::styled(does, theme.dim),
                        ])
                    })
                    .collect();
                (Line::styled("Commands", theme.user), rows, None)
            }
        };
        let height = u16::try_from(rows.len() + 2).unwrap_or(area.height).min(area.height);
        let over = Rect { x: area.x, y: area.y + area.height - height, width: area.width, height };
        frame.render_widget(Clear, over);
        let buffer = frame.buffer_mut();
        buffer.set_stringn(over.x, over.y, "─".repeat(usize::from(over.width)), usize::from(over.width), theme.dim);
        for (y, line) in (over.y + 1..over.y + over.height).zip(std::iter::once(&head).chain(&rows)) {
            buffer.set_line(over.x, y, line, over.width);
        }
        if let Some(column) = cursor {
            let x = u16::try_from(column).unwrap_or(u16::MAX).min(over.width - 1);
            frame.set_cursor_position((over.x + x, over.y + 1));
        }
    }
}

/// The entries one can continue from (the session's start, messages, summaries, anything labelled), each
/// indented by the branchings above it and marked when it lies on the current branch; and the row of the leaf.
fn tree_rows(nodes: &[TreeNode], on_branch: &str) -> (Vec<(String, Action)>, usize) {
    let shown = |node: &TreeNode| {
        matches!(node.ty, EntryType::Session | EntryType::Message | EntryType::Compaction) || node.label.is_some()
    };
    // Each shown node's nearest shown ancestor.
    let parent_of = |node: &TreeNode| {
        let mut parent = node.parent.as_deref();
        while let Some(id) = parent {
            let above = nodes.iter().find(|candidate| candidate.id == id)?;
            if shown(above) {
                return Some(above.id.as_str());
            }
            parent = above.parent.as_deref();
        }
        None
    };
    let listed: Vec<(&TreeNode, Option<&str>)> =
        nodes.iter().filter(|node| shown(node)).map(|node| (node, parent_of(node))).collect();
    let children = |id: &str| listed.iter().filter(|(_, parent)| *parent == Some(id)).count();
    let mut depths: Vec<(&str, usize)> = Vec::new();
    let leaf = listed.iter().rposition(|(node, _)| node.on_branch).unwrap_or(0);
    let rows = listed
        .iter()
        .map(|(node, parent)| {
            let depth = parent.map_or(0, |parent| {
                let above = depths.iter().find(|(id, _)| *id == parent).map_or(0, |(_, depth)| *depth);
                above + usize::from(children(parent) > 1)
            });
            depths.push((node.id.as_str(), depth));
            let mark = if node.on_branch { on_branch } else { " " };
            let mut label = format!("{}{mark} {}", "  ".repeat(depth), one_line(&node.summary));
            if let Some(name) = &node.label {
                label.push_str(&format!("  [{}]", one_line(name)));
            }
            (label, Action::Branch(node.id.clone()))
        })
        .collect();
    (rows, leaf)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crossterm::event::KeyCode;
    use insta::assert_snapshot;

    use super::*;
    use crate::tui::testing::*;
    use crate::tui::transcript::screen;

    fn node(id: &str, parent: Option<&str>, ty: EntryType, summary: &str, on_branch: bool) -> TreeNode {
        TreeNode {
            id: id.into(),
            parent: parent.map(str::to_owned),
            ty,
            summary: summary.into(),
            label: None,
            on_branch,
        }
    }

    /// Two answers to the first question; the second was continued and is the current branch.
    fn tree() -> Vec<TreeNode> {
        let message = EntryType::Message;
        let mut nodes = vec![
            node("s", None, EntryType::Session, "session", true),
            node("q1", Some("s"), message, "What is in a.bin?", true),
            node("r1", Some("q1"), EntryType::ModelRequest, "model_request", false),
            node("a1", Some("r1"), message, "A PE file.", false),
            node("q2", Some("a1"), message, "Which packer?", false),
            node("r2", Some("q1"), EntryType::ModelRequest, "model_request", true),
            node("a2", Some("r2"), message, "→ exec strings a.bin", true),
            node("c2", Some("a2"), EntryType::ToolCall, "tool_call", true),
            node("a3", Some("c2"), message, "An installer\x1b[2J.", true),
        ];
        nodes[1].label = Some("start".into());
        nodes
    }

    #[test]
    fn the_tree_picker_shows_the_entries_indented_by_depth_with_labels() {
        let mut app = app();
        app.open_picker(PickerKind::Tree(tree()));
        assert_snapshot!("tree_picker", screen(&app, 60, 14));
    }

    #[test]
    fn choosing_a_tree_entry_branches_there() {
        let mut app = app();
        app.open_picker(PickerKind::Tree(tree()));
        // It opens on the current leaf.
        assert_eq!(press(&mut app, [key(KeyCode::Enter)]), [Action::Branch("a3".into())]);
        app.open_picker(PickerKind::Tree(tree()));
        let chosen = press(&mut app, [key(KeyCode::Up), key(KeyCode::Up), key(KeyCode::Up), key(KeyCode::Enter)]);
        assert_eq!(chosen, [Action::Branch("a1".into())]);
        assert!(!screen(&app, 60, 14).contains("Continue from"), "choosing closes it");
    }

    fn session(id: &str, created: &str, entries: u64, prompt: Option<&str>) -> SessionInfo {
        SessionInfo {
            id: id.into(),
            dir: format!("/data/sessions/{id}").into(),
            created_utc: created.into(),
            workdir: "/work".into(),
            entries,
            first_prompt: prompt.map(str::to_owned),
            unreadable: None,
        }
    }

    fn local(utc: &str) -> String {
        DateTime::parse_from_rfc3339(utc).unwrap().with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
    }

    #[test]
    fn an_unreadable_session_is_listed_with_its_reason_and_cannot_be_chosen() {
        let mut app = app();
        let mut broken = session("b", "2026-11-16T09:31:05.000Z", 0, None);
        broken.unreadable = Some("log.jsonl line 2: unknown field `not`".into());
        app.open_picker(PickerKind::Resume(vec![broken, session("a", "2026-11-15T17:02:00.000Z", 7, None)]));
        let shown = screen(&app, 90, 10);
        let row = format!(
            "› {}     ? entries  unreadable: log.jsonl line 2: unknown field `not`",
            local("2026-11-16T09:31:05.000Z")
        );
        assert!(shown.contains(&row), "{shown}");
        assert!(press(&mut app, [key(KeyCode::Enter)]).is_empty(), "the unreadable session is not chosen");
        assert!(screen(&app, 90, 10).contains("Resume a session"), "the picker stays open");
        let chosen = press(&mut app, [key(KeyCode::Down), key(KeyCode::Enter)]);
        assert_eq!(chosen, [Action::Resume("/data/sessions/a".into())]);
    }

    #[test]
    fn the_resume_picker_lists_sessions_newest_first_and_choosing_resumes() {
        let mut app = app();
        let sessions = vec![
            session("b", "2026-11-16T09:31:05.000Z", 40, Some("What is in a.bin?")),
            session("a", "2026-11-15T17:02:00.000Z", 7, None),
        ];
        app.open_picker(PickerKind::Resume(sessions));
        let shown = screen(&app, 70, 10);
        let local = |utc: &str| {
            DateTime::parse_from_rfc3339(utc).unwrap().with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
        };
        let first = format!("› {}    40 entries  What is in a.bin?", local("2026-11-16T09:31:05.000Z"));
        let second = format!("  {}     7 entries", local("2026-11-15T17:02:00.000Z"));
        assert!(shown.contains(&format!("Resume a session  filter:\n{first}\n{second}\n")), "{shown}");
        let chosen = press(&mut app, [key(KeyCode::Down), key(KeyCode::Enter)]);
        assert_eq!(chosen, [Action::Resume("/data/sessions/a".into())]);
    }

    #[test]
    fn the_wheel_moves_the_selection_of_an_open_picker_and_not_the_transcript() {
        let mut app = app();
        let sessions =
            vec![session("b", "2026-11-16T09:31:05.000Z", 40, None), session("a", "2026-11-15T17:02:00.000Z", 7, None)];
        feed(&mut app, [user(&"a long question\n".repeat(60))]);
        app.open_picker(PickerKind::Resume(sessions));
        screen(&app, 70, 10);
        app.wheel(-3);
        assert_eq!(app.scroll_top, None, "the transcript still follows the end");
        app.wheel(3);
        assert_eq!(press(&mut app, [key(KeyCode::Enter)]), [Action::Resume("/data/sessions/a".into())]);
    }

    #[test]
    fn the_picker_filters_moves_and_closes() {
        let mut picker =
            Picker::new("Pick", vec![("Alpha".to_owned(), 1), ("beta".into(), 2), ("alphabet".into(), 3)], 0);
        picker.step(true);
        picker.step(true);
        picker.step(true);
        assert_eq!(picker.chosen(), Some(&3), "it stops at the last row");
        picker.filter_by("ALPHA".into());
        assert_eq!(picker.visible().len(), 2);
        assert_eq!(picker.chosen(), Some(&1));
        picker.filter_by("zzz".into());
        assert_eq!(picker.chosen(), None);

        let mut app = app().with_models(vec!["local".into(), "second".into(), "third".into()]);
        app.open_picker(PickerKind::Model(vec!["local".into(), "second".into(), "third".into()]));
        typed(&mut app, "ir");
        assert_eq!(app.input.text(), "", "the keys go to the filter");
        assert!(screen(&app, 60, 12).contains("filter: ir\n›   third"), "{}", screen(&app, 60, 12));
        typed(&mut app, "x");
        assert!(screen(&app, 60, 12).contains("No match."));
        assert!(press(&mut app, [key(KeyCode::Enter)]).is_empty(), "nothing is chosen where nothing matches");
        app.open_picker(PickerKind::Model(vec!["local".into()]));
        assert!(press(&mut app, [key(KeyCode::Esc)]).is_empty());
        assert!(!screen(&app, 60, 12).contains("Use a model"));
        typed(&mut app, "a");
        assert_eq!(app.input.text(), "a");
    }

    #[test]
    fn a_question_is_shown_over_an_open_picker() {
        let mut app = app();
        app.open_picker(PickerKind::Model(vec!["local".into()]));
        let question = dfh_agent::Question {
            id: "a1".into(),
            kind: dfh_agent::QuestionKind::Exec,
            call: "t1".into(),
            subject: "sh".into(),
            detail: serde_json::json!({"argv": ["sh"], "program": "/bin/sh", "network": false}),
        };
        feed(&mut app, [dfh_agent::Event::ApprovalRequest { question }]);
        let shown = screen(&app, 60, 12);
        assert!(shown.contains("Run a program?") && !shown.contains("Use a model"), "{shown}");
    }

    #[test]
    fn the_tree_opens_on_the_leaf_whatever_the_entries_say() {
        let mut nodes = tree();
        // An entry off the branch whose text starts like the mark of the branch.
        nodes.push(node("b", Some("a1"), EntryType::Message, "● a bullet", false));
        let mut app = app();
        app.open_picker(PickerKind::Tree(nodes));
        assert_eq!(press(&mut app, [key(KeyCode::Enter)]), [Action::Branch("a3".into())]);
    }
}
