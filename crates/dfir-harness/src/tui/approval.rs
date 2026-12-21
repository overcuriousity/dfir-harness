//! The approval dialog: one question at a time over the lower part of the transcript.

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use dfh_agent::{Answer, Question, QuestionKind, is_private};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Clear;

use super::input::Input;
use super::keys::Action;
use super::state::{App, command_line};
use super::text::{one_line, width, wrap};
use super::theme::{Status, Theme};

/// Keys that were on their way when the dialog appeared must not answer it.
const GUARD: Duration = Duration::from_millis(500);
/// How long the proxy waits for the answer to a connection (spec 5.5).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// The keys that answer a question, and what each means.
const CHOICES: [(&str, &str); 5] =
    [("o", "once"), ("d", "always in this directory"), ("a", "always"), ("n", "deny"), ("e", "deny with note")];

pub struct Dialog {
    question: Question,
    received: Instant,
    /// When it became the one shown; `None` while it waits behind another.
    opened: Option<Instant>,
    /// The note of a denial, while it is being typed.
    note: Option<Input>,
    /// The first row of the details shown.
    scroll: usize,
}

impl Dialog {
    pub(super) fn times_out(&self) -> bool {
        self.question.kind == QuestionKind::Connect
    }
}

impl App {
    pub(super) fn asked(&mut self, question: Question, now: Instant) {
        let opened = self.dialogs.is_empty().then_some(now);
        self.dialogs.push_back(Dialog { question, received: now, opened, note: None, scroll: 0 });
    }

    pub(super) fn resolved(&mut self, id: &str, answer: &str, now: Instant) {
        let Some(at) = self.dialogs.iter().position(|dialog| dialog.question.id == id) else { return };
        if let Some(dialog) = self.dialogs.remove(at)
            && answer == "timeout"
        {
            self.notice(Status::Attention, &format!("No answer in time: {} was denied.", dialog.question.subject));
        }
        self.open_next(now);
    }

    fn open_next(&mut self, now: Instant) {
        if let Some(front) = self.dialogs.front_mut()
            && front.opened.is_none()
        {
            front.opened = Some(now);
        }
    }

    /// A key while a question is shown. Every key ends here: none reaches the input.
    pub(super) fn dialog_key(&mut self, key: KeyEvent, now: Instant) -> Option<Vec<Action>> {
        let (page, end) = self.dialog_page.get();
        let (page, shown) = (page.max(1), self.dialog_shown.get());
        let dialog = self.dialogs.front_mut()?;
        // Scrolling goes by what the last draw showed.
        dialog.scroll = dialog.scroll.min(end);
        // Stopping the run withdraws the question, whenever it is pressed.
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return Some(if key.code == KeyCode::Char('c') { vec![Action::Abort] } else { Vec::new() });
        }
        if dialog.opened.is_none_or(|opened| now.duration_since(opened) < GUARD) {
            return Some(Vec::new());
        }
        let answer = if let Some(note) = &mut dialog.note {
            match key.code {
                KeyCode::Enter => {
                    let text = note.text().trim().to_owned();
                    Some(Answer::Deny { note: (!text.is_empty()).then_some(text) })
                }
                KeyCode::Esc => {
                    dialog.note = None;
                    None
                }
                KeyCode::Backspace => {
                    note.backspace();
                    None
                }
                KeyCode::Left => {
                    note.left();
                    None
                }
                KeyCode::Right => {
                    note.right();
                    None
                }
                KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::ALT) => {
                    note.insert(character.encode_utf8(&mut [0; 4]));
                    None
                }
                _ => None,
            }
        } else {
            match key.code {
                // Nothing is allowed that was not on the screen with its details.
                KeyCode::Char('o' | 'd' | 'a') if !shown => None,
                KeyCode::Char('o') => Some(Answer::Once),
                KeyCode::Char('d') => Some(Answer::Directory),
                KeyCode::Char('a') => Some(Answer::Always),
                KeyCode::Char('n') | KeyCode::Esc => Some(Answer::Deny { note: None }),
                KeyCode::Char('e') => {
                    dialog.note = Some(Input::default());
                    None
                }
                KeyCode::Up => {
                    dialog.scroll = dialog.scroll.saturating_sub(1);
                    None
                }
                KeyCode::Down => {
                    dialog.scroll += 1;
                    None
                }
                KeyCode::PageUp => {
                    dialog.scroll = dialog.scroll.saturating_sub(page);
                    None
                }
                KeyCode::PageDown => {
                    dialog.scroll += page;
                    None
                }
                _ => None,
            }
        };
        let Some(answer) = answer else { return Some(Vec::new()) };
        let id = self.dialogs.pop_front().map(|dialog| dialog.question.id)?;
        self.open_next(now);
        Some(vec![Action::Answer { id, answer }])
    }

    /// The mouse wheel over an open question scrolls its details; `false` when none is open.
    pub(super) fn dialog_wheel(&mut self, rows: i32) -> bool {
        let (_, end) = self.dialog_page.get();
        let Some(dialog) = self.dialogs.front_mut() else { return false };
        let moved = usize::try_from(rows.unsigned_abs()).unwrap_or(usize::MAX);
        dialog.scroll =
            if rows < 0 { dialog.scroll.min(end).saturating_sub(moved) } else { dialog.scroll.saturating_add(moved) }
                .min(end);
        true
    }

    /// Draws the question in a box over the lower rows of `area`: its title on the frame, its details as
    /// labelled fields (scrolling when they are many) and the choices, which are always in view.
    pub(super) fn draw_dialog(&self, frame: &mut Frame, area: Rect) {
        let Some(dialog) = self.dialogs.front() else { return };
        let theme = &self.theme;
        // Until the details are drawn below, the question counts as not shown.
        self.dialog_shown.set(false);
        if area.height < 4 || area.width < 4 + LABEL as u16 {
            if area.height > 0 {
                let y = area.y + area.height - 1;
                frame.render_widget(Clear, Rect { y, height: 1, ..area });
                let line = Line::from(vec![
                    Span::styled(format!("{} ", Status::Attention.symbol()), theme.attention),
                    Span::styled("Enlarge the terminal to answer a question.", theme.plain),
                ]);
                frame.buffer_mut().set_line(area.x, y, &line, area.width);
            }
            return;
        }
        // Inside the frame and a column of padding on each side.
        let inner = usize::from(area.width) - 4;
        let question = &dialog.question;
        let detail = &question.detail;
        let mut details: Vec<Line> = Vec::new();
        let title = match question.kind {
            QuestionKind::Exec => {
                let program = one_line(detail["program"].as_str().unwrap_or(""));
                let named = one_line(&question.subject);
                if width(&named) + width(&program) + 2 <= inner - LABEL {
                    let value = vec![Span::styled(named, theme.user), Span::styled(format!("  {program}"), theme.dim)];
                    details.push(Line::from([vec![label("program", theme)], value].concat()));
                } else {
                    details.extend(field("program", &named, theme.user, inner, theme));
                    details.extend(field("", &program, theme.dim, inner, theme));
                }
                let argv = detail["argv"].as_array().map(Vec::as_slice).unwrap_or_default();
                let command = one_line(&command_line(argv.iter().map(|arg| arg.as_str().unwrap_or("?"))));
                details.extend(field("command", &command, theme.plain, inner, theme));
                if !self.workdir.is_empty() {
                    details.extend(field("in", &one_line(&self.workdir), theme.plain, inner, theme));
                }
                let (network, style) = match detail["network"].as_bool() {
                    Some(true) => ("allowed", theme.attention),
                    _ => ("none", theme.plain),
                };
                details.extend(field("network", network, style, inner, theme));
                "Run a program?"
            }
            QuestionKind::Connect => {
                details.extend(field("host", &one_line(&question.subject), theme.user, inner, theme));
                let addresses = detail["addresses"].as_array().map(Vec::as_slice).unwrap_or_default();
                for (at, address) in addresses.iter().enumerate() {
                    let address = address.as_str().unwrap_or("?");
                    // The mark goes first so that no width of terminal cuts it off.
                    let mark = address
                        .parse()
                        .is_ok_and(is_private)
                        .then(|| format!("{} private  ", Status::Attention.symbol()));
                    let lead = mark.as_deref().map_or(0, width);
                    let columns = u16::try_from(inner.saturating_sub(LABEL + lead)).unwrap_or(u16::MAX);
                    for (row_at, row) in wrap(&one_line(address), columns).into_iter().enumerate() {
                        let mut spans = vec![label(if at == 0 && row_at == 0 { "address" } else { "" }, theme)];
                        match (&mark, row_at) {
                            (Some(mark), 0) => spans.push(Span::styled(mark.clone(), theme.attention)),
                            _ => spans.push(Span::raw(" ".repeat(lead))),
                        }
                        spans.push(Span::styled(row, theme.plain));
                        details.push(Line::from(spans));
                    }
                }
                let left = CONNECT_TIMEOUT.saturating_sub(self.clock.duration_since(dialog.received)).as_secs();
                let style = if left <= 10 { theme.attention } else { theme.plain };
                details.extend(field("answer", &format!("within {left} s"), style, inner, theme));
                "Allow a connection?"
            }
        };
        let mut foot: Vec<Line> = Vec::new();
        let mut cursor = None;
        match &dialog.note {
            None => foot.extend(choices(theme, inner)),
            Some(note) => {
                cursor = Some(LABEL + note.cursor_position(u16::MAX).0);
                foot.push(Line::from(vec![label("note", theme), Span::styled(note.text(), theme.plain)]));
                foot.push(Line::from(vec![
                    key_chip("Enter", theme),
                    Span::styled(" deny with this note   ", theme.plain),
                    key_chip("Esc", theme),
                    Span::styled(" back", theme.plain),
                ]));
            }
        }
        // The top of the frame with the title, the details that fit, a rule, the choices, the bottom.
        let fixed = 3 + foot.len();
        let room = usize::from(area.height).saturating_sub(fixed);
        if room == 0 {
            // The choices alone would ask for an answer to something unseen.
            foot = vec![Line::from(vec![
                Span::styled(format!("{} ", Status::Attention.symbol()), theme.attention),
                Span::styled("Enlarge the terminal to see what is asked.", theme.plain),
            ])];
        }
        let fixed = 3 + foot.len();
        let shown = details.len().min(room);
        self.dialog_shown.set(shown > 0);
        let top = dialog.scroll.min(details.len() - shown);
        self.dialog_page.set((shown.saturating_sub(1), details.len() - shown));
        let height = u16::try_from((fixed + shown).min(usize::from(area.height))).unwrap_or(area.height);
        let over = Rect { x: area.x, y: area.y + area.height - height, width: area.width, height };
        frame.render_widget(Clear, over);
        let below = details.len() - top - shown;
        let span = usize::from(over.width) - 2;
        let edge = theme.attention;
        let buffer = frame.buffer_mut();
        // The title sits on the frame: `╭─ ▲ Run a program? (1 of 2) ──── a3 · t12 ─╮`.
        let mut head = vec![
            Span::styled("╭─ ", edge),
            Span::styled(format!("{} ", Status::Attention.symbol()), theme.attention),
            Span::styled(title, theme.user),
        ];
        if self.dialogs.len() > 1 {
            head.push(Span::styled(format!(" (1 of {})", self.dialogs.len()), theme.plain));
        }
        head.push(Span::raw(" "));
        let tag = format!(" {} · {} ", one_line(&question.id), one_line(&question.call));
        let used: usize = head.iter().map(|span| width(&span.content)).sum();
        let tag = if used + width(&tag) + 2 <= usize::from(over.width) { tag } else { String::new() };
        let rule = usize::from(over.width).saturating_sub(used + width(&tag) + 2);
        head.extend([Span::styled("─".repeat(rule), edge), Span::styled(tag, theme.dim), Span::styled("─╮", edge)]);
        buffer.set_line(over.x, over.y, &Line::from(head), over.width);
        let boxed = |line: &Line<'static>| -> Line<'static> {
            let mut spans = vec![Span::styled("│ ", edge)];
            spans.extend(line.spans.iter().cloned());
            let used = line.width().min(inner);
            spans.push(Span::raw(" ".repeat(inner - used)));
            Line::from(spans)
        };
        let mut y = over.y + 1;
        let bottom = over.y + over.height - 1;
        for line in &details[top..top + shown] {
            buffer.set_line(over.x, y, &boxed(line), over.width - 1);
            buffer.set_stringn(over.x + over.width - 1, y, "│", 1, edge);
            y += 1;
        }
        // Between the details and the choices; it tells how many rows of details are below.
        if y < bottom {
            let mut rule = format!("├{}┤", "─".repeat(span));
            if below > 0 {
                let note = format!(" ↓ {below} line{} ", if below == 1 { "" } else { "s" });
                let keep = span.saturating_sub(width(&note) + 1);
                rule = format!("├{}{note}─┤", "─".repeat(keep));
            }
            buffer.set_stringn(over.x, y, rule, usize::from(over.width), edge);
            y += 1;
        }
        let note_row = y;
        for line in &foot {
            if y >= bottom {
                break;
            }
            buffer.set_line(over.x, y, &boxed(line), over.width - 1);
            buffer.set_stringn(over.x + over.width - 1, y, "│", 1, edge);
            y += 1;
        }
        buffer.set_stringn(over.x, bottom, format!("╰{}╯", "─".repeat(span)), usize::from(over.width), edge);
        if let Some(column) = cursor
            && note_row < bottom
        {
            let x = u16::try_from(column).unwrap_or(u16::MAX).min(over.width - 3);
            frame.set_cursor_position((over.x + 2 + x, note_row));
        }
    }
}

/// The width of a field's label column.
const LABEL: usize = 9;

/// A field's label, padded to the label column.
fn label(name: &str, theme: &Theme) -> Span<'static> {
    Span::styled(format!("{name:<LABEL$}"), theme.dim)
}

/// `value` wrapped beside its label, its later rows under the first.
fn field(name: &str, value: &str, style: Style, inner: usize, theme: &Theme) -> Vec<Line<'static>> {
    let columns = u16::try_from(inner.saturating_sub(LABEL)).unwrap_or(u16::MAX);
    wrap(value, columns)
        .into_iter()
        .enumerate()
        .map(|(at, row)| Line::from(vec![label(if at == 0 { name } else { "" }, theme), Span::styled(row, style)]))
        .collect()
}

/// A key as it is pressed, set apart from the words beside it.
fn key_chip(key: &str, theme: &Theme) -> Span<'static> {
    Span::styled(format!(" {key} "), theme.selection)
}

/// The answers, each a key and its meaning, on as many rows as they need; one is never split.
fn choices(theme: &Theme, inner: usize) -> Vec<Line<'static>> {
    let mut rows: Vec<Line> = Vec::new();
    let mut row: Vec<Span> = Vec::new();
    let mut used = 0;
    for (key, meaning) in CHOICES {
        let wide = width(key) + 2 + 1 + width(meaning);
        let gap = if row.is_empty() { 0 } else { 3 };
        if !row.is_empty() && used + gap + wide > inner {
            rows.push(Line::from(std::mem::take(&mut row)));
            used = 0;
        }
        if !row.is_empty() {
            row.push(Span::raw("   "));
            used += 3;
        }
        row.push(key_chip(key, theme));
        row.push(Span::styled(format!(" {meaning}"), theme.plain));
        used += wide;
    }
    rows.push(Line::from(row));
    rows
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::{Duration, Instant};

    use crossterm::event::KeyCode;
    use dfh_agent::{Answer, Event, Question, QuestionKind};
    use insta::assert_snapshot;
    use serde_json::json;

    use crate::tui::keys::Action;
    use crate::tui::state::{App, Item};
    use crate::tui::testing::*;
    use crate::tui::theme::Status;
    use crate::tui::transcript::screen;

    fn exec(id: &str, argv: &[&str]) -> Event {
        let detail = json!({"argv": argv, "program": format!("/usr/bin/{}", argv[0]), "network": false});
        let question =
            Question { id: id.into(), kind: QuestionKind::Exec, call: "t12".into(), subject: argv[0].into(), detail };
        Event::ApprovalRequest { question }
    }

    fn connect(id: &str) -> Event {
        let detail = json!({"addresses": ["93.184.216.34", "10.0.0.5", "fd00::1"]});
        let subject = "files.lab.internal:8443".into();
        Event::ApprovalRequest {
            question: Question { id: id.into(), kind: QuestionKind::Connect, call: "t13".into(), subject, detail },
        }
    }

    /// An app with `events` fed at `opened`, and a time at which the dialog takes keys.
    fn asked(events: impl IntoIterator<Item = Event>) -> (App, Instant) {
        let mut app = app().with_workdir("/home/alice/inv-42");
        let opened = Instant::now();
        for event in events {
            app.on_event(event, opened);
        }
        (app, opened + Duration::from_millis(600))
    }

    fn answer(id: &str, answer: Answer) -> Vec<Action> {
        vec![Action::Answer { id: id.into(), answer }]
    }

    /// The dialog's rows without its frame and padding, joined: what wrapped reads as one again.
    fn unboxed(shown: &str) -> String {
        shown.lines().map(|row| row.trim_matches(|c| c == '│' || c == ' ')).collect()
    }

    const DOTNET: [&str; 6] = ["dotnet", "./tools/ilspycmd.dll", "-o", "out dir", "sample.dll", ""];

    #[test]
    fn an_exec_question_shows_the_program_its_path_and_every_argument() {
        let (app, _) = asked([Event::RunStart, user("decompile it"), exec("a3", &DOTNET)]);
        assert_snapshot!(screen(&app, 90, 14));
    }

    #[test]
    fn a_long_argument_list_wraps_and_is_never_cut() {
        let arguments: Vec<String> = (1..=200).map(|n| format!("argument-{n}")).collect();
        let mut argv = vec!["yara"];
        argv.extend(arguments.iter().map(String::as_str));
        let (mut app, later) = asked([exec("a1", &argv)]);
        assert_snapshot!("long_arguments_top", screen(&app, 60, 16));
        // Every argument can be reached, and the choices stay in view.
        let mut seen = String::new();
        for _ in 0..80 {
            seen.push_str(&screen(&app, 60, 16));
            press_at(&mut app, [key(KeyCode::PageDown)], later);
        }
        for argument in &arguments {
            assert!(seen.contains(argument.as_str()), "{argument} was never shown");
        }
        let end = screen(&app, 60, 16);
        assert!(end.contains("argument-200") && end.contains(" o  once"), "{end}");
        press_at(&mut app, [key(KeyCode::PageUp), key(KeyCode::Up)], later);
        assert!(!screen(&app, 60, 16).contains("argument-200"));
    }

    #[test]
    fn the_wheel_scrolls_the_details_of_an_open_question_and_not_the_transcript() {
        let arguments: Vec<String> = (1..=200).map(|n| format!("argument-{n}")).collect();
        let mut argv = vec!["yara"];
        argv.extend(arguments.iter().map(String::as_str));
        let (mut app, _) = asked([user(&"a long question\n".repeat(60)), exec("a1", &argv)]);
        let before = screen(&app, 60, 16);
        app.wheel(3);
        assert_ne!(screen(&app, 60, 16), before);
        app.wheel(-3);
        assert_eq!(screen(&app, 60, 16), before);
        assert_eq!(app.scroll_top, None, "the transcript still follows the end");
    }

    #[test]
    fn a_connect_question_shows_the_addresses_and_marks_private_ones() {
        let (mut app, later) = asked([connect("a4")]);
        assert_snapshot!("connect", screen(&app, 90, 14));
        app.on_tick(later - Duration::from_millis(600) + Duration::from_secs(20));
        assert!(screen(&app, 90, 14).contains("answer   within 40 s"), "{}", screen(&app, 90, 14));
    }

    #[test]
    fn a_private_address_keeps_its_mark_in_a_narrow_terminal() {
        let detail = json!({"addresses": ["fd00:1234:5678:9abc:def0:1234:5678:9abc"]});
        let question = Question {
            id: "a5".into(),
            kind: QuestionKind::Connect,
            call: "t14".into(),
            subject: "nas".into(),
            detail,
        };
        let (app, _) = asked([Event::ApprovalRequest { question }]);
        for columns in [30, 50, 62] {
            let shown = screen(&app, columns, 24);
            assert!(shown.contains("▲ private"), "{shown}");
            assert!(unboxed(&shown).contains("fd00:1234:5678:9abc:def0:1234:5678:9abc"), "{shown}");
        }
    }

    #[test]
    fn the_keys_o_d_a_n_answer_once_directory_always_deny() {
        for (pressed, expected) in
            [('o', Answer::Once), ('d', Answer::Directory), ('a', Answer::Always), ('n', Answer::Deny { note: None })]
        {
            let (mut app, later) = asked([exec("a1", &DOTNET)]);
            assert_eq!(press_at(&mut app, [key(KeyCode::Char(pressed))], later), answer("a1", expected));
            assert!(!screen(&app, 90, 14).contains("Run a program?"), "the dialog closes at once");
        }
    }

    #[test]
    fn e_opens_a_note_line_and_enter_sends_the_denial_with_the_note() {
        let (mut app, later) = asked([exec("a1", &DOTNET)]);
        let keys = "e use ilspy".chars().map(|c| key(KeyCode::Char(c)));
        assert!(press_at(&mut app, keys, later).is_empty());
        assert_snapshot!("note", screen(&app, 90, 14));
        // In the note the letters are text, and Esc goes back to the choices.
        assert!(press_at(&mut app, [key(KeyCode::Char('o')), key(KeyCode::Backspace)], later).is_empty());
        let sent = press_at(&mut app, [key(KeyCode::Enter)], later);
        assert_eq!(sent, answer("a1", Answer::Deny { note: Some("use ilspy".into()) }));
        let (mut app, later) = asked([exec("a2", &DOTNET)]);
        press_at(&mut app, [key(KeyCode::Char('e')), key(KeyCode::Esc)], later);
        assert_eq!(press_at(&mut app, [key(KeyCode::Char('o'))], later), answer("a2", Answer::Once));
        let (mut app, later) = asked([exec("a3", &DOTNET)]);
        let sent = press_at(&mut app, [key(KeyCode::Char('e')), key(KeyCode::Enter)], later);
        assert_eq!(sent, answer("a3", Answer::Deny { note: None }));
    }

    #[test]
    fn esc_denies() {
        let (mut app, later) = asked([Event::RunStart, exec("a1", &DOTNET)]);
        assert_eq!(press_at(&mut app, [key(KeyCode::Esc)], later), answer("a1", Answer::Deny { note: None }));
    }

    #[test]
    fn keys_in_the_first_500_ms_are_ignored() {
        let (mut app, later) = asked([exec("a1", &DOTNET)]);
        let opened = later - Duration::from_millis(600);
        let early = opened + Duration::from_millis(100);
        assert!(
            press_at(&mut app, [key(KeyCode::Char('a')), key(KeyCode::Enter), key(KeyCode::Esc)], early).is_empty()
        );
        assert!(screen(&app, 90, 14).contains("Run a program?"));
        assert_eq!(press_at(&mut app, [key(KeyCode::Char('a'))], later), answer("a1", Answer::Always));
    }

    #[test]
    fn the_draft_in_the_input_survives_the_dialog() {
        let mut app = app();
        typed(&mut app, "my dra");
        let opened = Instant::now();
        app.on_event(exec("a1", &DOTNET), opened);
        // The rest of the word was already on its way.
        press_at(&mut app, [key(KeyCode::Char('f')), key(KeyCode::Char('t')), key(KeyCode::Enter)], opened);
        assert_eq!(app.input.text(), "my dra");
        press_at(&mut app, [key(KeyCode::Char('o'))], opened + Duration::from_secs(1));
        assert_eq!(app.input.text(), "my dra");
        typed(&mut app, "ft");
        assert_eq!(app.input.text(), "my draft");
    }

    #[test]
    fn other_keys_do_not_reach_the_input_while_the_dialog_is_open() {
        let (mut app, later) = asked([exec("a1", &DOTNET)]);
        let keys = [key(KeyCode::Char('x')), key(KeyCode::Enter), key(KeyCode::Tab), ctrl('d'), ctrl('u')];
        assert!(press_at(&mut app, keys, later).is_empty());
        assert_eq!(app.input.text(), "");
        assert!(app.items().is_empty());
        assert!(screen(&app, 90, 14).contains("Run a program?"));
        // Ctrl+C still stops the run, which withdraws the question.
        assert_eq!(press_at(&mut app, [ctrl('c')], later), [Action::Abort]);
    }

    #[test]
    fn a_second_question_waits_behind_the_first() {
        let (mut app, later) = asked([exec("a1", &DOTNET), connect("a2")]);
        let shown = screen(&app, 90, 14);
        assert!(shown.contains("Run a program? (1 of 2)") && !shown.contains("Allow a connection?"), "{shown}");
        assert_eq!(press_at(&mut app, [key(KeyCode::Char('o'))], later), answer("a1", Answer::Once));
        assert!(screen(&app, 90, 14).contains("▲ Allow a connection? ─"));
        // The key that answered the first must not answer the second by repeating.
        assert!(press_at(&mut app, [key(KeyCode::Char('o'))], later + Duration::from_millis(100)).is_empty());
        let sent = press_at(&mut app, [key(KeyCode::Char('n'))], later + Duration::from_millis(700));
        assert_eq!(sent, answer("a2", Answer::Deny { note: None }));
    }

    #[test]
    fn a_question_resolved_elsewhere_closes_its_dialog() {
        let (mut app, later) = asked([connect("a1"), exec("a2", &DOTNET)]);
        app.on_event(Event::ApprovalResolved { id: "a1".into(), answer: "timeout".into() }, later);
        let shown = screen(&app, 90, 14);
        assert!(shown.contains("Run a program?") && !shown.contains("1 of"), "{shown}");
        let notice = "No answer in time: files.lab.internal:8443 was denied.";
        assert_eq!(app.items(), [Item::Notice { status: Status::Attention, text: notice.into() }]);
        assert!(press_at(&mut app, [key(KeyCode::Char('o'))], later).is_empty(), "the next one opens afresh");
        app.on_event(Event::ApprovalResolved { id: "a2".into(), answer: "withdrawn".into() }, later);
        assert!(!screen(&app, 90, 14).contains("Run a program?"));
        assert_eq!(app.items().len(), 1);
    }

    #[test]
    fn arguments_with_control_characters_are_shown_sanitised() {
        let (app, _) = asked([exec("a\x1b[2J1", &["sh\x07", "-c", "printf '\x1b]0;owned\x07'\r\nrm x"])]);
        let shown = screen(&app, 90, 14);
        assert!(shown.contains("printf '\\''␛]0;owned␇'\\''␍␊rm x"), "{shown}");
        assert!(shown.contains("sh␇") && shown.contains("a␛[2J1"), "{shown}");
        assert!(!shown.chars().any(|c| c.is_control() && c != '\n'), "{shown:?}");
    }

    #[test]
    fn a_question_that_is_not_shown_with_its_details_cannot_be_allowed() {
        for (columns, rows) in [(80, 2), (80, 3), (80, 4), (80, 5), (20, 5)] {
            let (mut app, later) = asked([exec("a1", &DOTNET)]);
            let shown = screen(&app, columns, rows);
            for allow in ['o', 'd', 'a'] {
                let sent = press_at(&mut app, [key(KeyCode::Char(allow))], later);
                assert!(sent.is_empty(), "{allow} at {columns}x{rows} allowed what was not shown:\n{shown}");
            }
            if rows >= 4 {
                assert!(shown.contains("▲ Enlarge"), "{columns}x{rows}:\n{shown}");
            }
            // Saying no needs no details.
            assert_eq!(press_at(&mut app, [key(KeyCode::Char('n'))], later), answer("a1", Answer::Deny { note: None }));
        }
        let (mut app, later) = asked([exec("a1", &DOTNET)]);
        screen(&app, 80, 3);
        screen(&app, 80, 14);
        assert_eq!(press_at(&mut app, [key(KeyCode::Char('o'))], later), answer("a1", Answer::Once));
    }

    #[test]
    fn a_long_host_or_program_wraps_and_is_never_cut() {
        let host = format!("updates.microsoft.com.{}.evil.example:443", "a".repeat(120));
        let question = Question {
            id: "a1".into(),
            kind: QuestionKind::Connect,
            call: "t1".into(),
            subject: host,
            detail: json!({"addresses": ["203.0.113.9"]}),
        };
        let (app, _) = asked([Event::ApprovalRequest { question }]);
        let shown = unboxed(&screen(&app, 80, 16));
        assert!(shown.contains("aaaa.evil.example:443"), "{shown}");
        let long = format!("/opt/{}/bin/tool", "deep/".repeat(30));
        let detail = json!({"argv": [long, "x"], "program": long, "network": false});
        let question =
            Question { id: "a2".into(), kind: QuestionKind::Exec, call: "t2".into(), subject: long.clone(), detail };
        let (app, _) = asked([Event::ApprovalRequest { question }]);
        let shown = unboxed(&screen(&app, 80, 24));
        assert_eq!(shown.matches("deep//bin/tool").count(), 3, "subject, program and command line:\n{shown}");
    }
}
