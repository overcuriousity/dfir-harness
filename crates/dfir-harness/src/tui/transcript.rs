//! Drawing: the transcript, and the frame around it.

use std::collections::HashSet;
use std::time::Instant;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::markdown;
use super::state::{App, Item, Queued, ToolEnd};
use super::status::{footer_line, spinner, status_line};
use super::text::{MISSING, citations, cut, width, wrap};
use super::theme::{Status, Theme};

/// The output rows a finished or running call shows unless expanded.
const TAIL: usize = 6;

/// The rows of one item as last drawn, and what they were drawn for.
pub struct Drawn {
    key: Key,
    lines: Vec<Line<'static>>,
}

/// What the rows of an item depend on besides the item.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    width: u16,
    known: usize,
    tools: bool,
    thinking: bool,
}

/// The rows of the frame, top to bottom.
pub(super) struct Areas {
    pub transcript: Rect,
    /// A rule above the input, when there is room for it.
    pub rule: Rect,
    pub input: Rect,
    pub status: Rect,
    pub footer: Rect,
}

impl App {
    pub fn render(&self, frame: &mut Frame) {
        let areas = self.areas(frame.area());
        self.draw_transcript(frame, areas.transcript);
        self.draw_input(frame, areas.input);
        self.draw_list(frame, areas.transcript);
        self.draw_dialog(frame, areas.transcript);
        if areas.rule.height > 0 {
            let rule = "─".repeat(usize::from(areas.rule.width));
            frame.buffer_mut().set_stringn(
                areas.rule.x,
                areas.rule.y,
                rule,
                usize::from(areas.rule.width),
                self.theme.dim,
            );
        }
        if areas.status.height > 0 {
            let doing = self.doing();
            let line = status_line(&self.state, doing.as_ref(), &self.theme, areas.status.width);
            frame.buffer_mut().set_line(areas.status.x, areas.status.y, &line, areas.status.width);
        }
        if areas.footer.height > 0 {
            let line = footer_line(&self.place, &self.state, &self.theme, areas.footer.width);
            frame.buffer_mut().set_line(areas.footer.x, areas.footer.y, &line, areas.footer.width);
        }
    }

    /// The input keeps a row whatever the height; the rule goes first, then the footer, then the status row,
    /// then the transcript shrinks.
    pub(super) fn areas(&self, area: Rect) -> Areas {
        let status = u16::from(area.height >= 2);
        let footer = u16::from(area.height >= 4);
        let rule = u16::from(area.height >= 8);
        let chrome = status + footer + rule;
        let input = self.input_rows(area.width).min(area.height.saturating_sub(chrome + 1).max(1)).min(area.height);
        let transcript = area.height.saturating_sub(input + chrome);
        let row = |y: u16, height: u16| Rect { x: area.x, y: area.y + y, width: area.width, height };
        Areas {
            transcript: row(0, transcript),
            rule: row(transcript, rule),
            input: row(transcript + rule, input),
            status: row(transcript + rule + input, status),
            footer: row(transcript + rule + input + status, footer),
        }
    }

    /// Moves the view by `lines` rows, down when positive; at the end it follows new output again.
    pub fn scroll(&mut self, lines: i32) {
        let (total, height) = self.view.get();
        let end = total.saturating_sub(height);
        let top = self.scroll_top.unwrap_or(end).min(end);
        let moved = if lines < 0 {
            top.saturating_sub(usize::try_from(lines.unsigned_abs()).unwrap_or(usize::MAX))
        } else {
            top.saturating_add(usize::try_from(lines).unwrap_or(usize::MAX))
        };
        self.scroll_top = (moved < end).then_some(moved);
    }

    /// A page of the transcript, in rows.
    pub(super) fn page(&self) -> i32 {
        i32::try_from(self.view.get().1.saturating_sub(1).max(1)).unwrap_or(i32::MAX)
    }

    fn draw_transcript(&self, frame: &mut Frame, area: Rect) {
        let key = Key {
            width: area.width,
            known: self.known().len(),
            tools: self.expand_tools,
            thinking: self.expand_thinking,
        };
        let mut drawn = self.drawn.borrow_mut();
        for (slot, item) in drawn.iter_mut().zip(self.items()) {
            if slot.as_ref().is_none_or(|drawn| drawn.key != key) {
                *slot = Some(Drawn { key, lines: lines(item, &self.theme, self.known(), key) });
            }
        }
        // A blank row between items; the first row of a call still running carries the call's start, for its
        // turning symbol.
        let running: Vec<Option<Instant>> = self
            .items()
            .iter()
            .map(|item| match item {
                Item::Tool { call, outcome: None, .. } => self.calls_started.get(call).copied(),
                _ => None,
            })
            .collect();
        let rows: Vec<(Option<&Line>, Option<Instant>)> = drawn
            .iter()
            .zip(running)
            .filter_map(|(drawn, running)| drawn.as_ref().map(|drawn| (drawn, running)))
            .enumerate()
            .flat_map(|(at, (drawn, running))| {
                let gap = (at > 0).then_some((None, None));
                gap.into_iter().chain(
                    drawn.lines.iter().enumerate().map(move |(row, line)| (Some(line), running.filter(|_| row == 0))),
                )
            })
            .collect();
        let height = usize::from(area.height);
        let end = rows.len().saturating_sub(height);
        let top = self.scroll_top.unwrap_or(end).min(end);
        self.view.set((rows.len(), height));
        for (y, (row, started)) in (area.y..area.y + area.height).zip(&rows[top..]) {
            if let Some(line) = row {
                frame.buffer_mut().set_line(area.x, y, line, area.width);
            }
            // Only while the run goes on: a call left without an end by an abort does not turn.
            if let Some(started) = started
                && self.state.busy
                && area.width > 0
                && let mark = spinner(self.clock.saturating_duration_since(*started))
                && mark != Status::Good.symbol()
            {
                frame.buffer_mut().set_stringn(area.x, y, mark, 1, self.theme.accent);
            }
        }
        let below = rows.len().saturating_sub(top + height);
        if below > 0 && area.height > 0 {
            let note = format!(" ↓ {below} line{} ", if below == 1 { "" } else { "s" });
            let wide = u16::try_from(width(&note)).unwrap_or(u16::MAX).min(area.width);
            let (x, y) = (area.x + area.width - wide, area.y + area.height - 1);
            frame.buffer_mut().set_stringn(x, y, note, usize::from(wide), self.theme.dim);
        }
    }
}

fn lines(item: &Item, theme: &Theme, known: &HashSet<String>, key: Key) -> Vec<Line<'static>> {
    let columns = key.width;
    match item {
        Item::User { text, queued } => {
            let mut rows = hanging("› ", theme.accent, text, theme.user, columns);
            let note = match queued {
                None => return rows,
                Some(Queued::Steering) => " (steering)",
                Some(Queued::FollowUp) => " (follow-up)",
            };
            match rows.last_mut() {
                Some(last) if last.width() + width(note) <= usize::from(columns) => {
                    last.spans.push(Span::styled(note, theme.dim));
                }
                _ => rows.push(Line::styled(format!(" {note}"), theme.dim)),
            }
            rows
        }
        Item::Assistant { text, thinking, streaming, error } => {
            let mut rows = Vec::new();
            if !thinking.is_empty() {
                if key.thinking {
                    rows.extend(wrap(thinking, columns).into_iter().map(|row| Line::styled(row, theme.dim)));
                } else {
                    rows.push(Line::styled(format!("thinking ({})", count(thinking.chars().count())), theme.dim));
                }
            }
            if !text.is_empty() || *streaming {
                let mut said = markdown::render(&marked(text, known), theme, columns);
                if *streaming && let Some(last) = said.last_mut() {
                    last.spans.push(Span::styled("▍", theme.accent));
                }
                rows.extend(said);
            }
            if let Some(error) = error {
                rows.extend(noticed(Status::Failure, error, theme, columns));
            }
            rows
        }
        Item::Tool { call, tool, summary, network, output, outcome } => {
            let status = match outcome {
                None => Status::Neutral,
                Some(ToolEnd { is_error: true, .. }) => Status::Failure,
                Some(_) => Status::Good,
            };
            let mut head = String::new();
            if *network {
                head.push_str(" · net");
            }
            if let Some(end) = outcome {
                match (end.exit, end.is_error) {
                    (Some(exit), _) => head.push_str(&format!(" · exit={exit}")),
                    (None, true) => head.push_str(" · error"),
                    (None, false) => {}
                }
                head.push_str(&format!(" · {}.{}s", end.duration_ms / 1000, end.duration_ms % 1000 / 100));
                if end.truncated {
                    head.push_str(" · truncated");
                }
            }
            // The id quiet, the tool to the fore, what it was given plain, how it went quiet again.
            let lead = [(format!("{} ", status.symbol()), status.style(theme))];
            let failed = if matches!(status, Status::Failure) { theme.failure } else { theme.dim };
            let runs = vec![
                (format!("{call} "), theme.dim),
                (tool.clone(), theme.strong.patch(theme.accent)),
                (format!(" {summary}"), theme.plain),
                (head, failed),
            ];
            let mut rows = markdown::hanging(&lead, 2, runs, usize::from(columns));
            let shown: Vec<&str> = output.trim_end_matches('\n').split('\n').filter(|_| !output.is_empty()).collect();
            let inner = columns.saturating_sub(2);
            let indented = |row: String| Line::styled(format!("  {row}"), theme.dim);
            if key.tools {
                rows.extend(shown.iter().flat_map(|line| wrap(line, inner)).map(indented));
            } else {
                let hidden = shown.len().saturating_sub(TAIL);
                if hidden > 0 {
                    rows.push(indented(format!("… {hidden} more line{}", if hidden == 1 { "" } else { "s" })));
                }
                rows.extend(shown[hidden..].iter().map(|line| indented(cut(line, usize::from(inner)))));
            }
            rows
        }
        Item::Notice { status, text } => noticed(*status, text, theme, columns),
    }
}

/// A status symbol, then `text` wrapped beside it.
fn noticed(status: Status, text: &str, theme: &Theme, columns: u16) -> Vec<Line<'static>> {
    hanging(&format!("{} ", status.symbol()), status.style(theme), text, theme.plain, columns)
}

/// `text` wrapped two columns in, with `lead` in the first row's margin.
fn hanging(lead: &str, lead_style: Style, text: &str, style: Style, columns: u16) -> Vec<Line<'static>> {
    wrap(text, columns.saturating_sub(2))
        .into_iter()
        .enumerate()
        .map(|(at, row)| {
            let margin = if at == 0 { Span::styled(lead.to_owned(), lead_style) } else { Span::raw("  ") };
            Line::from(vec![margin, Span::styled(row, style)])
        })
        .collect()
}

/// `text` with every citation of a result that does not exist marked inside its brackets: `[t99✖]`.
fn marked(text: &str, known: &HashSet<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (range, id) in citations(text) {
        if !known.contains(&id) {
            out.push_str(&text[at..range.end - 1]);
            out.push(MISSING);
            at = range.end - 1;
        }
    }
    out.push_str(&text[at..]);
    out
}

/// A character count in a few characters: `812 chars`, `1.2k chars`.
fn count(chars: usize) -> String {
    if chars < 1000 { format!("{chars} chars") } else { format!("{}.{}k chars", chars / 1000, chars % 1000 / 100) }
}

/// The frame as text, one row per line, trailing blanks removed.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) fn screen(app: &App, columns: u16, rows: u16) -> String {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    let mut terminal = Terminal::new(TestBackend::new(columns, rows)).unwrap();
    terminal.draw(|frame| app.render(frame)).unwrap();
    let buffer = terminal.backend().buffer();
    let mut out = Vec::new();
    for y in 0..rows {
        let mut row = String::new();
        let mut skip = 0;
        for x in 0..columns {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let symbol = buffer.cell((x, y)).unwrap().symbol();
            skip = width(symbol).saturating_sub(1);
            row.push_str(symbol);
        }
        out.push(row.trim_end().to_owned());
    }
    out.join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use dfh_agent::{Event, RunOutcome};
    use dfh_provider::Block;
    use insta::assert_snapshot;

    use super::*;
    use crate::tui::testing::*;

    fn conversation() -> App {
        let mut app = app();
        feed(
            &mut app,
            [
                Event::RunStart,
                user("What is in a.bin?"),
                exec_start("t1", &["strings", "-n", "8", "a.bin"]),
                output("t1", "MZ header\nThis program cannot be run in DOS mode.\n"),
                tool_end("t1", 0, "MZ header\nThis program cannot be run in DOS mode.\n"),
                start(),
                said("It is a Windows executable [t1]."),
                Event::RunEnd { outcome: RunOutcome::Done },
            ],
        );
        app
    }

    fn numbered(app: &mut App, call: &str, count: usize) {
        let body: String = (1..=count).map(|n| format!("line {n}\n")).collect();
        feed(app, [exec_start(call, &["seq", &count.to_string()]), tool_end(call, 0, &body)]);
    }

    #[test]
    fn a_call_made_late_in_a_run_turns_only_400_ms_after_it_started() {
        let mut app = app();
        let run = Instant::now();
        app.on_event(Event::RunStart, run);
        let called = run + Duration::from_secs(5);
        app.on_event(exec_start("t1", &["sleep", "9"]), called);
        let mark = |app: &App| {
            let shown = screen(app, 60, 12);
            let row = shown.lines().find(|row| row.contains("t1 exec")).unwrap().to_owned();
            row.chars().next().unwrap()
        };
        let turning = |c: char| "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".contains(c);
        app.on_tick(called + Duration::from_millis(100));
        assert!(!turning(mark(&app)), "{}", screen(&app, 60, 12));
        app.on_tick(called + Duration::from_millis(600));
        assert!(turning(mark(&app)), "{}", screen(&app, 60, 12));
    }

    #[test]
    fn a_conversation_with_one_tool_call() {
        assert_snapshot!(screen(&conversation(), 80, 24));
    }

    #[test]
    fn a_streaming_answer_shows_the_cursor_block() {
        let mut app = app();
        feed(&mut app, [Event::RunStart, user("hi"), start(), thinking("let me think"), delta("Hello, I am")]);
        assert_snapshot!(screen(&app, 80, 8));
    }

    #[test]
    fn a_failed_tool_call_shows_the_failure_symbol_and_its_exit_code() {
        let mut app = app();
        feed(&mut app, [exec_start("t1", &["grep", "-c", "x", "missing.txt"])]);
        feed(&mut app, [tool_end("t1", 2, "grep: missing.txt: No such file or directory\n")]);
        let mut net = tool_start("t2", "exec", serde_json::json!({"argv": ["curl", "-sO", "https://example.org/x"]}));
        if let Event::ToolStart { network, .. } = &mut net {
            *network = true;
        }
        feed(&mut app, [net, tool_start("t3", "read", serde_json::json!({"path": "gone.txt"}))]);
        let failed = Event::ToolEnd {
            call: "t3".into(),
            is_error: true,
            exit: None,
            duration_ms: 12,
            truncated: true,
            text: "[t3 error]\nNo such file.".into(),
        };
        feed(&mut app, [failed]);
        assert_snapshot!(screen(&app, 80, 12));
    }

    #[test]
    fn long_tool_output_shows_its_last_six_lines_and_a_count() {
        let mut app = app();
        numbered(&mut app, "t1", 488);
        assert_snapshot!(screen(&app, 80, 12));
    }

    #[test]
    fn expanded_tool_output_shows_all_lines() {
        let mut app = app();
        numbered(&mut app, "t1", 9);
        app.expand_tools = true;
        assert_snapshot!(screen(&app, 80, 14));
    }

    #[test]
    fn expanded_thinking_shows_the_text() {
        let mut app = app();
        let thought =
            Block::Thinking { text: "The header says MZ.\nSo it is PE.".into(), signature: None, redacted: None };
        let answer = Block::Text { text: "A PE file.".into() };
        feed(&mut app, [start(), assistant(vec![thought, answer], dfh_provider::StopReason::Stop, None)]);
        let collapsed = screen(&app, 80, 6);
        assert!(collapsed.starts_with("thinking (32 chars)\nA PE file."), "{collapsed}");
        app.expand_thinking = true;
        assert_snapshot!(screen(&app, 80, 6));
    }

    #[test]
    fn a_citation_of_an_existing_result_is_plain_and_a_missing_one_is_marked() {
        let mut app = conversation();
        feed(&mut app, [start(), said("See [t1] and [t99], also [t7].")]);
        let shown = screen(&app, 80, 24);
        assert!(shown.contains("See [t1] and [t99✖], also [t7✖]."), "{shown}");
        let theme = Theme::from_env(false);
        let rows = markdown::render("See [t1] and [t99✖], also [t7✖].", &theme, 80);
        let failing: Vec<&str> =
            rows[0].spans.iter().filter(|span| span.style == theme.failure).map(|span| span.content.as_ref()).collect();
        assert_eq!(failing, ["[t99✖]", "[t7✖]"]);
    }

    #[test]
    fn long_lines_wrap_at_the_terminal_width() {
        let mut app = app();
        let long = "The quick brown fox jumps over the lazy dog and keeps on running through the forest.";
        feed(&mut app, [user(long), start(), said(long), exec_start("t1", &["echo", long])]);
        app.notice(Status::Attention, long);
        assert_snapshot!(screen(&app, 40, 20));
    }

    #[test]
    fn the_view_sticks_to_the_bottom_while_output_arrives() {
        let mut app = app();
        feed(&mut app, [exec_start("t1", &["seq", "3"])]);
        for n in 1..=30 {
            feed(&mut app, [user(&format!("message {n}"))]);
            let shown = screen(&app, 40, 10);
            assert!(shown.contains(&format!("› message {n}")), "{shown}");
        }
        assert!(!screen(&app, 40, 10).contains('↓'));
    }

    #[test]
    fn scrolling_up_stops_following_and_shows_how_far_below_the_end_is() {
        let mut app = app();
        for n in 1..=30 {
            feed(&mut app, [user(&format!("message {n}"))]);
        }
        screen(&app, 40, 10);
        app.scroll(-14);
        let shown = screen(&app, 40, 10);
        assert_snapshot!(shown);
        // New output does not move what is being read.
        feed(&mut app, [user("message 31")]);
        let later = screen(&app, 40, 10);
        assert_eq!(later.lines().next(), shown.lines().next());
        assert!(later.contains("↓ 16 lines"), "{later}");
        app.scroll(1000);
        assert!(screen(&app, 40, 10).contains("› message 31"));
        feed(&mut app, [user("message 32")]);
        assert!(screen(&app, 40, 10).contains("› message 32"), "following again");
    }

    #[test]
    fn a_tiny_terminal_renders_without_panicking() {
        let mut app = conversation();
        numbered(&mut app, "t2", 40);
        for (columns, rows) in [(20, 5), (1, 1), (2, 2), (0, 0), (5, 3), (200, 1)] {
            screen(&app, columns, rows);
            app.scroll(-3);
        }
        let small = screen(&conversation(), 20, 5);
        assert_snapshot!(small);
    }

    #[test]
    fn without_colour_the_symbols_still_tell_the_states_apart() {
        let build = |no_color: bool| {
            let mut app = App::new(state(), Theme::from_env(no_color), Vec::new());
            feed(&mut app, [exec_start("t1", &["true"]), tool_end("t1", 0, ""), exec_start("t2", &["false"])]);
            feed(&mut app, [tool_end("t2", 1, ""), exec_start("t3", &["sleep", "9"])]);
            app.notice(Status::Attention, "careful");
            screen(&app, 60, 12)
        };
        let plain = build(true);
        assert_eq!(plain, build(false));
        for symbol in ["● t1", "✖ t2", "○ t3", "▲ careful"] {
            assert!(plain.contains(symbol), "{plain}");
        }
    }
}
