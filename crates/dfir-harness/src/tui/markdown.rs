//! Model text drawn as the Markdown it is usually written in: headings, lists, quotes, code, tables and inline
//! emphasis are styled and their marks removed. Anything else stays as it was written, line breaks included.
//! The text is sanitised before it gets here; nothing in it reaches the terminal as a control sequence.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;

use super::text::{MISSING, rows, width};
use super::theme::Theme;

/// A run of text in one style.
pub(super) type Run = (String, Style);

/// The rows of `text` at `columns`.
pub fn render(text: &str, theme: &Theme, columns: u16) -> Vec<Line<'static>> {
    let columns = usize::from(columns).max(1);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    let mut fence: Option<&str> = None;
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        let trimmed = line.trim_start();
        if let Some(mark) = fence {
            if trimmed.starts_with(mark) && trimmed.trim_end().chars().all(|c| c == mark.as_bytes()[0] as char) {
                fence = None;
            } else {
                out.extend(code_line(line, theme, columns));
            }
            at += 1;
            continue;
        }
        if let Some(mark) = ["```", "~~~"].into_iter().find(|mark| trimmed.starts_with(mark)) {
            fence = Some(mark);
            let language = trimmed.trim_start_matches(mark.as_bytes()[0] as char).trim();
            if !language.is_empty() {
                out.push(Line::styled(format!("╭ {language}"), theme.dim));
            }
            at += 1;
            continue;
        }
        if trimmed.starts_with('|') {
            let end =
                lines[at..].iter().position(|line| !line.trim_start().starts_with('|')).map_or(lines.len(), |n| at + n);
            out.extend(table(&lines[at..end], theme, columns));
            at = end;
            continue;
        }
        out.extend(block(line, theme, columns));
        at += 1;
    }
    out
}

/// One line outside code and tables.
fn block(line: &str, theme: &Theme, columns: usize) -> Vec<Line<'static>> {
    let trimmed = line.trim_start();
    let indent = width(&line[..line.len() - trimmed.len()]);
    if is_rule(trimmed) {
        return vec![Line::styled("─".repeat(columns.min(80)), theme.dim)];
    }
    let hashes = trimmed.bytes().take_while(|byte| *byte == b'#').count();
    if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ') {
        let title = trimmed[hashes..].trim().trim_end_matches('#').trim_end();
        return hanging(&[], 0, inline(title, theme.heading, theme), columns);
    }
    if let Some(rest) = trimmed.strip_prefix('>') {
        let mut rest = rest;
        while let Some(inner) = rest.trim_start().strip_prefix('>') {
            rest = inner;
        }
        let gutter = vec![("│ ".to_owned(), theme.dim)];
        return hanging(&gutter, 2, inline(rest.trim_start(), theme.emphasis, theme), columns);
    }
    if let Some((marker, rest)) = list_item(trimmed) {
        let lead = vec![(" ".repeat(indent), theme.plain), (marker, theme.accent)];
        let margin = lead.iter().map(|(text, _)| width(text)).sum();
        return hanging(&lead, margin, inline(rest, theme.plain, theme), columns);
    }
    hanging(&[], 0, inline(line, theme.plain, theme), columns)
}

fn is_rule(line: &str) -> bool {
    let line = line.trim_end();
    ['-', '*', '_']
        .into_iter()
        .any(|mark| line.chars().filter(|c| *c == mark).count() >= 3 && line.chars().all(|c| c == mark || c == ' '))
}

/// The marker a list item is drawn with, and its text.
fn list_item(line: &str) -> Option<(String, &str)> {
    for bullet in ["- ", "* ", "+ "] {
        if let Some(rest) = line.strip_prefix(bullet) {
            return Some(("• ".to_owned(), rest));
        }
    }
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    let after = line.get(digits..digits + 2)?;
    (digits > 0 && digits < 10 && (after == ". " || after == ") "))
        .then(|| (format!("{}. ", &line[..digits]), &line[digits + 2..]))
}

/// A row of a fenced block: kept as written, wrapped beside a gutter.
fn code_line(line: &str, theme: &Theme, columns: usize) -> Vec<Line<'static>> {
    let gutter = vec![("│ ".to_owned(), theme.dim)];
    hanging(&gutter, 2, vec![(line.to_owned(), theme.code)], columns)
}

/// A table: its columns aligned when it has a header, a separator row and room, else its lines as written.
fn table(lines: &[&str], theme: &Theme, columns: usize) -> Vec<Line<'static>> {
    let cells = |line: &str| -> Vec<String> {
        let line = line.trim();
        let line = line.strip_prefix('|').unwrap_or(line);
        let line = line.strip_suffix('|').unwrap_or(line);
        line.split('|').map(|cell| cell.trim().to_owned()).collect()
    };
    let is_separator =
        |row: &[String]| row.iter().all(|cell| !cell.is_empty() && cell.chars().all(|c| matches!(c, '-' | ':' | ' ')));
    let as_written = || -> Vec<Line<'static>> {
        lines.iter().flat_map(|line| hanging(&[], 0, inline(line, theme.plain, theme), columns)).collect()
    };
    let split: Vec<Vec<String>> = lines.iter().map(|line| cells(line)).collect();
    if split.len() < 2 || !is_separator(&split[1]) {
        return as_written();
    }
    let table: Vec<Vec<Vec<Run>>> = split
        .iter()
        .enumerate()
        .filter(|(at, row)| *at == 0 || !is_separator(row))
        .map(|(at, row)| {
            let base = if at == 0 { theme.strong } else { theme.plain };
            row.iter().map(|cell| inline(cell, base, theme)).collect()
        })
        .collect();
    let count = table.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0; count];
    for row in &table {
        for (at, cell) in row.iter().enumerate() {
            widths[at] = widths[at].max(cell.iter().map(|(text, _)| width(text)).sum());
        }
    }
    if widths.iter().sum::<usize>() + 3 * count.saturating_sub(1) > columns {
        return as_written();
    }
    let mut out = Vec::new();
    for (index, row) in table.into_iter().enumerate() {
        let mut spans = Vec::new();
        for (at, wide) in widths.iter().enumerate() {
            if at > 0 {
                spans.push(Span::styled(" │ ", theme.dim));
            }
            let cell = row.get(at).cloned().unwrap_or_default();
            let used: usize = cell.iter().map(|(text, _)| width(text)).sum();
            spans.extend(cell.into_iter().map(|(text, style)| Span::styled(text, style)));
            if at + 1 < count {
                spans.push(Span::raw(" ".repeat(wide - used)));
            }
        }
        out.push(Line::from(spans));
        if index == 0 {
            let rule: Vec<String> = widths.iter().map(|wide| "─".repeat(*wide)).collect();
            out.push(Line::styled(rule.join("─┼─"), theme.dim));
        }
    }
    out
}

/// `runs` wrapped `margin` columns in, with `lead` in the first row's margin.
pub(super) fn hanging(lead: &[Run], margin: usize, runs: Vec<Run>, columns: usize) -> Vec<Line<'static>> {
    let inner = columns.saturating_sub(margin).max(1);
    wrap_runs(&runs, inner)
        .into_iter()
        .enumerate()
        .map(|(at, row)| {
            let mut spans: Vec<Span<'static>> = if at == 0 {
                lead.iter().map(|(text, style)| Span::styled(text.clone(), *style)).collect()
            } else if margin > 0 {
                vec![Span::raw(" ".repeat(margin))]
            } else {
                Vec::new()
            };
            spans.extend(row.into_iter().map(|(text, style)| Span::styled(text, style)));
            Line::from(spans)
        })
        .collect()
}

/// Styled text on rows of `columns`, broken where `text::wrap` would break it unstyled. A run ends on a
/// grapheme boundary of the whole text, so a combining mark after a styled run joins that run's last letter:
/// a span that starts with a mark that takes no room is dropped by the terminal library.
fn wrap_runs(runs: &[Run], columns: usize) -> Vec<Vec<Run>> {
    let joined: String = runs.iter().map(|(text, _)| text.as_str()).collect();
    let breaks: Vec<usize> = joined.grapheme_indices(true).map(|(at, _)| at).chain([joined.len()]).collect();
    let mut bounds = Vec::with_capacity(runs.len());
    let (mut start, mut at, mut next) = (0, 0, 0);
    for (text, style) in runs {
        at += text.len();
        while next + 1 < breaks.len() && breaks[next] < at {
            next += 1;
        }
        let end = breaks[next].max(start);
        if end > start {
            bounds.push((start..end, *style));
            start = end;
        }
    }
    let mut first = 0;
    rows(&joined, columns)
        .into_iter()
        .map(|row| {
            while bounds.get(first).is_some_and(|(range, _)| range.end <= row.start) {
                first += 1;
            }
            bounds[first.min(bounds.len())..]
                .iter()
                .take_while(|(range, _)| range.start < row.end)
                .filter_map(|(range, style)| {
                    let (start, end) = (range.start.max(row.start), range.end.min(row.end));
                    (start < end).then(|| (joined[start..end].to_owned(), *style))
                })
                .collect()
        })
        .collect()
}

/// Where the search for a closing mark found none: an opening mark further on cannot close either, so the
/// line is not read again for it. Without this a line of marks that never close takes quadratic time, and
/// model text is drawn on every frame.
#[derive(Default)]
struct Unclosed<'a>(Vec<(&'a str, usize)>);

impl<'a> Unclosed<'a> {
    fn after(&self, mark: &str, at: usize) -> bool {
        self.0.iter().any(|(known, from)| *known == mark && *from <= at)
    }

    fn mark(&mut self, mark: &'a str, at: usize) {
        if !self.after(mark, at) {
            self.0.push((mark, at));
        }
    }
}

/// The runs of one line of text in `base`, its inline marks applied and removed.
fn inline(text: &str, base: Style, theme: &Theme) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut plain = String::new();
    let flush = |plain: &mut String, runs: &mut Vec<Run>| {
        if !plain.is_empty() {
            runs.push((std::mem::take(plain), base));
        }
    };
    let mut unclosed = Unclosed::default();
    let mut target_end = TargetEnd::default();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let at = text.len() - rest.len();
        let previous = plain.chars().next_back().or_else(|| runs.last().and_then(|(text, _)| text.chars().next_back()));
        let after_word = previous.is_some_and(char::is_alphanumeric);
        match c {
            '\\' if rest[1..].starts_with(|c: char| c.is_ascii_punctuation()) => {
                let next = rest[1..].chars().next().map_or(1, char::len_utf8);
                plain.push_str(&rest[1..1 + next]);
                rest = &rest[1 + next..];
                continue;
            }
            '`' => {
                let ticks = rest.bytes().take_while(|byte| *byte == b'`').count();
                let mark = &rest[..ticks];
                if !unclosed.after(mark, at) {
                    if let Some(end) = rest[ticks..].find(mark) {
                        flush(&mut plain, &mut runs);
                        let code = rest[ticks..ticks + end].trim();
                        runs.push((code.to_owned(), theme.code));
                        rest = &rest[ticks + end + ticks..];
                        continue;
                    }
                    unclosed.mark(mark, at);
                }
            }
            '*' | '_' | '~' => {
                let run = rest.bytes().take_while(|byte| char::from(*byte) == c).count();
                let lengths: &[usize] = match (c, run) {
                    ('~', 2..) => &[2],
                    ('~', _) => &[],
                    (_, 3..) => &[3, 2],
                    (_, 2) => &[2],
                    _ => &[1],
                };
                let mut found = None;
                for mark in lengths.iter().map(|length| &rest[..*length]) {
                    if (c == '_' && after_word) || unclosed.after(mark, at) {
                        continue;
                    }
                    match enclosed(rest, mark) {
                        Closing::At(inner, used) => {
                            found = Some((mark.len(), inner, used));
                            break;
                        }
                        Closing::None => unclosed.mark(mark, at),
                        Closing::NotOpening => {}
                    }
                }
                if let Some((length, inner, used)) = found {
                    flush(&mut plain, &mut runs);
                    let style = match (c, length) {
                        ('~', _) => base.patch(theme.dim).add_modifier(Modifier::CROSSED_OUT),
                        (_, 3) => base.patch(theme.strong).patch(theme.emphasis),
                        (_, 2) => base.patch(theme.strong),
                        _ => base.patch(theme.emphasis),
                    };
                    runs.extend(inline(inner, style, theme));
                    rest = &rest[used..];
                    continue;
                }
            }
            '[' => {
                if let Some((label, target, used)) = link(text, at, &mut target_end) {
                    flush(&mut plain, &mut runs);
                    runs.extend(inline(label, base.patch(theme.link), theme));
                    if target != label {
                        runs.push((format!(" ({target})"), theme.dim));
                    }
                    rest = &rest[used..];
                    continue;
                }
                if let Some((citation, missing)) = citation(rest) {
                    flush(&mut plain, &mut runs);
                    runs.push((citation.to_owned(), if missing { theme.failure } else { base.patch(theme.accent) }));
                    rest = &rest[citation.len()..];
                    continue;
                }
            }
            _ => {}
        }
        plain.push(c);
        rest = &rest[c.len_utf8()..];
    }
    flush(&mut plain, &mut runs);
    runs
}

/// What follows an emphasis mark.
enum Closing<'a> {
    /// The text up to the closing mark, and the bytes both marks and the text take.
    At(&'a str, usize),
    /// No closing mark on the rest of the line.
    None,
    /// The mark is followed by a space or by nothing, so it opens nothing.
    NotOpening,
}

/// The text between `mark` at the start of `text` and its closing `mark`. The opening mark is followed by
/// text, and the closing one follows text and is not inside a word. Whether a mark closes depends only on
/// what is around it, never on where the opening mark is, which is what lets `Unclosed` remember a miss.
fn enclosed<'a>(text: &'a str, mark: &str) -> Closing<'a> {
    let body = &text[mark.len()..];
    if body.starts_with(char::is_whitespace) || body.is_empty() {
        return Closing::NotOpening;
    }
    let mut from = body.chars().next().map_or(1, char::len_utf8);
    while let Some(found) = body.get(from..).and_then(|rest| rest.find(mark)).map(|at| from + at) {
        let inner = &body[..found];
        let after = &body[found + mark.len()..];
        let closes = !inner.ends_with(char::is_whitespace)
            && !(mark.starts_with('_') && after.starts_with(char::is_alphanumeric))
            && !after.starts_with(&mark[..1]);
        if closes {
            return Closing::At(inner, mark.len() * 2 + inner.len());
        }
        from = found + 1;
    }
    Closing::None
}

/// The end of the target a link at some offset would have: the first `)` or space from there. Links on one
/// line share it, so the line is read once however many `[` it has.
struct TargetEnd {
    from: usize,
    at: Option<usize>,
}

impl Default for TargetEnd {
    fn default() -> Self {
        Self { from: usize::MAX, at: None }
    }
}

impl TargetEnd {
    fn find(&mut self, text: &str, from: usize) -> Option<usize> {
        let known = self.from <= from && self.at.is_none_or(|at| from <= at);
        if !known {
            self.from = from;
            self.at = text[from..].find(|c: char| c == ')' || c.is_whitespace()).map(|at| from + at);
        }
        self.at
    }
}

/// `[label](target)` at offset `at` of `text`: its label, its target and the bytes it takes.
fn link<'a>(text: &'a str, at: usize, target_end: &mut TargetEnd) -> Option<(&'a str, &'a str, usize)> {
    let close = text[at + 1..].find(['[', ']']).map(|end| at + 1 + end)?;
    if close == at + 1 || !text[close..].starts_with("](") {
        return None;
    }
    let end = target_end.find(text, close + 2)?;
    (end > close + 2 && text[end..].starts_with(')'))
        .then(|| (&text[at + 1..close], &text[close + 2..end], end + 1 - at))
}

/// A citation at the start of `text`, `[t12]` or a marked `[t12✖]`, and whether it is marked.
fn citation(text: &str) -> Option<(&str, bool)> {
    let digits = text.get(2..)?.bytes().take_while(u8::is_ascii_digit).count();
    if !text.starts_with("[t") || digits == 0 {
        return None;
    }
    let rest = &text[2 + digits..];
    if rest.starts_with(']') {
        return Some((&text[..3 + digits], false));
    }
    let marked = format!("{MISSING}]");
    rest.starts_with(&marked).then(|| (&text[..2 + digits + marked.len()], true))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use ratatui::style::Modifier;

    use super::*;

    fn theme() -> Theme {
        Theme::from_env(false)
    }

    fn shown(text: &str, columns: u16) -> Vec<String> {
        render(text, &theme(), columns).iter().map(ToString::to_string).collect()
    }

    /// The pieces of `text`'s one row drawn in `style`.
    fn in_style(text: &str, style: Style) -> Vec<String> {
        let lines = render(text, &theme(), 80);
        lines[0].spans.iter().filter(|span| span.style == style).map(|span| span.content.to_string()).collect()
    }

    #[test]
    fn inline_marks_are_removed_and_their_text_styled() {
        let text = "a **bold** and *italic* and `code` and __also bold__";
        assert_eq!(shown(text, 80), ["a bold and italic and code and also bold"]);
        assert_eq!(in_style(text, theme().strong), ["bold", "also bold"]);
        assert_eq!(in_style(text, theme().emphasis), ["italic"]);
        assert_eq!(in_style(text, theme().code), ["code"]);
    }

    #[test]
    fn marks_that_do_not_close_or_sit_inside_words_stay() {
        assert_eq!(shown("snake_case_name and 2 * 3 * 4 and **open", 80), ["snake_case_name and 2 * 3 * 4 and **open"]);
        assert_eq!(shown(r"\*not italic\*", 80), ["*not italic*"]);
        assert_eq!(shown("a `` b ` c `` d", 80), ["a b ` c d"]);
    }

    #[test]
    fn headings_lose_their_hashes_and_take_the_heading_style() {
        assert_eq!(shown("## Findings ##\n#notaheading", 80), ["Findings", "#notaheading"]);
        assert_eq!(in_style("# Title", theme().heading), ["Title"]);
    }

    #[test]
    fn lists_get_bullets_and_a_hanging_indent() {
        let text = "- first item that wraps around\n  * nested\n3. third";
        assert_eq!(shown(text, 16), ["• first item", "  that wraps", "  around", "  • nested", "3. third"]);
    }

    #[test]
    fn code_blocks_keep_their_text_and_marks_inside_them() {
        let text = "```sh\nstrings -n 8 **a.bin**\n```\nafter";
        assert_eq!(shown(text, 80), ["╭ sh", "│ strings -n 8 **a.bin**", "after"]);
        // A block still open, as while a reply streams, runs to the end.
        assert_eq!(shown("```\nx\ny", 80), ["│ x", "│ y"]);
    }

    #[test]
    fn quotes_rules_and_links() {
        assert_eq!(shown("> quoted *text*", 80), ["│ quoted text"]);
        assert_eq!(shown("a\n---\nb", 5), ["a", "─────", "b"]);
        assert_eq!(shown("see [RFC](https://example.org/rfc) now", 80), ["see RFC (https://example.org/rfc) now"]);
        assert_eq!(shown("[x](has space)", 80), ["[x](has space)"]);
    }

    #[test]
    fn tables_are_aligned_when_they_fit_and_left_alone_when_not() {
        let text = "| file | size |\n|---|--:|\n| a.bin | 12 |\n| `b` | 3456 |";
        assert_eq!(shown(text, 80), ["file  │ size", "──────┼─────", "a.bin │ 12", "b     │ 3456"]);
        assert_eq!(in_style(text, theme().strong), ["file", "size"]);
        // Too wide, or without a separator row: as written.
        let narrow = "| a | b |\n|---|---|";
        let expected: Vec<String> = narrow.split('\n').flat_map(|line| crate::tui::text::wrap(line, 3)).collect();
        assert_eq!(shown(narrow, 3), expected);
        assert_eq!(shown("| grep x", 80), ["| grep x"]);
    }

    #[test]
    fn citations_keep_their_brackets_and_a_marked_one_takes_the_failure_style() {
        let text = format!("See [t1] and [t99{MISSING}].");
        assert_eq!(shown(&text, 80), [format!("See [t1] and [t99{MISSING}].")]);
        assert_eq!(in_style(&text, theme().failure), [format!("[t99{MISSING}]")]);
    }

    #[test]
    fn styled_text_wraps_where_plain_text_does() {
        let lines = render("aaa **bbb ccc** ddd", &theme(), 7);
        let rows: Vec<String> = lines.iter().map(ToString::to_string).collect();
        assert_eq!(rows, ["aaa bbb", "ccc ddd"]);
        assert!(lines[1].spans[0].style.add_modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn a_long_line_of_marks_that_never_close_renders_in_linear_time() {
        // Model text is untrusted and is drawn on every frame while it streams.
        for unit in ["*a ", "_a ", "**a ", "__a ", "~~a ", "***a ", "``a ` ", "[a ", "[a](b", "[a](b "] {
            let line = unit.repeat(100_000 / unit.len());
            let started = std::time::Instant::now();
            let lines = render(&line, &theme(), 80);
            assert!(!lines.is_empty());
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_secs(3), "{unit:?} took {took:?}");
        }
    }

    #[test]
    fn a_combining_mark_after_an_emphasis_run_stays_on_screen() {
        use ratatui::buffer::Buffer;
        use ratatui::layout::Rect;
        use ratatui::widgets::Widget;

        let lines = render("**e**\u{301}x", &theme(), 80);
        let mut buffer = Buffer::empty(Rect::new(0, 0, 4, 1));
        lines[0].clone().render(buffer.area, &mut buffer);
        assert_eq!(buffer[(0, 0)].symbol(), "e\u{301}");
        assert_eq!(buffer[(1, 0)].symbol(), "x");
    }

    #[test]
    fn three_marks_make_bold_italic_text() {
        assert_eq!(shown("a ***both*** b", 80), ["a both b"]);
        let both = theme().plain.patch(theme().strong).patch(theme().emphasis);
        assert_eq!(in_style("a ***both*** b", both), ["both"]);
    }

    #[test]
    fn a_list_is_indented_by_the_display_width_of_its_leading_space() {
        assert_eq!(shown("\u{a0}\u{a0}- item", 80), ["  • item"]);
    }

    #[test]
    fn plain_text_is_unchanged() {
        let text = "It is a Windows executable.\n\n  indented line";
        assert_eq!(shown(text, 80), ["It is a Windows executable.", "", "  indented line"]);
    }
}
