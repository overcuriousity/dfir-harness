//! The input: its text, its cursor and its rows on the screen.

use ratatui::Frame;
use ratatui::layout::Rect;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use super::state::App;
use super::text::width;

/// The rows the input may take before it scrolls.
const MAX_ROWS: usize = 8;
/// The columns of the prompt mark.
const MARGIN: u16 = 2;

/// Text of several lines with a cursor between two graphemes.
#[derive(Debug, Default)]
pub struct Input {
    text: String,
    /// A byte offset on a grapheme boundary.
    cursor: usize,
}

impl Input {
    pub fn text(&self) -> String {
        self.text.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn set(&mut self, text: &str) {
        self.text = text.to_owned();
        self.cursor = self.text.len();
    }

    pub fn clear(&mut self) {
        self.set("");
    }

    pub fn insert(&mut self, text: &str) {
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
    }

    pub fn newline(&mut self) {
        self.insert("\n");
    }

    fn before(&self) -> usize {
        self.text[..self.cursor].grapheme_indices(true).next_back().map_or(0, |(at, _)| at)
    }

    fn after(&self) -> usize {
        self.text[self.cursor..].graphemes(true).next().map_or(self.cursor, |next| self.cursor + next.len())
    }

    fn line_start(&self) -> usize {
        self.text[..self.cursor].rfind('\n').map_or(0, |at| at + 1)
    }

    fn line_end(&self) -> usize {
        self.text[self.cursor..].find('\n').map_or(self.text.len(), |at| self.cursor + at)
    }

    /// Where the word before the cursor begins.
    fn word_start(&self) -> usize {
        let before = &self.text[..self.cursor];
        let word_end = before.trim_end_matches(|c: char| c.is_whitespace()).len();
        before[..word_end].rfind(|c: char| c.is_whitespace()).map_or(0, |at| at + 1)
    }

    fn word_end(&self) -> usize {
        let after = &self.text[self.cursor..];
        let blank = after.len() - after.trim_start_matches(|c: char| c.is_whitespace()).len();
        after[blank..].find(|c: char| c.is_whitespace()).map_or(self.text.len(), |at| self.cursor + blank + at)
    }

    fn remove(&mut self, from: usize, to: usize) {
        self.text.replace_range(from..to, "");
        self.cursor = from;
    }

    pub fn backspace(&mut self) {
        self.remove(self.before(), self.cursor);
    }

    pub fn delete(&mut self) {
        self.remove(self.cursor, self.after());
    }

    pub fn left(&mut self) {
        self.cursor = self.before();
    }

    pub fn right(&mut self) {
        self.cursor = self.after();
    }

    pub fn word_left(&mut self) {
        self.cursor = self.word_start();
    }

    pub fn word_right(&mut self) {
        self.cursor = self.word_end();
    }

    pub fn home(&mut self) {
        self.cursor = self.line_start();
    }

    pub fn end(&mut self) {
        self.cursor = self.line_end();
    }

    pub fn kill_word(&mut self) {
        self.remove(self.word_start(), self.cursor);
    }

    pub fn kill_to_start(&mut self) {
        self.remove(self.line_start(), self.cursor);
    }

    pub fn kill_to_end(&mut self) {
        self.remove(self.cursor, self.line_end());
    }

    pub fn is_multi_line(&self) -> bool {
        self.text.contains('\n')
    }

    /// To the same column of the line above or below; stays where there is none.
    pub fn vertical(&mut self, down: bool) {
        let (start, end) = (self.line_start(), self.line_end());
        let column = width(&self.text[start..self.cursor]);
        let target = if down {
            if end == self.text.len() {
                return;
            }
            end + 1
        } else {
            if start == 0 {
                return;
            }
            self.text[..start - 1].rfind('\n').map_or(0, |at| at + 1)
        };
        let line = self.text[target..].split('\n').next().unwrap_or("");
        let mut used = 0;
        self.cursor = target;
        for grapheme in line.graphemes(true) {
            used += UnicodeWidthStr::width(grapheme);
            if used > column {
                break;
            }
            self.cursor += grapheme.len();
        }
    }

    /// The rows at `columns`, each line broken where a row is full, and the cursor's (row, column) among them.
    pub fn rows(&self, columns: u16) -> (Vec<String>, (usize, usize)) {
        let columns = usize::from(columns).max(1);
        let mut rows = Vec::new();
        let mut cursor = (0, 0);
        let mut offset = 0;
        for line in self.text.split('\n') {
            let mut row = String::new();
            let mut row_start = offset;
            let mut at = offset;
            for grapheme in line.graphemes(true) {
                if width(&row) + UnicodeWidthStr::width(grapheme) > columns && !row.is_empty() {
                    rows.push(std::mem::take(&mut row));
                    row_start = at;
                }
                if at == self.cursor {
                    cursor = (rows.len(), width(&self.text[row_start..at]));
                }
                row.push_str(grapheme);
                at += grapheme.len();
            }
            if at == self.cursor {
                // After a full row the next character goes to the next one, and so does the cursor.
                if width(&row) >= columns {
                    rows.push(std::mem::take(&mut row));
                }
                cursor = (rows.len(), width(&row));
            }
            rows.push(row);
            offset += line.len() + 1;
        }
        (rows, cursor)
    }

    /// The cursor as (column, row) among the rows at `columns`.
    pub fn cursor_position(&self, columns: u16) -> (usize, usize) {
        let (_, (row, column)) = self.rows(columns);
        (column, row)
    }
}

impl App {
    pub(super) fn input_rows(&self, columns: u16) -> u16 {
        let rows = self.input.rows(columns.saturating_sub(MARGIN)).0.len();
        u16::try_from(rows.clamp(1, MAX_ROWS)).unwrap_or(1)
    }

    pub(super) fn draw_input(&self, frame: &mut Frame, area: Rect) {
        if area.height == 0 {
            return;
        }
        let inner = area.width.saturating_sub(MARGIN);
        let (rows, (cursor_row, cursor_column)) = self.input.rows(inner);
        // The cursor's row is always among the rows shown.
        let top = cursor_row.saturating_sub(usize::from(area.height) - 1);
        let buffer = frame.buffer_mut();
        buffer.set_stringn(area.x, area.y, "› ", usize::from(area.width), self.theme.accent);
        for (y, row) in (area.y..area.y + area.height).zip(&rows[top..]) {
            buffer.set_stringn(area.x + MARGIN, y, row, usize::from(inner), self.theme.plain);
        }
        if self.typing() && inner > 0 {
            let x = u16::try_from(cursor_column).unwrap_or(u16::MAX).min(inner - 1);
            let y = u16::try_from(cursor_row - top).unwrap_or(0);
            frame.set_cursor_position((area.x + MARGIN + x, area.y + y));
        }
    }
}
