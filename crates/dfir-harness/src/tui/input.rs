//! The input: its text, its cursor and its rows on the screen.

use ratatui::Frame;
use ratatui::layout::Rect;

use super::state::App;

impl App {
    pub(super) fn input_rows(&self, _columns: u16) -> u16 {
        1
    }

    pub(super) fn draw_input(&self, frame: &mut Frame, area: Rect) {
        if area.height > 0 {
            frame.buffer_mut().set_stringn(area.x, area.y, "› ", usize::from(area.width), self.theme.accent);
        }
    }
}
