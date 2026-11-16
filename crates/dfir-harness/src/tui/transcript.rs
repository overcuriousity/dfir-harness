//! Drawing the transcript.

use ratatui::text::Line;

/// The rows of one item as last drawn.
pub struct Drawn {
    pub(super) lines: Vec<Line<'static>>,
}
