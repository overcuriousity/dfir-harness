//! The real terminal: the alternate screen in raw mode, given back whatever happens.

use std::io::{self, Stdout, stdout};

use crossterm::cursor::Show;
use std::fmt;

use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind, MouseEvent, MouseEventKind};
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use crossterm::{Command, execute};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::run::{Screen, UiInput};
use super::state::App;

/// Rows the transcript moves for one step of the mouse wheel.
const WHEEL: i32 = 3;

/// The terminal while the interface is up. Dropping it gives the terminal back; so does a panic, before its
/// message is printed. Mouse buttons are reported, for the wheel, but not its motion: most terminals still select
/// text with Shift held.
pub struct Tty {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl Tty {
    pub fn enter() -> io::Result<Tty> {
        enable_raw_mode()?;
        let entered = execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste, Wheel(true))
            .and_then(|()| Terminal::new(CrosstermBackend::new(stdout())));
        match entered {
            Ok(terminal) => {
                let earlier = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |panic| {
                    restore();
                    earlier(panic);
                }));
                Ok(Tty { terminal })
            }
            Err(error) => {
                restore();
                Err(error)
            }
        }
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        restore();
    }
}

impl Screen for Tty {
    fn draw(&mut self, app: &App) -> io::Result<()> {
        self.terminal.draw(|frame| app.render(frame)).map(drop)
    }
}

/// Leaves the alternate screen and raw mode and shows the cursor; harmless when done twice.
pub fn restore() {
    let _ = execute!(stdout(), Wheel(false), DisableBracketedPaste, LeaveAlternateScreen, Show);
    let _ = disable_raw_mode();
}

/// Turns on or off the reports of mouse buttons, the wheel among them (1000), in the SGR encoding (1006).
/// Crossterm's own `EnableMouseCapture` also asks for every motion, which the interface has no use for.
struct Wheel(bool);

impl Command for Wheel {
    fn write_ansi(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str(if self.0 { "\x1b[?1000h\x1b[?1006h" } else { "\x1b[?1006l\x1b[?1000l" })
    }
}

/// What a mouse event does: the wheel scrolls; nothing else does anything.
fn mouse(event: MouseEvent) -> Option<UiInput> {
    match event.kind {
        MouseEventKind::ScrollUp => Some(UiInput::Scroll(-WHEEL)),
        MouseEventKind::ScrollDown => Some(UiInput::Scroll(WHEEL)),
        _ => None,
    }
}

/// Keys, pastes, the wheel and resizes, read on a thread of their own: reading the terminal blocks.
pub fn inputs() -> UnboundedReceiver<UiInput> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        loop {
            let input = match crossterm::event::read() {
                Ok(Event::Key(key)) if key.kind != KeyEventKind::Release => UiInput::Key(key),
                Ok(Event::Paste(text)) => UiInput::Paste(text),
                Ok(Event::Resize(..)) => UiInput::Resize,
                Ok(Event::Mouse(event)) => match mouse(event) {
                    Some(input) => input,
                    None => continue,
                },
                Ok(_) => continue,
                // The terminal is gone: the loop ends with its input.
                Err(_) => break,
            };
            if sender.send(input).is_err() {
                break;
            }
        }
    });
    receiver
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crossterm::event::{KeyModifiers, MouseButton};

    use super::*;

    fn at(kind: MouseEventKind) -> Option<i32> {
        let event = MouseEvent { kind, column: 3, row: 4, modifiers: KeyModifiers::NONE };
        mouse(event).map(|input| match input {
            UiInput::Scroll(rows) => rows,
            _ => panic!("not a scroll"),
        })
    }

    #[test]
    fn the_wheel_scrolls_three_rows_and_nothing_else_of_the_mouse_acts() {
        assert_eq!(at(MouseEventKind::ScrollUp), Some(-3));
        assert_eq!(at(MouseEventKind::ScrollDown), Some(3));
        assert_eq!(at(MouseEventKind::Down(MouseButton::Left)), None);
        assert_eq!(at(MouseEventKind::Moved), None);
    }

    #[test]
    fn the_wheel_reports_are_asked_for_and_given_up_without_motion() {
        let mut on = String::new();
        Wheel(true).write_ansi(&mut on).unwrap();
        assert_eq!(on, "\x1b[?1000h\x1b[?1006h");
        let mut off = String::new();
        Wheel(false).write_ansi(&mut off).unwrap();
        assert_eq!(off, "\x1b[?1006l\x1b[?1000l");
    }
}
