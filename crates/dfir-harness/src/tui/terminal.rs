//! The real terminal: the alternate screen in raw mode, given back whatever happens.

use std::io::{self, Stdout, stdout};

use crossterm::cursor::Show;
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::run::{Screen, UiInput};
use super::state::App;

/// The terminal while the interface is up. Dropping it gives the terminal back; so does a panic, before its
/// message is printed. The mouse is left alone, so that the terminal's own selection keeps working.
pub struct Tty {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl Tty {
    pub fn enter() -> io::Result<Tty> {
        enable_raw_mode()?;
        let entered = execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste)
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
    let _ = execute!(stdout(), DisableBracketedPaste, LeaveAlternateScreen, Show);
    let _ = disable_raw_mode();
}

/// Keys, pastes and resizes, read on a thread of their own: reading the terminal blocks.
pub fn inputs() -> UnboundedReceiver<UiInput> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        loop {
            let input = match crossterm::event::read() {
                Ok(Event::Key(key)) if key.kind != KeyEventKind::Release => UiInput::Key(key),
                Ok(Event::Paste(text)) => UiInput::Paste(text),
                Ok(Event::Resize(..)) => UiInput::Resize,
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
