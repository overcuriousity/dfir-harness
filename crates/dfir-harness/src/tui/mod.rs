//! The terminal interface (spec 11): a state machine, `App`, fed with agent events and keys and drawn onto any
//! `ratatui` backend; `run` owns the terminal and the agent.

mod markdown;
mod state;
mod text;
mod theme;
mod transcript;

mod approval;
mod commands;
mod input;
mod keys;
mod picker;
mod run;
mod status;
mod terminal;
#[cfg(test)]
pub(crate) mod testing;

pub use picker::PickerKind;
pub use run::{Places, Started, run};
pub use state::{App, Item};
pub use status::startup_items;
pub use terminal::{Tty, inputs};
pub use text::sanitise;
pub use theme::{Status, Theme};
