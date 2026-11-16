//! The terminal interface (spec 11): a state machine, `App`, fed with agent events and keys and drawn onto any
//! `ratatui` backend; `run` owns the terminal and the agent.

// Until the run loop uses every part.
#![allow(dead_code)]

mod state;
mod text;
mod theme;
mod transcript;

mod approval;
mod commands;
mod input;
mod keys;
mod picker;
mod status;
#[cfg(test)]
pub(crate) mod testing;
