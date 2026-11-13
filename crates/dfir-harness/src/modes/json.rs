//! JSON mode: the session header, then one event per line.

use std::path::Path;

use dfh_agent::{Event, NetworkMode, Profile, State};
use serde::Serialize;

use crate::commands::print;
use crate::error::{CliError, Result};

#[derive(Serialize)]
struct Header<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    id: &'a str,
    dir: &'a Path,
    model: &'a str,
    sandbox: &'a str,
    network: NetworkMode,
    profile: Profile,
}

/// Prints the header line; `false` when the reader of stdout has gone.
pub fn header(state: &State) -> Result<bool> {
    line(&Header {
        ty: "session",
        id: &state.session_id,
        dir: &state.session_dir,
        model: &state.model,
        sandbox: &state.sandbox,
        network: state.network,
        profile: state.profile,
    })
}

/// Prints one event line; `false` when the reader of stdout has gone.
pub fn event(event: &Event) -> Result<bool> {
    line(event)
}

fn line(value: &impl Serialize) -> Result<bool> {
    let mut text = serde_json::to_string(value)
        .map_err(|error| CliError::Message(format!("An event could not be encoded as JSON: {error}.")))?;
    text.push('\n');
    print(&text)
}
