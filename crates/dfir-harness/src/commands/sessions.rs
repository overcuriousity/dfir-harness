//! `sessions`: the sessions of the working directory, newest first.

use std::path::Path;

use chrono::{DateTime, Local};
use dfh_session::list_sessions;

use super::{Context, print};
use crate::error::{CliError, Result};
use crate::term;

const PROMPT_WIDTH: usize = 60;

pub fn run(context: &Context) -> Result<i32> {
    let workdir = std::env::current_dir()
        .and_then(|dir| dir.canonicalize())
        .map_err(|source| CliError::Io { path: ".".into(), source })?;
    print(&listing(&context.config.sessions_root, &workdir)?)?;
    Ok(0)
}

/// One line per session of `workdir` (canonical): the first eight characters of its id, when it was created in
/// local time, its number of entries and the start of its first prompt; for a session whose log cannot be read,
/// `?` entries and why.
pub fn listing(sessions_root: &Path, workdir: &Path) -> Result<String> {
    let sessions = list_sessions(sessions_root, Some(workdir))?;
    if sessions.is_empty() {
        return Ok("No sessions for this directory.\n".into());
    }
    let mut out = format!("{:<8}  {:<16}  {:>7}  FIRST PROMPT\n", "ID", "CREATED", "ENTRIES");
    for session in sessions {
        let id: String = session.id.chars().take(8).collect();
        let created = DateTime::parse_from_rfc3339(&session.created_utc)
            .map(|time| time.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|_| term::line(&session.created_utc));
        let line = match &session.unreadable {
            Some(why) => format!("{id:<8}  {created:<16}  {:>7}  unreadable: {}", "?", term::line(why)),
            None => {
                let prompt = clip(&term::line(session.first_prompt.as_deref().unwrap_or("")));
                format!("{id:<8}  {created:<16}  {:>7}  {prompt}", session.entries)
            }
        };
        out.push_str(line.trim_end());
        out.push('\n');
    }
    Ok(out)
}

fn clip(text: &str) -> String {
    if text.chars().count() <= PROMPT_WIDTH {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(PROMPT_WIDTH - 1).collect();
    clipped.push('…');
    clipped
}
