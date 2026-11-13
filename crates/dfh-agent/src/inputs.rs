//! The `inputs` entries: the `--ro` paths listed and hashed at the start of a session and again at its close
//! (spec 8.5). The hashing runs in a worker (D18, [`ToolRunner::hash_inputs`]); this module keeps its results.

use std::collections::HashSet;
use std::path::Path;
use std::sync::PoisonError;

use dfh_session::{BlobRef, EntryType};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::error::{AgentError, Result};
use crate::runner::{InputsHashed, SharedSession, ToolRunner};

/// The most paths an entry names as changed.
const CHANGED_MAX: usize = 20;

/// The payload of an `inputs` entry (I3).
#[derive(Debug, Serialize)]
struct InputsEntry {
    phase: &'static str,
    listing: BlobRef,
    files: u64,
    bytes: u64,
    /// `None` at the start, and at the close when the start could not be hashed.
    matches: Option<bool>,
    changed: Vec<String>,
}

/// Hashes the inputs and writes the `start` entry; returns the listing for the comparison at close, or `None` when
/// the hash failed (a warning says why). `warn` is called after the entry, if any, is durable.
pub(crate) async fn at_start(
    runner: &ToolRunner,
    session: &SharedSession,
    warn: &(dyn Fn(String) + Sync),
) -> Option<Vec<u8>> {
    let listing = record("start", runner, session, None, warn).await;
    if listing.is_some() && runner.expected().level == "off" {
        warn("The sandbox is off, so hashing the inputs is the only way to detect that they changed.".into());
    }
    listing
}

/// Hashes the inputs again and writes the `close` entry, comparing with the listing of the start.
pub(crate) async fn at_close(
    runner: &ToolRunner,
    session: &SharedSession,
    start: Option<&[u8]>,
    warn: &(dyn Fn(String) + Sync),
) {
    record("close", runner, session, start, warn).await;
}

async fn record(
    phase: &'static str,
    runner: &ToolRunner,
    session: &SharedSession,
    start: Option<&[u8]>,
    warn: &(dyn Fn(String) + Sync),
) -> Option<Vec<u8>> {
    // Not cancellable: a close must not leave the session unhashed because the last run was aborted.
    let hashed = match runner.hash_inputs(&CancellationToken::new()).await {
        Ok(hashed) => hashed,
        Err(error) => {
            warn(format!("{error} No `inputs` entry was written for the {phase}."));
            return None;
        }
    };
    let (matches, changed) = match start {
        Some(start) => {
            let changed = changed_paths(start, &hashed.listing);
            (Some(start == hashed.listing.as_slice()), changed)
        }
        None => (None, Vec::new()),
    };
    let InputsHashed { files, bytes, listing } = hashed;
    let total = changed.len();
    let entry_changed = changed.into_iter().take(CHANGED_MAX).collect();
    match write(session, phase, &listing, files, bytes, matches, entry_changed).await {
        Ok(()) => {
            if matches == Some(false) {
                let noun = if total == 1 { "path" } else { "paths" };
                warn(format!("{total} {noun} under the read-only inputs changed since the session began."));
            }
            Some(listing)
        }
        Err(error) => {
            warn(error.to_string());
            None
        }
    }
}

async fn write(
    session: &SharedSession,
    phase: &'static str,
    listing: &[u8],
    files: u64,
    bytes: u64,
    matches: Option<bool>,
    changed: Vec<String>,
) -> Result<()> {
    let (session, listing) = (session.clone(), listing.to_vec());
    tokio::task::spawn_blocking(move || {
        let mut session = session.lock().unwrap_or_else(PoisonError::into_inner);
        let listing = session.put_blob(&listing)?;
        let entry = InputsEntry { phase, listing, files, bytes, matches, changed };
        session.append(EntryType::Inputs, serde_json::to_value(&entry)?)?;
        Ok::<_, AgentError>(())
    })
    .await
    .map_err(AgentError::LogTask)?
}

/// The paths whose line differs between the two listings, or that only one has, in listing order, as written in
/// the listing (escaped).
fn changed_paths(start: &[u8], close: &[u8]) -> Vec<String> {
    let (start, close) = (entries(start), entries(close));
    let (in_start, in_close): (HashSet<&str>, HashSet<&str>) =
        (start.iter().map(|(path, _)| path.as_str()).collect(), close.iter().map(|(path, _)| path.as_str()).collect());
    let mut changed = Vec::new();
    let (mut i, mut j) = (0, 0);
    // Both are sorted alike, so the paths they share come in the same order: a path of one that the other lacks
    // is emitted where it stands.
    while i < start.len() || j < close.len() {
        match (start.get(i), close.get(j)) {
            (Some((a, line_a)), Some((b, line_b))) if a == b => {
                if line_a != line_b {
                    changed.push(a.clone());
                }
                i += 1;
                j += 1;
            }
            (Some((a, _)), Some((b, _))) => {
                // A path the other listing has comes in its turn; of two that it lacks, the worker's order
                // (by path components) decides.
                let start_first = if in_close.contains(a.as_str()) {
                    false
                } else if in_start.contains(b.as_str()) {
                    true
                } else {
                    Path::new(a) < Path::new(b)
                };
                if start_first {
                    changed.push(a.clone());
                    i += 1;
                } else {
                    changed.push(b.clone());
                    j += 1;
                }
            }
            (Some((a, _)), None) => {
                changed.push(a.clone());
                i += 1;
            }
            (None, Some((b, _))) => {
                changed.push(b.clone());
                j += 1;
            }
            (None, None) => break,
        }
    }
    changed
}

/// The lines of a listing as (path, whole line), in order. A path of a link line ends before ` -> `.
fn entries(listing: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(listing);
    text.lines()
        .map(|line| {
            let mut fields = line.splitn(3, "  ");
            let (kind, _, rest) = (fields.next().unwrap_or(""), fields.next(), fields.next().unwrap_or(""));
            let path = if kind == "link" { rest.split(" -> ").next().unwrap_or(rest) } else { rest };
            (path.to_owned(), line.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(start: &str, close: &str) -> Vec<String> {
        changed_paths(start.as_bytes(), close.as_bytes())
    }

    #[test]
    fn a_differing_line_names_its_path() {
        assert_eq!(changed("h1  1  /a\nh2  2  /b\n", "h1  1  /a\nh9  2  /b\n"), ["/b"]);
    }

    #[test]
    fn a_path_in_one_listing_only_is_named_where_it_stands() {
        assert_eq!(
            changed("h  1  /a\nh  1  /c\nh  1  /e\n", "h  1  /b\nh  1  /c\nh  1  /d\n"),
            ["/a", "/b", "/d", "/e"]
        );
    }

    #[test]
    fn a_link_is_named_by_its_path_without_its_target() {
        assert_eq!(changed("link  0  /l -> /x\n", "link  0  /l -> /y\n"), ["/l"]);
    }

    #[test]
    fn identical_listings_change_nothing() {
        assert!(changed("h  1  /a\n", "h  1  /a\n").is_empty());
    }
}
