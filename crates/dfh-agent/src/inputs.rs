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
    /// `listing`, `files` and `bytes` are `None` when the hash did not complete.
    listing: Option<BlobRef>,
    files: Option<u64>,
    bytes: Option<u64>,
    /// `None` at the start, and at the close when the start could not be hashed.
    matches: Option<bool>,
    changed: Vec<String>,
    /// Why the hash did not complete; `None` when it did.
    error: Option<String>,
}

/// Hashes the inputs and writes the `start` entry; returns the listing for the comparison at close, or `None` when
/// the hash failed (the entry and a warning say why). `warn` is called after the entry is durable. A log that
/// cannot be written is an error.
pub(crate) async fn at_start(
    runner: &ToolRunner,
    session: &SharedSession,
    cancel: &CancellationToken,
    warn: &(dyn Fn(String) + Sync),
) -> Result<Option<Vec<u8>>> {
    let listing = record("start", runner, session, None, cancel, warn).await?;
    // Whether or not the hash worked: without a sandbox nothing else detects a change.
    if let Some(message) = only_detection(&runner.expected().level) {
        warn(message.into());
    }
    Ok(listing)
}

/// The start warning for a session whose calls run without a sandbox.
fn only_detection(level: &str) -> Option<&'static str> {
    (level == "off").then_some("The sandbox is off, so hashing the inputs is the only way to detect that they changed.")
}

/// Hashes the inputs again and writes the `close` entry, comparing with the listing of the start.
pub(crate) async fn at_close(
    runner: &ToolRunner,
    session: &SharedSession,
    start: Option<&[u8]>,
    warn: &(dyn Fn(String) + Sync),
) -> Result<()> {
    // Not cancellable: a close must not leave the session unhashed because the last run was aborted.
    record("close", runner, session, start, &CancellationToken::new(), warn).await.map(drop)
}

async fn record(
    phase: &'static str,
    runner: &ToolRunner,
    session: &SharedSession,
    start: Option<&[u8]>,
    cancel: &CancellationToken,
    warn: &(dyn Fn(String) + Sync),
) -> Result<Option<Vec<u8>>> {
    let hashed = match runner.hash_inputs(cancel).await {
        Ok(hashed) => hashed,
        Err(error) => {
            // Without the entry the log could not tell a hash that failed from one that was never asked for.
            let error = error.to_string();
            let entry = InputsEntry {
                phase,
                listing: None,
                files: None,
                bytes: None,
                matches: None,
                changed: Vec::new(),
                error: Some(error.clone()),
            };
            write(session, None, entry).await?;
            warn(error);
            return Ok(None);
        }
    };
    let (matches, changed) = match start {
        Some(start) => {
            let changed = changed_paths(start, &hashed.listing);
            (Some(start == hashed.listing.as_slice()), changed)
        }
        None => (None, Vec::new()),
    };
    let InputsHashed { files, bytes, listing, errors, mounts, sandbox_change } = hashed;
    let total = changed.len();
    let changed = changed.into_iter().take(CHANGED_MAX).collect();
    let entry =
        InputsEntry { phase, listing: None, files: Some(files), bytes: Some(bytes), matches, changed, error: None };
    write(session, Some(listing.clone()), entry).await?;
    if let Some((expected, applied)) = sandbox_change {
        warn(format!(
            "The hash of the inputs ran with the sandbox {applied}, not {expected} as the startup probe found."
        ));
    }
    if errors > 0 {
        warn(unreadable(errors, phase));
    }
    if mounts > 0 {
        warn(not_entered(mounts, phase));
    }
    if matches == Some(false) {
        warn(changed_message(total));
    }
    Ok(Some(listing))
}

fn unreadable(errors: u64, phase: &str) -> String {
    let noun = if errors == 1 { "entry" } else { "entries" };
    format!("{errors} {noun} under the read-only inputs could not be read at the {phase}; the listing names them.")
}

fn not_entered(mounts: u64, phase: &str) -> String {
    if mounts == 1 {
        format!(
            "1 mount point under the read-only inputs was not entered at the {phase}, so nothing below it is hashed; \
             pass it as its own --ro path."
        )
    } else {
        format!(
            "{mounts} mount points under the read-only inputs were not entered at the {phase}, so nothing below them \
             is hashed; pass each as its own --ro path."
        )
    }
}

fn changed_message(total: usize) -> String {
    let noun = if total == 1 { "path" } else { "paths" };
    format!("{total} {noun} under the read-only inputs changed since the session began.")
}

/// Stores `listing` as the entry's blob, when there is one, and appends the entry.
async fn write(session: &SharedSession, listing: Option<Vec<u8>>, mut entry: InputsEntry) -> Result<()> {
    let session = session.clone();
    tokio::task::spawn_blocking(move || {
        let mut session = session.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(listing) = listing {
            entry.listing = Some(session.put_blob(&listing)?);
        }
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

/// The lines of a listing as (path, whole line), in order. A path of a link line ends before the first ` -> `:
/// the worker writes no path that holds one (I4).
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
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn changed(start: &str, close: &str) -> Vec<String> {
        changed_paths(start.as_bytes(), close.as_bytes())
    }

    #[tokio::test]
    async fn an_entry_that_cannot_be_stored_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        let session = dfh_session::Session::create(root.path(), root.path(), serde_json::json!({})).unwrap();
        std::fs::remove_dir_all(session.blobs_dir()).unwrap();
        let session: SharedSession = std::sync::Arc::new(std::sync::Mutex::new(session));
        let entry = InputsEntry {
            phase: "start",
            listing: None,
            files: Some(0),
            bytes: Some(0),
            matches: None,
            changed: vec![],
            error: None,
        };
        let stored = write(&session, Some(Vec::new()), entry).await;
        assert!(matches!(stored, Err(AgentError::Session(_))), "{stored:?}");
    }

    #[test]
    fn only_a_session_without_a_sandbox_is_told_that_hashing_is_the_only_detection() {
        // `at_start` asks this whether or not its hash worked.
        assert!(only_detection("off").is_some());
        assert!(only_detection("full").is_none());
        assert!(only_detection("degraded").is_none());
    }

    #[test]
    fn the_warnings_count_what_they_name() {
        assert_eq!(changed_message(1), "1 path under the read-only inputs changed since the session began.");
        assert_eq!(changed_message(26), "26 paths under the read-only inputs changed since the session began.");
        assert_eq!(
            unreadable(2, "close"),
            "2 entries under the read-only inputs could not be read at the close; the listing names them."
        );
        assert_eq!(
            not_entered(3, "start"),
            "3 mount points under the read-only inputs were not entered at the start, so nothing below them is \
             hashed; pass each as its own --ro path."
        );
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
    fn a_link_whose_name_holds_an_arrow_is_named_by_its_whole_path() {
        let (start, close) = ("link  0  /a -\\x3e b -> c\n", "link  0  /a -\\x3e b -> d -\\x3e e\n");
        assert_eq!(changed(start, close), ["/a -\\x3e b"]);
    }

    #[test]
    fn identical_listings_change_nothing() {
        assert!(changed("h  1  /a\n", "h  1  /a\n").is_empty());
    }
}
