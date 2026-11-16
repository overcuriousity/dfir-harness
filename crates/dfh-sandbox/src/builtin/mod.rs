//! The built-in tools `read`, `write`, `edit` and `hash_tree`. They run in the worker after the same restrictions a
//! program gets, and print one [`BuiltinResult`] as a line of JSON on stdout.

mod detect;
mod edit;
mod hash_tree;
mod read;
mod write;

use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, io};
use crate::protocol::ToolRequest;

pub const READ_MAX_LINES: usize = 2000;
pub const READ_MAX_BYTES: usize = 50 * 1024;
pub const IMAGE_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const HEXDUMP_DEFAULT: u64 = 512;

/// The most bytes one `read` of a binary file dumps.
const HEXDUMP_MAX: u64 = 16384;

/// The answer of a built-in tool: the JSON on the worker's stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BuiltinResult {
    Text {
        content: String,
        first_line: u64,
        lines: u64,
        next_offset: Option<u64>,
    },
    /// `data` is base64.
    Image {
        mime: String,
        data: String,
        bytes: u64,
    },
    Binary {
        size: u64,
        detected: String,
        offset: u64,
        hexdump: String,
    },
    Written {
        bytes: u64,
        created: bool,
    },
    Edited {
        replacements: u32,
    },
    /// One line per regular file (`<sha256>  <size>  <path>`), link (`link  0  <path> -> <target>`), other special
    /// file such as a fifo (`special  0  <path>`), directory on another device than its root, not entered
    /// (`mount  0  <path>`), and entry that could not be read (`error  <errno name>  <path>`), sorted by path. A path
    /// (and a link target) has `\` written `\\`, each control byte or byte that is not valid UTF-8 written `\xHH`,
    /// and a `>` that follows ` -` written `\x3e`: the first ` -> ` of a link line ends its path. `files` and
    /// `bytes` count regular files only; `errors` counts the error lines; `mounts` the mount lines of directories
    /// that are not walked as a root of their own, whose contents are not hashed.
    Hashed {
        files: u64,
        bytes: u64,
        #[serde(default)]
        errors: u64,
        #[serde(default)]
        mounts: u64,
        listing: String,
    },
    Error {
        message: String,
    },
}

/// Runs a built-in tool, or returns `None` for `exec`.
pub(crate) fn run(tool: &ToolRequest) -> Option<BuiltinResult> {
    let outcome = match tool {
        ToolRequest::Read { path, offset, limit } => read::read(path, *offset, *limit),
        ToolRequest::Write { path, content } => write::write(path, content),
        ToolRequest::Edit { path, edits } => edit::edit(path, edits),
        ToolRequest::HashTree { roots } => Ok(hash_tree::hash_tree(roots)),
        ToolRequest::Exec { .. } => return None,
    };
    Some(outcome.unwrap_or_else(|message| BuiltinResult::Error { message }))
}

/// Runs a built-in tool and prints its result; `exec` prints nothing.
pub(crate) fn run_and_print(tool: &ToolRequest) -> Result<()> {
    let Some(result) = run(tool) else { return Ok(()) };
    let line = serde_json::to_string(&result)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").and_then(|()| stdout.flush()).map_err(io("write the result to stdout"))
}

/// One sentence for a failed file operation, with the kernel's reason as it words it.
fn failed(path: &Path, action: &str, error: &io::Error) -> String {
    let text = error.to_string();
    let reason = text.split(" (os error").next().unwrap_or(&text);
    format!("The file {} could not be {action}: {reason}.", path.display())
}
