use std::io::{ErrorKind, Write};
use std::process::{ExitCode, Stdio};
use std::time::Instant;

use super::{failed, next_stage, nothing_applied, read_request, read_stdin, relay_report, write_report};
use crate::error::{Result, SandboxError, io};
use crate::protocol::{LevelRequest, WorkerReport};

/// Stays in the host's namespaces, starts the namespace stage and writes the final report.
pub(super) fn run() -> ExitCode {
    let start = Instant::now();
    let mut report = launch().unwrap_or_else(|error| failed(nothing_applied(), &error));
    report.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    write_report(&report)
}

fn launch() -> Result<WorkerReport> {
    let bytes = read_stdin()?;
    let request = read_request(&bytes)?;
    if request.level == LevelRequest::Off {
        return Err(SandboxError::NotYet("a call at the level `off`"));
    }
    let launcher = std::process::id().to_string();
    let mut child =
        next_stage(&["ns", &launcher]).stdin(Stdio::piped()).spawn().map_err(io("start the namespace stage"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A stage that failed before reading its request has written a report saying why.
        match stdin.write_all(&bytes) {
            Err(error) if error.kind() != ErrorKind::BrokenPipe => {
                return Err(io("pass the request to the namespace stage")(error));
            }
            _ => {}
        }
    }
    let report = relay_report(&mut child)?;
    let status = child.wait().map_err(io("wait for the namespace stage"))?;
    report.ok_or(SandboxError::NoReport { stage: "namespace stage", status })
}
