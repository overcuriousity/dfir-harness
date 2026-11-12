//! The worker: a launcher in the host's namespaces, a namespace stage, and an init stage that is PID 1.
//!
//! The request travels on stdin from the launcher through the namespace stage to init. The program's output goes
//! straight to the launcher's stdout. Each stage's stderr is a pipe to its parent, and its last line is the
//! stage's [`WorkerReport`]; a parent passes the earlier lines on and writes the report again as its own last line.

mod init;
mod launcher;
mod mounts;
mod namespaces;
mod netlink;

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};

use crate::error::{Result, SandboxError, io};
use crate::protocol::{Applied, WorkerReport, WorkerRequest};

pub const WORKER_ARG: &str = "__worker";

const FULL: &str = "full";
const DEGRADED: &str = "degraded";

/// Runs the worker; `args` are the arguments after [`WORKER_ARG`]. Must run before anything creates a thread.
pub fn worker_main(args: &[String]) -> ExitCode {
    match args {
        [] => {
            close_inherited_fds();
            launcher::run()
        }
        [mode] if mode == "probe-userns" => namespaces::probe(),
        [stage, launcher] if stage == "ns" => namespaces::run(launcher),
        [stage, uid, gid] if stage == "init" => match (uid.parse(), gid.parse()) {
            (Ok(uid), Ok(gid)) => init::run(uid, gid),
            _ => usage(args),
        },
        _ => usage(args),
    }
}

fn usage(args: &[String]) -> ExitCode {
    eprintln!("{}", SandboxError::Usage(args.to_vec()));
    ExitCode::FAILURE
}

/// `exe __worker`, with piped stdio, in a process group of its own so that the harness can kill the whole tree.
pub fn worker_command(exe: &Path) -> Command {
    let mut command = Command::new(exe);
    command.arg(WORKER_ARG).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    command
}

/// Starts the next stage from the same binary, so that it begins with a single thread. It inherits stdin and
/// stdout; its stderr is piped for [`relay_report`]. No stage needs the caller's environment, and the program
/// could read init's.
fn next_stage(args: &[&str]) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.arg(WORKER_ARG).args(args).env_clear().stderr(Stdio::piped());
    command
}

/// Closes every descriptor above stderr, so that none the caller left open reaches the program; a directory
/// descriptor would reach past the mount view. Runs first in a stage, while nothing in this process owns one:
/// `close` takes the bare number, and closing a descriptor that something owned would break it.
fn close_inherited_fds() {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else { return };
    let numbers: Vec<RawFd> =
        entries.filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok()).filter(|&fd| fd > 2).collect();
    // The listing's own descriptor is among the numbers and already closed: `close` answers EBADF for it.
    for fd in numbers {
        let _ = nix::unistd::close(fd);
    }
}

fn read_request(bytes: &[u8]) -> Result<WorkerRequest> {
    Ok(serde_json::from_slice(bytes)?)
}

fn read_stdin() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).map_err(io("read the request from stdin"))?;
    Ok(bytes)
}

/// Writes the report as the last line of stderr. Exit status 0 says that a report was written.
fn write_report(report: &WorkerReport) -> ExitCode {
    let Ok(line) = serde_json::to_string(report) else { return ExitCode::FAILURE };
    let mut stderr = io::stderr().lock();
    match writeln!(stderr, "{line}") {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Reads the child's stderr to its end, passes every line but the last on to this stage's stderr, and returns
/// the report on the last line, or `None` when there is none.
fn relay_report(child: &mut Child) -> Result<Option<WorkerReport>> {
    let mut text = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_end(&mut text).map_err(io("read the report of the next stage"))?;
    }
    let body = text.strip_suffix(b"\n").unwrap_or(&text);
    let split = body.iter().rposition(|&byte| byte == b'\n').map_or(0, |newline| newline + 1);
    let (earlier, last) = body.split_at(split);
    let report = serde_json::from_slice(last).ok();
    // Diagnostics only: a stderr that cannot be written loses nothing the harness needs.
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(earlier);
    if report.is_none() && !last.is_empty() {
        let _ = stderr.write_all(last).and_then(|()| stderr.write_all(b"\n"));
    }
    Ok(report)
}

/// The report of a call whose sandbox could not be set up.
fn failed(applied: Applied, error: &SandboxError) -> WorkerReport {
    WorkerReport { applied, error: Some(error.to_string()), ..WorkerReport::default() }
}

fn nothing_applied() -> Applied {
    Applied { level: DEGRADED.into(), ..Applied::default() }
}
