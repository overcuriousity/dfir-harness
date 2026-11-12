//! The worker: a launcher in the host's namespaces, a namespace stage, and an init stage that is PID 1.

mod init;
mod launcher;
mod namespaces;

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus, Stdio};

use crate::error::SandboxError;

pub const WORKER_ARG: &str = "__worker";

/// Exit status of a stage whose own setup failed, as opposed to the program's.
const SETUP_FAILED: u8 = 125;

/// The fixed requests of the namespace proof. Task 5 replaces them with the request protocol.
#[derive(Clone, Copy)]
enum Proof {
    Root,
    Pid,
}

impl Proof {
    fn parse(arg: &str) -> Option<Self> {
        match arg {
            "proof" => Some(Self::Root),
            "proof-pid" => Some(Self::Pid),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Root => "proof",
            Self::Pid => "proof-pid",
        }
    }

    fn programs(self) -> &'static [(&'static str, &'static [&'static str])] {
        match self {
            Self::Root => &[("/usr/bin/id", &[]), ("/usr/bin/ls", &["/"])],
            Self::Pid => &[("/usr/bin/cat", &["/proc/self/status"])],
        }
    }
}

/// Runs the worker; `args` are the arguments after [`WORKER_ARG`]. Must run before anything creates a thread.
pub fn worker_main(args: &[String]) -> ExitCode {
    let result = match args {
        [mode] if mode == "probe-userns" => return namespaces::probe(),
        [mode] => Proof::parse(mode).map(launcher::run),
        [stage, mode] if stage == "ns" => Proof::parse(mode).map(namespaces::run),
        [stage, mode, uid, gid] if stage == "init" => Proof::parse(mode).and_then(|proof| {
            let uid = uid.parse().ok()?;
            let gid = gid.parse().ok()?;
            Some(init::run(proof, uid, gid))
        }),
        _ => None,
    }
    .unwrap_or_else(|| Err(SandboxError::Usage(args.to_vec())));
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(SETUP_FAILED)
        }
    }
}

/// `exe __worker`, with piped stdio, in a process group of its own so that the harness can kill the whole tree.
pub fn worker_command(exe: &Path) -> Command {
    let mut command = Command::new(exe);
    command.arg(WORKER_ARG).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    command
}

/// Starts the next stage from the same binary, so that it begins with a single thread.
fn next_stage(args: &[&str]) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.arg(WORKER_ARG).args(args);
    command
}

fn exit_code(status: ExitStatus) -> ExitCode {
    match (status.code(), status.signal()) {
        (Some(code), _) => ExitCode::from(u8::try_from(code).unwrap_or(SETUP_FAILED)),
        (None, Some(signal)) => ExitCode::from(u8::try_from(128 + signal).unwrap_or(SETUP_FAILED)),
        (None, None) => ExitCode::from(SETUP_FAILED),
    }
}
