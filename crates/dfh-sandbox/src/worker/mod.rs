//! The worker: a launcher in the host's namespaces, a namespace stage, and an init stage that is PID 1.
//!
//! The request travels on stdin from the launcher through the namespace stage to init. The program's output goes
//! straight to the launcher's stdout. Each stage's stderr is a pipe to its parent, and its last line is the
//! stage's [`WorkerReport`]. A stage passes every line on as it arrives, reports included, so that the launcher
//! still has init's report from just before the program started when it has to kill the namespace stage; the
//! launcher keeps the reports back and writes one of its own as the last line.
//!
//! When the kernel refuses a namespace step before anything ran, the launcher starts the flat stage instead: the
//! same restrictions without namespaces, at the degraded level. The level `off` runs in the flat stage too, with
//! no restriction but the clean environment and the timeout.

mod flat;
mod init;
mod landlock;
mod launcher;
mod limits;
mod mounts;
mod namespaces;
mod netlink;
mod probe;
mod relay;
mod seccomp;

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};

use crate::error::{Result, SandboxError, io};
use crate::protocol::{Applied, WorkerReport, WorkerRequest};

pub const WORKER_ARG: &str = "__worker";

const FULL: &str = "full";
const DEGRADED: &str = "degraded";
const OFF: &str = "off";
/// The home and the temporary directory of a flat call, inside the private directory the launcher makes for it.
const PRIVATE_DIRS: [&str; 2] = ["home", "tmp"];
/// The missing phrase when the kernel refuses to create a user namespace.
const USERNS_MISSING: &str = "user namespace";
/// The missing phrase when it creates one but gives it no capabilities: Ubuntu's AppArmor restriction.
const USERNS_APPARMOR: &str = "user namespace (AppArmor: sysctl kernel.apparmor_restrict_unprivileged_userns)";

/// Runs the worker; `args` are the arguments after [`WORKER_ARG`].
///
/// The caller calls it first thing in `main`, under two invariants: the process is still single-threaded, since
/// the kernel creates a user namespace only for one (no logger, runtime or thread before it), and it has opened no
/// descriptor, since the launcher closes every descriptor above 2 as one it inherited.
pub fn worker_main(args: &[String]) -> ExitCode {
    match args {
        [] => {
            close_inherited_fds();
            launcher::run()
        }
        [mode] if mode == "probe-userns" => namespaces::probe(),
        [mode] if mode == "probe" => probe::run(),
        [stage, launcher] if stage == "ns" => namespaces::run(launcher),
        [stage, launcher, private] if stage == "flat" => flat::run(launcher, Path::new(private)),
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

/// `exe __worker probe`: runs one call at the level `auto` and prints the [`Applied`] of its report as one line of
/// JSON on stdout. Its stdin may carry the [`crate::FsView`] of the session as JSON, so that the layers that view
/// needs are named too; at the end of file without one (as with `output()`), the probe uses a view of its own.
pub fn probe_command(exe: &Path) -> Command {
    let mut command = Command::new(exe);
    command.args([WORKER_ARG, "probe"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

/// Starts the next stage from the same binary, so that it begins with a single thread. It inherits stdin and
/// stdout; its stderr is piped for [`relay_report`]. No stage needs the caller's environment, and the program
/// could read init's.
fn next_stage(args: &[&str]) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.arg(WORKER_ARG).args(args).env_clear().stderr(Stdio::piped());
    #[cfg(debug_assertions)]
    for name in [TEST_INIT_PAUSE, TEST_DENY] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// Debug builds only: the layers, comma separated (`userns`, `landlock`, `seccomp`), that the worker treats as
/// unavailable, so that the degraded paths can be tested on a kernel that has everything. The stages pass it on
/// from their own environment, which the launcher's starts; a program inside cannot set it.
#[cfg(debug_assertions)]
const TEST_DENY: &str = "DFH_TEST_DENY";

/// Whether [`TEST_DENY`] names `layer`; always false in a release build.
fn test_denied(layer: &str) -> bool {
    #[cfg(debug_assertions)]
    if let Ok(layers) = std::env::var(TEST_DENY) {
        return layers.split(',').any(|named| named.trim() == layer);
    }
    let _ = layer;
    false
}

/// Debug builds only: how long init waits before it asks to end with the namespace stage, so that a test can
/// kill the stage inside that window.
#[cfg(debug_assertions)]
const TEST_INIT_PAUSE: &str = "DFH_TEST_INIT_PAUSE_MS";

/// Waits for [`TEST_INIT_PAUSE`]; does nothing in a release build.
fn test_init_pause() {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var(TEST_INIT_PAUSE).ok().and_then(|ms| ms.parse().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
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

/// Reads the child's stderr to its end, passes each line on to this stage's stderr as it arrives, and returns the
/// last report among them, or `None` when there is none. With `pass_reports` false, report lines are kept back.
fn relay_report(child: &mut Child, pass_reports: bool) -> Result<Option<WorkerReport>> {
    let Some(stderr) = child.stderr.take() else { return Ok(None) };
    let mut reader = BufReader::new(stderr);
    let mut latest = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line).map_err(io("read the report of the next stage"))? == 0 {
            return Ok(latest);
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        let report = serde_json::from_slice::<WorkerReport>(text).ok();
        if pass_reports || report.is_none() {
            // Diagnostics only: a stderr that cannot be written loses nothing the harness needs.
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(text).and_then(|()| stderr.write_all(b"\n"));
        }
        latest = report.or(latest);
    }
}

/// The report of a stage that ended with `status`, from the last report it passed on. A stage that did not exit 0
/// ended before writing its own, so the last one is from earlier (init's, from before the program started), and
/// its error says what happened.
fn settle(report: Option<WorkerReport>, status: ExitStatus, stage: &'static str, fallback: Applied) -> WorkerReport {
    let ended = SandboxError::NoReport { stage, status };
    match report {
        Some(report) if status.success() => report,
        Some(mut report) => {
            report.error.get_or_insert_with(|| ended.to_string());
            report
        }
        None => failed(fallback, &ended),
    }
}

/// "full" only with every layer applied and nothing missing: a stage's fallback report, for a call that ended
/// before init said what it applied, names nothing missing and must not read as full.
fn grade(applied: &mut Applied) {
    let namespaces = applied.userns && applied.mountns && applied.pidns && applied.netns && applied.ipcns;
    let layers = namespaces && applied.utsns && applied.landlock_abi.is_some() && applied.seccomp && applied.rlimits;
    applied.level = if layers && applied.missing.is_empty() { FULL } else { DEGRADED }.into();
}

/// The report of a call whose sandbox could not be set up. A refused namespace step reports nothing applied and
/// its phrase as the only thing missing, which is what the launcher falls back on.
fn failed(applied: Applied, error: &SandboxError) -> WorkerReport {
    let applied = match error {
        SandboxError::NamespaceRefused { phrase, .. } => {
            Applied { missing: vec![(*phrase).into()], ..nothing_applied() }
        }
        _ => applied,
    };
    WorkerReport { applied, error: Some(error.to_string()), ..WorkerReport::default() }
}

fn nothing_applied() -> Applied {
    Applied { level: DEGRADED.into(), ..Applied::default() }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn graded(mut applied: Applied) -> String {
        grade(&mut applied);
        applied.level
    }

    #[test]
    fn a_report_with_nothing_applied_is_never_graded_full() {
        assert_eq!(graded(nothing_applied()), DEGRADED);
        assert_eq!(graded(init::namespaced()), DEGRADED);
    }

    #[test]
    fn every_layer_applied_and_nothing_missing_is_full() {
        let all = Applied { landlock_abi: Some(7), seccomp: true, rlimits: true, ..init::namespaced() };
        assert_eq!(graded(all.clone()), FULL);
        assert_eq!(graded(Applied { missing: vec!["cgroup limits".into()], ..all.clone() }), DEGRADED);
        assert_eq!(graded(Applied { seccomp: false, ..all }), DEGRADED);
    }
}
