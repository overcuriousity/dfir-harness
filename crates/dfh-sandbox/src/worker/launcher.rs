use std::io::{ErrorKind, Write};
use std::process::{ExitCode, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use super::limits::join_cgroup;
use super::{failed, grade, next_stage, nothing_applied, read_request, read_stdin, relay_report, settle, write_report};
use crate::error::{Result, SandboxError, io, sys};
use crate::protocol::{LevelRequest, WorkerReport};

const CGROUP_MISSING: &str = "cgroup limits";

/// Stays in the host's namespaces, starts the namespace stage and writes the final report.
pub(super) fn run() -> ExitCode {
    let start = Instant::now();
    let mut report = launch().unwrap_or_else(|error| failed(nothing_applied(), &error));
    report.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    write_report(&report)
}

fn launch() -> Result<WorkerReport> {
    let mut request = read_request(&read_stdin()?)?;
    if request.level == LevelRequest::Off {
        return Err(SandboxError::NotYet("a call at the level `off`"));
    }
    // Joined before anything starts, so that every stage and the program are born in the group. Without it the
    // call goes on, under rlimits, which init sets when the request it reads names no group.
    let joined = request.limits.cgroup.as_deref().map(|group| match join_cgroup(group) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("{error}");
            false
        }
    });
    if joined == Some(false) {
        request.limits.cgroup = None;
    }
    let bytes = serde_json::to_vec(&request)?;
    let launcher = std::process::id().to_string();
    let mut child =
        next_stage(&["ns", &launcher]).stdin(Stdio::piped()).spawn().map_err(io("start the namespace stage"))?;
    let pid = i32::try_from(child.id())
        .map(Pid::from_raw)
        .map_err(|_| sys("watch the namespace stage")(nix::Error::ESRCH))?;
    let deadline = Deadline::start(pid, Duration::from_secs(request.limits.timeout_s))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A stage that failed before reading its request has written a report saying why.
        match stdin.write_all(&bytes) {
            Err(error) if error.kind() != ErrorKind::BrokenPipe => {
                return Err(io("pass the request to the namespace stage")(error));
            }
            _ => {}
        }
    }
    let report = relay_report(&mut child, false)?;
    // Before the stage is reaped: until then its pid cannot belong to another process.
    let timed_out = deadline.stop();
    let status = child.wait().map_err(io("wait for the namespace stage"))?;
    let mut report = if timed_out {
        // The last report passed on is init's from just before the program started.
        WorkerReport {
            timed_out: true,
            ..report.unwrap_or_else(|| WorkerReport { applied: nothing_applied(), ..WorkerReport::default() })
        }
    } else {
        settle(report, status, "namespace stage", nothing_applied())
    };
    match joined {
        Some(true) => report.applied.cgroup = true,
        Some(false) => report.applied.missing.push(CGROUP_MISSING.into()),
        None => {}
    }
    grade(&mut report.applied);
    Ok(report)
}

/// The wall-clock timeout (D12): a thread that sends `SIGKILL` to the namespace stage when the time is up. Init
/// dies with the stage through `PR_SET_PDEATHSIG`, and the whole PID namespace with init. The launcher itself is
/// never signalled, so it still writes the report.
struct Deadline {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<bool>>,
}

impl Deadline {
    fn start(stage: Pid, after: Duration) -> Result<Self> {
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("timeout".into())
            .spawn(move || match stopped.recv_timeout(after) {
                Err(RecvTimeoutError::Timeout) => {
                    let _ = kill(stage, Signal::SIGKILL);
                    true
                }
                Ok(()) | Err(RecvTimeoutError::Disconnected) => false,
            })
            .map_err(io("start the timeout"))?;
        Ok(Self { stop: Some(stop), thread: Some(thread) })
    }

    /// Ends the wait and returns whether the timeout struck.
    fn stop(mut self) -> bool {
        self.end()
    }

    fn end(&mut self) -> bool {
        drop(self.stop.take());
        self.thread.take().is_some_and(|thread| thread.join().unwrap_or(false))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.end();
    }
}
