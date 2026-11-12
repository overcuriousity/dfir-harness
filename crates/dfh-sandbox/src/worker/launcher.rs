use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Child, ExitCode, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::sys::prctl::{set_child_subreaper, set_dumpable};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, getpgrp};

use super::limits::join_cgroup;
use super::{
    OFF, PRIVATE_DIRS, USERNS_APPARMOR, USERNS_MISSING, failed, grade, next_stage, nothing_applied, read_request,
    read_stdin, relay_report, settle, write_report,
};
use crate::error::{Result, SandboxError, io, sys};
use crate::protocol::{Applied, LevelRequest, WorkerReport, WorkerRequest};

const CGROUP_MISSING: &str = "cgroup limits";
/// Where a call without the namespaces' fresh `/tmp` gets its private directory.
const HOME_PARENT: &str = "/tmp";
/// How long the launcher keeps killing what is left of a flat call before it reports all the same; a process in
/// uninterruptible sleep dies only when it wakes.
const SWEEP_LIMIT: Duration = Duration::from_secs(5);

/// Stays in the host's namespaces, starts the namespace stage, or the flat stage in its place, and writes the
/// final report.
pub(super) fn run() -> ExitCode {
    let start = Instant::now();
    let mut report = launch(start).unwrap_or_else(|error| failed(nothing_applied(), &error));
    report.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    write_report(&report)
}

fn launch(start: Instant) -> Result<WorkerReport> {
    let mut request = read_request(&read_stdin()?)?;
    // This process keeps the harness's environment; not dumpable, a program of the same user cannot read it
    // through /proc. Each stage is dumpable again after its exec.
    set_dumpable(false).map_err(sys("hide the launcher from the program"))?;
    // A flat call's orphans come to the launcher instead of the host's init, so that it can find and kill them.
    set_child_subreaper(true).map_err(sys("adopt the call's orphaned processes"))?;
    let deadline = start + Duration::from_secs(request.limits.timeout_s);
    if request.level == LevelRequest::Off {
        // Nothing restricts a call at the level `off`, not its call group either.
        request.limits.cgroup = None;
        return flat(&request, deadline);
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
    let mut report = match namespaced(&request, deadline)? {
        Attempt::Ran(report) => report,
        Attempt::Refused(phrase) => {
            let mut report = flat(&request, deadline)?;
            report.applied.missing.insert(0, phrase);
            report
        }
    };
    match joined {
        Some(true) => report.applied.cgroup = true,
        Some(false) => report.applied.missing.push(CGROUP_MISSING.into()),
        None => {}
    }
    grade(&mut report.applied);
    Ok(report)
}

enum Attempt {
    Ran(WorkerReport),
    /// The kernel refused a namespace step before any program ran; the phrase says which.
    Refused(String),
}

/// Runs the call in the namespace stage, or learns that the kernel refuses its namespaces.
fn namespaced(request: &WorkerRequest, deadline: Instant) -> Result<Attempt> {
    let bytes = serde_json::to_vec(request)?;
    let launcher = std::process::id().to_string();
    let mut child =
        next_stage(&["ns", &launcher]).stdin(Stdio::piped()).spawn().map_err(io("start the namespace stage"))?;
    let stage = child_pid(&child, "watch the namespace stage")?;
    // Init dies with the stage through `PR_SET_PDEATHSIG`, and the whole PID namespace with init.
    let timeout = Deadline::start(left(deadline), move || {
        let _ = kill(stage, Signal::SIGKILL);
    })?;
    pass_request(&mut child, &bytes, "namespace stage")?;
    let report = relay_report(&mut child, false)?;
    // Before the stage is reaped: until then its pid cannot belong to another process.
    let timed_out = timeout.stop();
    let status = child.wait().map_err(io("wait for the namespace stage"))?;
    if timed_out {
        // The last report passed on is init's from just before the program started.
        return Ok(Attempt::Ran(WorkerReport {
            timed_out: true,
            ..report.unwrap_or_else(unreported(nothing_applied()))
        }));
    }
    let report = settle(report, status, "namespace stage", nothing_applied());
    Ok(match refused_phrase(&report) {
        Some(phrase) => {
            eprintln!("{}", report.error.as_deref().unwrap_or_default());
            Attempt::Refused(phrase)
        }
        None => Attempt::Ran(report),
    })
}

/// The phrase of a report that says a namespace step was refused before any program ran: nothing applied, no
/// exit, and one of the two user namespace phrases as the only thing missing.
fn refused_phrase(report: &WorkerReport) -> Option<String> {
    let nothing_ran = report.exit.is_none() && report.signal.is_none() && !report.timed_out && report.error.is_some();
    match report.applied.missing.as_slice() {
        [phrase]
            if nothing_ran && !report.applied.userns && (phrase == USERNS_MISSING || phrase == USERNS_APPARMOR) =>
        {
            Some(phrase.clone())
        }
        _ => None,
    }
}

/// Runs the call in the flat stage, then kills whatever of it is left, so that it ends with the program as a call
/// in a PID namespace does, and removes its private directory.
///
/// Without a cgroup this cannot catch everything: the harness's abort kills the worker's process group and the
/// launcher with it, before the launcher can look. A process that has called `setsid` is in a group of its own,
/// and once its parent is gone it is the launcher's to adopt; with the launcher killed it goes to the host's init
/// and runs on. A call group, whose `cgroup.kill` the harness uses, has no such gap.
fn flat(request: &WorkerRequest, deadline: Instant) -> Result<WorkerReport> {
    let bytes = serde_json::to_vec(request)?;
    let private = Private::create()?;
    let leftovers = Leftovers::of_this_launcher();
    let mut child = next_stage(&["flat", &leftovers.launcher.to_string(), &private.0.to_string_lossy()])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(io("start the flat stage"))?;
    let stage = child_pid(&child, "watch the flat stage")?;
    let timeout = Deadline::start(left(deadline), move || {
        // The stage is not reaped while the deadline runs, so its pid is still its own.
        let _ = kill(stage, Signal::SIGKILL);
        leftovers.kill();
    })?;
    pass_request(&mut child, &bytes, "flat stage")?;
    let report = relay_report(&mut child, false);
    let timed_out = timeout.stop();
    let status = child.wait().map_err(io("wait for the flat stage"));
    leftovers.kill();
    reap_orphans();
    drop(private);
    let (report, status) = (report?, status?);
    let fallback = if request.level == LevelRequest::Off {
        Applied { level: OFF.into(), ..Applied::default() }
    } else {
        nothing_applied()
    };
    if timed_out {
        return Ok(WorkerReport { timed_out: true, ..report.unwrap_or_else(unreported(fallback)) });
    }
    Ok(settle(report, status, "flat stage", fallback))
}

fn unreported(applied: Applied) -> impl FnOnce() -> WorkerReport {
    move || WorkerReport { applied, ..WorkerReport::default() }
}

fn child_pid(child: &Child, step: &str) -> Result<Pid> {
    i32::try_from(child.id()).map(Pid::from_raw).map_err(|_| sys(step)(nix::Error::ESRCH))
}

fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn pass_request(child: &mut Child, bytes: &[u8], stage: &str) -> Result<()> {
    if let Some(mut stdin) = child.stdin.take() {
        // A stage that failed before reading its request has written a report saying why.
        match stdin.write_all(bytes) {
            Err(error) if error.kind() != ErrorKind::BrokenPipe => {
                return Err(io(format!("pass the request to the {stage}"))(error));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The processes of a flat call besides the launcher: those in its process group, when it leads one (as
/// `worker_command` starts it), and those whose parent it is, its orphans among them.
#[derive(Clone, Copy)]
struct Leftovers {
    launcher: Pid,
    group: bool,
}

impl Leftovers {
    fn of_this_launcher() -> Self {
        let launcher = Pid::this();
        Self { launcher, group: getpgrp() == launcher }
    }

    /// Sends `SIGKILL` to each until none is left, looking again after each round, since one may have forked or
    /// been adopted meanwhile. Never signals the launcher itself, which still has to write the report.
    fn kill(self) {
        let until = Instant::now() + SWEEP_LIMIT;
        loop {
            let left = self.find();
            if left.is_empty() || Instant::now() >= until {
                return;
            }
            for pid in left {
                let _ = kill(pid, Signal::SIGKILL);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Zombies are left out: they are dead already and are reaped later.
    fn find(self) -> Vec<Pid> {
        let Ok(entries) = fs::read_dir("/proc") else { return vec![] };
        entries
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .map(Pid::from_raw)
            .filter(|&pid| pid != self.launcher)
            .filter(|&pid| {
                stat(pid).is_some_and(|(state, parent, group)| {
                    state != 'Z' && state != 'X' && (parent == self.launcher || (self.group && group == self.launcher))
                })
            })
            .collect()
    }
}

/// State, parent and process group from `/proc/<pid>/stat`; the command name before them may hold anything.
fn stat(pid: Pid) -> Option<(char, Pid, Pid)> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = text.rsplit_once(") ")?;
    let mut fields = rest.split(' ');
    let state = fields.next()?.chars().next()?;
    let parent = Pid::from_raw(fields.next()?.parse().ok()?);
    let group = Pid::from_raw(fields.next()?.parse().ok()?);
    Some((state, parent, group))
}

/// Reaps the adopted orphans that were killed.
fn reap_orphans() {
    while let Ok(status) = waitpid(None::<Pid>, Some(WaitPidFlag::WNOHANG)) {
        if status == WaitStatus::StillAlive {
            return;
        }
    }
}

/// The private directory of a flat call, under the host's `/tmp`, which the call itself may not use: it holds the
/// call's home directory and its temporary directory ([`PRIVATE_DIRS`]). Removed when dropped, after the call's
/// last process is gone.
struct Private(PathBuf);

impl Private {
    fn create() -> Result<Self> {
        // Its real path: the flat stage's Landlock rule for it refuses a link on the way.
        let parent = fs::canonicalize(HOME_PARENT).map_err(SandboxError::Home)?;
        let mut error = io::Error::from(ErrorKind::AlreadyExists);
        for attempt in 0..16 {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.subsec_nanos());
            let path = parent.join(format!("dfh-home-{}-{attempt}-{nanos:x}", std::process::id()));
            // `create` makes a directory or fails, and follows no link at the path: one planted there is refused.
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let private = Self(path);
                    for dir in PRIVATE_DIRS {
                        DirBuilder::new().mode(0o700).create(private.0.join(dir)).map_err(SandboxError::Home)?;
                    }
                    return Ok(private);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => error = e,
                Err(e) => return Err(SandboxError::Home(e)),
            }
        }
        Err(SandboxError::Home(error))
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        // Does not follow links that the program left inside.
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The wall-clock timeout (D12): a thread that runs `on_timeout` when the time is up. The launcher itself is never
/// signalled, so it still writes the report.
struct Deadline {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<bool>>,
}

impl Deadline {
    fn start(after: Duration, on_timeout: impl FnOnce() + Send + 'static) -> Result<Self> {
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("timeout".into())
            .spawn(move || match stopped.recv_timeout(after) {
                Err(RecvTimeoutError::Timeout) => {
                    on_timeout();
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn refused(phrase: &str) -> WorkerReport {
        WorkerReport {
            applied: Applied { missing: vec![phrase.into()], ..nothing_applied() },
            error: Some("The sandbox could not create the namespaces (EPERM: Operation not permitted).".into()),
            ..WorkerReport::default()
        }
    }

    #[test]
    fn a_refused_namespace_step_falls_back_with_its_phrase() {
        assert_eq!(refused_phrase(&refused(USERNS_MISSING)).as_deref(), Some(USERNS_MISSING));
        assert_eq!(refused_phrase(&refused(USERNS_APPARMOR)).as_deref(), Some(USERNS_APPARMOR));
    }

    #[test]
    fn a_call_whose_program_ran_or_that_failed_otherwise_never_falls_back() {
        assert_eq!(refused_phrase(&WorkerReport { exit: Some(0), ..refused(USERNS_MISSING) }), None);
        assert_eq!(refused_phrase(&WorkerReport { signal: Some(9), ..refused(USERNS_MISSING) }), None);
        assert_eq!(refused_phrase(&WorkerReport { timed_out: true, ..refused(USERNS_MISSING) }), None);
        assert_eq!(refused_phrase(&WorkerReport { error: None, ..refused(USERNS_MISSING) }), None);
        assert_eq!(refused_phrase(&refused("landlock")), None);
        let mut namespaced = refused(USERNS_MISSING);
        namespaced.applied.userns = true;
        assert_eq!(refused_phrase(&namespaced), None);
        let mut two = refused(USERNS_MISSING);
        two.applied.missing.push("landlock".into());
        assert_eq!(refused_phrase(&two), None);
    }

    #[test]
    fn the_stat_line_gives_the_state_and_the_parent() {
        // The state of the test's process is whatever its main thread is doing: running or sleeping.
        let (state, parent, group) = stat(Pid::this()).unwrap();
        assert!(state.is_ascii_uppercase(), "{state:?}");
        assert_eq!((parent, group), (nix::unistd::getppid(), getpgrp()));
    }
}
