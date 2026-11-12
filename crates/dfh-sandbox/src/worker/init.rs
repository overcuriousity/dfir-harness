use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use caps::{CapSet, Capability};
use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl::{set_dumpable, set_no_new_privs, set_pdeathsig};
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{Pid, sethostname, setsid};

use super::landlock::apply_landlock;
use super::limits::apply_rlimits;
use super::namespaces::write_id_maps;
use super::netlink::loopback_up;
use super::relay::Relay;
use super::seccomp::{apply_seccomp, filter_kill_message};
use super::{
    FULL, USERNS_APPARMOR, USERNS_MISSING, close_inherited_fds, failed, grade, mounts, read_request, read_stdin,
    test_denied, test_init_pause, write_report,
};
use crate::error::{Result, SandboxError, io, refused, refused_if_denied, sys};
use crate::protocol::missing::{FRESH_PROC, INVOKING_UID, LANDLOCK, PROCESS_COUNT_LIMIT, RESOURCE_LIMITS, SECCOMP};
use crate::protocol::{Applied, CallKind, NetEnforcement, ToolRequest, UidMode, WorkerReport, WorkerRequest};
use crate::view::{Mount, MountSource, PROXY_SOCKET, fixed_path, plan_mounts};

const HOST_NAME: &str = "dfh";
const HOME: &str = "/tmp/home";
/// Enough of a program's file for its ELF class byte.
const ELF_HEAD: u64 = 5;
/// Exit statuses a shell gives a program it could not start.
const NOT_EXECUTABLE: i32 = 126;
const NOT_FOUND: i32 = 127;

/// What init runs under once the namespace stage has created every namespace.
pub(super) fn namespaced() -> Applied {
    Applied {
        level: FULL.into(),
        userns: true,
        mountns: true,
        pidns: true,
        netns: true,
        ipcns: true,
        utsns: true,
        ..Applied::default()
    }
}

/// PID 1 of the sandbox: builds the view, returns to the invoking ids, drops every capability, restricts itself,
/// runs the tool and writes the report. A report goes out just before the program starts too, so that the
/// launcher knows what was applied if the timeout kills the call.
pub(super) fn run(uid: u32, gid: u32) -> ExitCode {
    close_inherited_fds();
    let mut report = WorkerReport { applied: namespaced(), ..WorkerReport::default() };
    match sandbox_and_run(uid, gid, &mut report) {
        Ok(()) => {}
        Err(error @ SandboxError::NamespaceRefused { .. }) => report = failed(namespaced(), &error),
        Err(error) => report.error = Some(error.to_string()),
    }
    grade(&mut report.applied);
    write_report(&report)
}

fn sandbox_and_run(uid: u32, gid: u32, report: &mut WorkerReport) -> Result<()> {
    test_init_pause();
    set_pdeathsig(Signal::SIGKILL).map_err(sys("ask to end with the namespace stage"))?;
    // The stage may have ended before the request above took effect; `getppid` cannot tell, it is 0 in a new
    // PID namespace. The read end of init's stderr pipe is the stage's alone, and a pipe whose readers are all
    // gone polls as an error.
    if stage_gone()? {
        return Err(SandboxError::InitOrphaned);
    }
    // A session of its own leaves the program without the harness's controlling terminal behind /dev/tty.
    setsid().map_err(sys("start a session of its own"))?;
    let request = read_request(&read_stdin()?)?;
    if let CallKind::Network(_) = request.call {
        report.applied.net = NetEnforcement::Namespace;
    }
    // Planned before the pivot: the plan looks at the host's files.
    let plan = plan_mounts(&request.view, &request.call);
    // The first mount: a namespace whose capabilities AppArmor withholds refuses it.
    mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>)
        .map_err(sys("make the mounts private"))
        .map_err(refused(USERNS_APPARMOR))?;
    // A kernel or security module may refuse a later step of the namespaces too (a container's masked /proc, a
    // denied netlink request); the call then runs without them. A wrong view (a link, a missing path) fails it.
    sethostname(HOST_NAME).map_err(sys("set the host name")).map_err(refused_if_denied(USERNS_MISSING))?;
    loopback_up().map_err(refused_if_denied(USERNS_MISSING))?;
    let mut plan = plan;
    if !mounts::build(&plan).map_err(refused_if_denied(USERNS_MISSING))? {
        report.applied.missing.push(FRESH_PROC.into());
        // The host's /proc: Landlock allows reading it only.
        plan.iter_mut().filter(|mount| mount.source == MountSource::Proc).for_each(|mount| mount.read_only = true);
    }
    fs::create_dir(HOME).map_err(io(format!("create {HOME}")))?;
    fs::set_permissions(HOME, fs::Permissions::from_mode(0o700)).map_err(io(format!("restrict {HOME}")))?;
    // Bound while init still holds the capabilities of the namespace's owner, so that a port below 1024 works too.
    let relay = match &request.call {
        CallKind::Network(route) => Some(Relay::bind(route.port, PROXY_SOCKET.into())?),
        CallKind::Analysis => None,
    };
    report.applied.uid = enter_invoking_uid(uid, gid)?;
    if report.applied.uid == UidMode::RootNoCaps {
        report.applied.missing.push(INVOKING_UID.into());
    }
    drop_capabilities()?;
    // The program runs with init's credentials; without this it could open init's /proc entries, its report
    // pipe among them. Only now: a process that is not dumpable cannot write its own id maps.
    set_dumpable(false).map_err(sys("hide init from the program"))?;
    set_no_new_privs().map_err(sys("set no_new_privs"))?;
    // Threads only from here: the nested `unshare` refuses a process that has more than one. The relay's threads
    // start without capabilities, and the Landlock and seccomp restrictions that follow do not reach them.
    if let Some(relay) = relay {
        relay.start()?;
    }
    restrict(&request, &plan, &mut report.applied, true)?;
    enter_workdir(&request)?;
    grade(&mut report.applied);
    write_report(report);
    run_tool(&request, Path::new(HOME), None, report)
}

pub(super) fn enter_workdir(request: &WorkerRequest) -> Result<()> {
    std::env::set_current_dir(&request.view.workdir)
        .map_err(io(format!("change to the working directory {}", request.view.workdir.display())))
}

/// Runs the requested tool with `home` as its `HOME`, and `tmp`, if any, as its `TMPDIR`, and fills in how it
/// ended.
pub(super) fn run_tool(
    request: &WorkerRequest,
    home: &Path,
    tmp: Option<&Path>,
    report: &mut WorkerReport,
) -> Result<()> {
    match &request.tool {
        ToolRequest::Exec { program, argv } => {
            (report.exit, report.signal) = exec(program, argv, request, home, tmp)?;
            report.error = report.signal.and_then(|signal| filter_kill_message(signal, &head(program)));
            Ok(())
        }
        builtin => crate::builtin::run_and_print(builtin),
    }
}

/// rlimits, Landlock, then seccomp, the last once the stage needs nothing more that it might deny. A layer that
/// cannot be applied is missing, and the call goes on without it, but a path of the view that cannot be opened for
/// its rule (in the flat stage: a link on its way) fails the call, as a mount of it would. `namespaced` is false
/// in the flat stage.
pub(super) fn restrict(request: &WorkerRequest, plan: &[Mount], applied: &mut Applied, namespaced: bool) -> Result<()> {
    match apply_rlimits(&request.limits) {
        Ok(counted) => {
            applied.rlimits = true;
            if !counted {
                applied.missing.push(PROCESS_COUNT_LIMIT.into());
            }
        }
        Err(error) => lacking(applied, RESOURCE_LIMITS, &error),
    }
    let route = match &request.call {
        CallKind::Network(route) => Some(route),
        CallKind::Analysis => None,
    };
    let landlock = if test_denied("landlock") { Ok(None) } else { apply_landlock(plan, route, namespaced) };
    match landlock {
        Ok(Some(abi)) => applied.landlock_abi = Some(abi),
        Ok(None) => applied.missing.push(LANDLOCK.into()),
        Err(error @ (SandboxError::Landlock(_) | SandboxError::LandlockPath(_))) => lacking(applied, LANDLOCK, &error),
        Err(error) => return Err(error),
    }
    if test_denied("seccomp") {
        applied.missing.push(SECCOMP.into());
        return Ok(());
    }
    match apply_seccomp(&request.call, namespaced) {
        Ok(()) => applied.seccomp = true,
        Err(error) => lacking(applied, SECCOMP, &error),
    }
    Ok(())
}

fn lacking(applied: &mut Applied, layer: &str, error: &SandboxError) {
    eprintln!("{error}");
    applied.missing.push(layer.into());
}

fn stage_gone() -> Result<bool> {
    let stderr = io::stderr();
    let mut fds = [PollFd::new(stderr.as_fd(), PollFlags::empty())];
    poll(&mut fds, PollTimeout::ZERO).map_err(sys("check that the namespace stage is alive"))?;
    Ok(fds[0].revents().is_some_and(|events| events.intersects(PollFlags::POLLERR | PollFlags::POLLHUP)))
}

/// The first bytes of the program's file; empty when it cannot be read.
fn head(program: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Ok(file) = fs::File::open(program) {
        let _ = file.take(ELF_HEAD).read_to_end(&mut bytes);
    }
    bytes
}

/// A nested user namespace maps the invoking ids back; if the kernel refuses one, uid 0 without capabilities
/// stays (spec 5.6).
fn enter_invoking_uid(uid: u32, gid: u32) -> Result<UidMode> {
    if unshare(CloneFlags::CLONE_NEWUSER).is_err() {
        return Ok(UidMode::RootNoCaps);
    }
    write_id_maps(&format!("{uid} 0 1"), &format!("{gid} 0 1"))?;
    Ok(UidMode::Invoking)
}

/// Without namespaces: a caller that holds CAP_SETPCAP (root) drops everything as init does. Any other caller may
/// not empty its bounding set and need not: it holds no capability, and no_new_privs keeps `execve` from granting
/// one from the bounding set.
pub(super) fn drop_held_capabilities() -> Result<()> {
    if caps::has_cap(None, CapSet::Effective, Capability::CAP_SETPCAP)? {
        return drop_capabilities();
    }
    for set in [CapSet::Ambient, CapSet::Inheritable, CapSet::Effective, CapSet::Permitted] {
        caps::clear(None, set)?;
    }
    Ok(())
}

/// Bounding set first: dropping from it needs CAP_SETPCAP, which clearing the permitted set gives up. `caps`
/// drops from the bounding set only the capabilities it knows, so the set is checked afterwards: a newer kernel's
/// capability left in it fails the call.
fn drop_capabilities() -> Result<()> {
    for set in [CapSet::Bounding, CapSet::Ambient, CapSet::Inheritable, CapSet::Effective, CapSet::Permitted] {
        caps::clear(None, set)?;
    }
    let status = fs::read_to_string("/proc/self/status").map_err(io("read the capability sets"))?;
    let bounding = status.lines().find_map(|line| line.strip_prefix("CapBnd:")).map(str::trim).unwrap_or("unknown");
    if bounding.is_empty() || !bounding.bytes().all(|digit| digit == b'0') {
        return Err(SandboxError::BoundingSet(bounding.into()));
    }
    Ok(())
}

/// Runs the program with its stderr on stdout and returns its exit status or signal. A program that cannot be
/// started gets a shell's message and status, since that is the program's failure, not the sandbox's.
fn exec(
    program: &Path,
    argv: &[String],
    request: &WorkerRequest,
    home: &Path,
    tmp: Option<&Path>,
) -> Result<(Option<i32>, Option<i32>)> {
    let output = io::stdout().as_fd().try_clone_to_owned().map_err(io("share stdout with the program's stderr"))?;
    let errors = output.try_clone().map_err(io("share stdout with the program's stderr"))?;
    let child = Command::new(program)
        .arg0(argv.first().map_or(program.as_os_str(), OsStr::new))
        .args(argv.iter().skip(1))
        .env_clear()
        .envs(environment(request, home, tmp))
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(errors)
        .spawn();
    let child = match child {
        Ok(child) => child,
        Err(error) => {
            let status = if error.kind() == ErrorKind::NotFound { NOT_FOUND } else { NOT_EXECUTABLE };
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "dfir-harness: cannot run {}: {error}", program.display())
                .and_then(|()| stdout.flush())
                .map_err(io("write to stdout"))?;
            return Ok((Some(status), None));
        }
    };
    let pid = i32::try_from(child.id()).map(Pid::from_raw).map_err(|_| sys("wait for the program")(Errno::ESRCH))?;
    wait_reaping(pid)
}

/// As PID 1, init inherits every orphan: it reaps them all until the program itself has exited. Whatever is left
/// then ends with the PID namespace when init exits. In the flat stage the only child is the program; its orphans
/// go to the launcher, which kills them.
fn wait_reaping(program: Pid) -> Result<(Option<i32>, Option<i32>)> {
    loop {
        match waitpid(None::<Pid>, None) {
            Ok(WaitStatus::Exited(pid, code)) if pid == program => return Ok((Some(code), None)),
            Ok(WaitStatus::Signaled(pid, signal, _)) if pid == program => return Ok((None, Some(signal as i32))),
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(sys("wait for the program")(error)),
        }
    }
}

/// The documented environment (spec 5.4), `TMPDIR` without a fresh `/tmp`, then the request's variables, then the
/// proxy of a network call.
fn environment(request: &WorkerRequest, home: &Path, tmp: Option<&Path>) -> Vec<(OsString, OsString)> {
    let mut path = OsString::new();
    for (i, dir) in fixed_path(&request.view).iter().enumerate() {
        if i > 0 {
            path.push(":");
        }
        path.push(dir);
    }
    let mut env: Vec<(OsString, OsString)> = vec![
        ("PATH".into(), path),
        ("HOME".into(), home.into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("TZ".into(), "UTC".into()),
        ("TERM".into(), "dumb".into()),
    ];
    env.extend(tmp.map(|tmp| ("TMPDIR".into(), tmp.into())));
    env.extend(request.env.iter().map(|(key, value)| (key.into(), value.into())));
    if let CallKind::Network(route) = &request.call {
        let proxy = format!("http://127.0.0.1:{}", route.port);
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            env.push((name.into(), proxy.clone().into()));
            env.push((name.to_lowercase().into(), proxy.clone().into()));
        }
    }
    env
}
